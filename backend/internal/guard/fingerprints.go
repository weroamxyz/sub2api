package guard

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/gin-gonic/gin"
)

type RefusalFingerprint struct {
	ID            string    `json:"fingerprint_id"`
	Platform      string    `json:"platform"`
	ExactHash     string    `json:"exact_hash"`
	SimHash       int64     `json:"-"`
	Category      string    `json:"category"`
	Status        string    `json:"status"`
	TenantCount   int       `json:"tenant_count"`
	TenantKeys    []string  `json:"-"`
	HitCount      int       `json:"hit_count"`
	SampleExcerpt string    `json:"sample_excerpt"`
	SourceEventID string    `json:"source_event_id"`
	ConfirmedBy   string    `json:"confirmed_by"`
	FirstSeenAt   time.Time `json:"first_seen_at"`
	LastSeenAt    time.Time `json:"last_seen_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	Version       int       `json:"version"`
	CreatorKey    string    `json:"-"`
}

func normalizeFingerprintText(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(slots.ReplaceAllString(s, "#"))), " ")
}
func fingerprintText(s string) (string, string) {
	norm := normalizeFingerprintText(s)
	if utf8.RuneCountInString(norm) < 40 {
		return "", ""
	}
	sum := sha256.Sum256([]byte(norm))
	return norm, hex.EncodeToString(sum[:])
}

const fingerprintColumns = `fingerprint_id,platform,exact_hash,simhash,category,status,tenant_count,tenant_keys,hit_count,sample_excerpt,source_event_id,confirmed_by,first_seen_at,last_seen_at,expires_at,version,creator_key`

type fingerprintScanner interface{ Scan(...any) error }

func scanFingerprint(row fingerprintScanner) (RefusalFingerprint, error) {
	var fp RefusalFingerprint
	var tenants []byte
	err := row.Scan(&fp.ID, &fp.Platform, &fp.ExactHash, &fp.SimHash, &fp.Category, &fp.Status, &fp.TenantCount, &tenants, &fp.HitCount, &fp.SampleExcerpt, &fp.SourceEventID, &fp.ConfirmedBy, &fp.FirstSeenAt, &fp.LastSeenAt, &fp.ExpiresAt, &fp.Version, &fp.CreatorKey)
	if err == nil {
		err = json.Unmarshal(tenants, &fp.TenantKeys)
	}
	return fp, err
}

const (
	maxActiveFingerprintsPerPlatform = 2000
	maxNewFingerprintsPerTenantHour  = 30
	maxNearFingerprintsPerPlatform   = 1000
)

// The platform creation lock serializes quota checks across replicas. Existing
// fingerprints only need their row lock, so quota exhaustion never blocks updates.
// Only authenticated T1 identities can corroborate an automatic block.
func (s *Store) ObserveFingerprint(ctx context.Context, platform string, tenant Tenant, text, category, eventID string) error {
	norm, hash := fingerprintText(text)
	if hash == "" {
		return nil
	}
	now := time.Now().UTC()
	var tx *sql.Tx
	var err error
	var fp RefusalFingerprint
	if s.DB != nil {
		tx, err = s.DB.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		fp, err = scanFingerprint(tx.QueryRowContext(ctx, "SELECT "+fingerprintColumns+" FROM guard_refusal_fingerprints WHERE platform=$1 AND exact_hash=$2 FOR UPDATE", platform, hash))
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if fp.ID == "" || (!fp.ExpiresAt.After(now) && fp.Status != "dismissed") {
			// A missed row may have been inserted by another replica before this lock.
			if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "guard:fingerprints:"+platform); err != nil {
				return err
			}
			fp, err = scanFingerprint(tx.QueryRowContext(ctx, "SELECT "+fingerprintColumns+" FROM guard_refusal_fingerprints WHERE platform=$1 AND exact_hash=$2 FOR UPDATE", platform, hash))
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
	} else {
		s.mu.Lock()
		defer s.mu.Unlock()
		fp = s.fingerprints[platform+":"+hash]
	}
	if fp.ID == "" || (!fp.ExpiresAt.After(now) && fp.Status != "dismissed") {
		active, created := 0, 0
		if tx != nil {
			err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FILTER (WHERE expires_at>$2), COUNT(*) FILTER (WHERE creator_key=$3 AND first_seen_at>$4) FROM guard_refusal_fingerprints WHERE platform=$1`, platform, now, tenant.Key, now.Add(-time.Hour)).Scan(&active, &created)
			if err != nil {
				return err
			}
		} else {
			for _, existing := range s.fingerprints {
				if existing.Platform != platform {
					continue
				}
				if existing.ExpiresAt.After(now) {
					active++
				}
				if existing.CreatorKey == tenant.Key && existing.FirstSeenAt.After(now.Add(-time.Hour)) {
					created++
				}
			}
		}
		if active >= maxActiveFingerprintsPerPlatform || created >= maxNewFingerprintsPerTenantHour {
			return nil
		}
		fp = RefusalFingerprint{ID: newID(), Platform: platform, ExactHash: hash, SimHash: int64(SimHash(norm)), Category: category, Status: "observed", FirstSeenAt: now, Version: 1, CreatorKey: tenant.Key}
	}
	previousStatus := fp.Status
	if tenant.Trust == "T1" && tenant.Key != "" && !slices.Contains(fp.TenantKeys, tenant.Key) {
		fp.TenantKeys = append(slices.Clone(fp.TenantKeys), tenant.Key)
	}
	fp.TenantCount = len(fp.TenantKeys)
	fp.HitCount++
	fp.LastSeenAt = now
	fp.ExpiresAt = minTime(now.Add(14*24*time.Hour), fp.FirstSeenAt.Add(30*24*time.Hour))
	fp.SampleExcerpt = truncate(Redact(text), 240)
	fp.SourceEventID = eventID
	if fp.Status != "dismissed" && fp.TenantCount >= 2 {
		fp.Status = "blocked"
	}
	fp.Version++
	if tx != nil {
		tenants, _ := json.Marshal(fp.TenantKeys)
		if fp.TenantKeys == nil {
			tenants = []byte("[]")
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO guard_refusal_fingerprints (`+fingerprintColumns+`) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
   ON CONFLICT(platform,exact_hash) DO UPDATE SET fingerprint_id=EXCLUDED.fingerprint_id,simhash=EXCLUDED.simhash,category=EXCLUDED.category,status=EXCLUDED.status,tenant_count=EXCLUDED.tenant_count,tenant_keys=EXCLUDED.tenant_keys,hit_count=EXCLUDED.hit_count,sample_excerpt=EXCLUDED.sample_excerpt,source_event_id=EXCLUDED.source_event_id,confirmed_by=EXCLUDED.confirmed_by,first_seen_at=EXCLUDED.first_seen_at,last_seen_at=EXCLUDED.last_seen_at,expires_at=EXCLUDED.expires_at,version=EXCLUDED.version,creator_key=EXCLUDED.creator_key`, fp.ID, fp.Platform, fp.ExactHash, fp.SimHash, fp.Category, fp.Status, fp.TenantCount, string(tenants), fp.HitCount, fp.SampleExcerpt, fp.SourceEventID, fp.ConfirmedBy, fp.FirstSeenAt, fp.LastSeenAt, fp.ExpiresAt, fp.Version, fp.CreatorKey)
		if err != nil {
			return err
		}
		if previousStatus != "blocked" && fp.Status == "blocked" {
			_, err = tx.ExecContext(ctx, `INSERT INTO guard_admin_actions(id,actor,action,target_id,reason) VALUES($1,'guard','fingerprint_auto_block',$2,'corroborated by authenticated T1 tenants')`, newID(), fp.ID)
			if err != nil {
				return err
			}
		}
		if err = tx.Commit(); err != nil {
			return err
		}
	} else {
		s.fingerprints[platform+":"+hash] = fp
	}
	s.invalidateFingerprints()
	return nil
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// Fingerprints is the bounded admin listing. Internal matching uses its own
// platform-bounded snapshot, independently of the administrator's current page.
func (s *Store) Fingerprints(ctx context.Context, platform, status string, page ...int) ([]RefusalFingerprint, error) {
	limit, offset := 200, 0
	if len(page) > 0 {
		limit = max(1, min(page[0], 500))
	}
	if len(page) > 1 {
		offset = max(0, page[1])
	}
	return s.listFingerprints(ctx, platform, status, limit, offset)
}
func (s *Store) listFingerprints(ctx context.Context, platform, status string, limit, offset int) ([]RefusalFingerprint, error) {
	out := []RefusalFingerprint{}
	if s.DB == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		for _, fp := range s.fingerprints {
			if fp.ExpiresAt.After(time.Now()) && (platform == "" || fp.Platform == platform) && (status == "" || fp.Status == status) {
				fp.TenantKeys = nil
				fp.CreatorKey = ""
				out = append(out, fp)
			}
		}
		slices.SortFunc(out, func(a, b RefusalFingerprint) int {
			if c := b.LastSeenAt.Compare(a.LastSeenAt); c != 0 {
				return c
			}
			return strings.Compare(a.ID, b.ID)
		})
		start := min(offset, len(out))
		return out[start:min(start+limit, len(out))], nil
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT "+fingerprintColumns+" FROM guard_refusal_fingerprints WHERE expires_at>NOW() AND ($1='' OR platform=$1) AND ($2='' OR status=$2) ORDER BY last_seen_at DESC,fingerprint_id LIMIT $3 OFFSET $4", platform, status, limit, offset)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		fp, err := scanFingerprint(rows)
		if err != nil {
			return nil, err
		}
		fp.TenantKeys = nil
		fp.CreatorKey = ""
		out = append(out, fp)
	}
	return out, rows.Err()
}
func (s *Store) invalidateFingerprints() {
	s.fingerprintMu.Lock()
	s.fingerprintChecked = time.Time{}
	s.fingerprintGeneration++
	s.fingerprintMu.Unlock()
}

type fingerprintSnapshot struct {
	ByExact map[string]RefusalFingerprint
	Blocked []RefusalFingerprint
}

func (s *Store) cachedFingerprints(ctx context.Context) (fingerprintSnapshot, error) {
	// Never acquire Store.mu while holding fingerprintMu: memory writes hold mu.
	s.fingerprintMu.Lock()
	if time.Since(s.fingerprintChecked) < 5*time.Second {
		out := s.fingerprintCache
		s.fingerprintMu.Unlock()
		return out, nil
	}
	generation := s.fingerprintGeneration
	s.fingerprintMu.Unlock()
	out := fingerprintSnapshot{ByExact: map[string]RefusalFingerprint{}}
	for _, platform := range Platforms {
		items, err := s.listFingerprints(ctx, platform, "blocked", maxActiveFingerprintsPerPlatform, 0)
		if err != nil {
			return fingerprintSnapshot{}, err
		}
		for i, fp := range items {
			out.ByExact[platform+":"+fp.ExactHash] = fp
			if i < maxNearFingerprintsPerPlatform {
				out.Blocked = append(out.Blocked, fp)
			}
		}
	}
	s.fingerprintMu.Lock()
	if generation == s.fingerprintGeneration {
		s.fingerprintCache = out
		s.fingerprintChecked = time.Now()
	}
	s.fingerprintMu.Unlock()
	return out, nil
}
func (s *Store) blockedFingerprints(ctx context.Context) ([]RefusalFingerprint, error) {
	snapshot, err := s.cachedFingerprints(ctx)
	return snapshot.Blocked, err
}

func (s *Store) TouchFingerprint(ctx context.Context, id string) error {
	if s.DB != nil {
		_, err := s.DB.ExecContext(ctx, `UPDATE guard_refusal_fingerprints SET hit_count=hit_count+1,last_seen_at=NOW(),expires_at=LEAST(NOW()+INTERVAL '14 days',first_seen_at+INTERVAL '30 days') WHERE fingerprint_id=$1 AND status='blocked' AND expires_at>NOW()`, id)
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, fp := range s.fingerprints {
		if fp.ID == id && fp.Status == "blocked" && fp.ExpiresAt.After(time.Now()) {
			fp.HitCount++
			fp.LastSeenAt = time.Now()
			fp.ExpiresAt = minTime(fp.LastSeenAt.Add(14*24*time.Hour), fp.FirstSeenAt.Add(30*24*time.Hour))
			s.fingerprints[key] = fp
		}
	}
	return nil
}
func (s *Store) SetFingerprintStatus(ctx context.Context, id, status string, version int, reason, actor string) (RefusalFingerprint, error) {
	if s.DB == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		for key, fp := range s.fingerprints {
			if fp.ID != id {
				continue
			}
			if fp.Version != version || !fp.ExpiresAt.After(time.Now()) {
				return fp, ErrConflict
			}
			fp.Status = status
			fp.ConfirmedBy = actor
			fp.Version++
			s.fingerprints[key] = fp
			s.invalidateFingerprints()
			return fp, nil
		}
		return RefusalFingerprint{}, ErrNotFound
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return RefusalFingerprint{}, err
	}
	defer func() { _ = tx.Rollback() }()
	fp, err := scanFingerprint(tx.QueryRowContext(ctx, `UPDATE guard_refusal_fingerprints SET status=$1,confirmed_by=$2,version=version+1 WHERE fingerprint_id=$3 AND version=$4 AND expires_at>NOW() RETURNING `+fingerprintColumns, status, actor, id, version))
	if errors.Is(err, sql.ErrNoRows) {
		var exists bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM guard_refusal_fingerprints WHERE fingerprint_id=$1)", id).Scan(&exists); err != nil {
			return fp, err
		}
		if !exists {
			return fp, ErrNotFound
		}
		return fp, ErrConflict
	}
	if err != nil {
		return fp, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO guard_admin_actions(id,actor,action,target_id,reason,previous_version,next_version) VALUES($1,$2,$3,$4,$5,$6,$7)`, newID(), actor, "fingerprint_"+status, id, Redact(reason), version, fp.Version)
	if err != nil {
		return fp, err
	}
	if err = tx.Commit(); err != nil {
		return fp, err
	}
	s.invalidateFingerprints()
	return fp, nil
}
func (s *Store) pruneFingerprints(ctx context.Context) error {
	if s.DB != nil {
		if _, err := s.DB.ExecContext(ctx, "DELETE FROM guard_refusal_fingerprints WHERE expires_at<=NOW()"); err != nil {
			return err
		}
	} else {
		s.mu.Lock()
		for key, fp := range s.fingerprints {
			if !fp.ExpiresAt.After(time.Now()) {
				delete(s.fingerprints, key)
			}
		}
		s.mu.Unlock()
	}
	s.invalidateFingerprints()
	return nil
}
func (h *AdminHandler) Fingerprints(c *gin.Context) {
	platform, status := c.Query("platform"), c.Query("status")
	if (platform != "" && !validPlatform(platform)) || (status != "" && status != "observed" && status != "blocked" && status != "dismissed") {
		response.Error(c, 400, "invalid fingerprint filter")
		return
	}
	limit, offset := 200, 0
	var err error
	if raw := c.Query("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 {
			response.Error(c, 400, "invalid fingerprint limit")
			return
		}
		limit = min(limit, 500)
	}
	if raw := c.Query("offset"); raw != "" {
		offset, err = strconv.Atoi(raw)
		if err != nil || offset < 0 || offset > 100000 {
			response.Error(c, 400, "invalid fingerprint offset")
			return
		}
	}
	items, err := Default().Store.Fingerprints(c.Request.Context(), platform, status, limit, offset)
	if guardError(c, err) {
		return
	}
	response.Success(c, gin.H{"items": items, "limit": limit, "offset": offset})
}
func (h *AdminHandler) fingerprintAction(status string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var q struct {
			Reason          string `json:"reason"`
			ExpectedVersion int    `json:"expected_version"`
		}
		if err := c.ShouldBindJSON(&q); err != nil || utf8.RuneCountInString(strings.TrimSpace(q.Reason)) < 3 || utf8.RuneCountInString(q.Reason) > 1000 || q.ExpectedVersion < 1 {
			response.Error(c, 400, "reason and expected_version required")
			return
		}
		fp, err := Default().Store.SetFingerprintStatus(c.Request.Context(), c.Param("id"), status, q.ExpectedVersion, strings.TrimSpace(q.Reason), actor(c))
		if guardError(c, err) {
			return
		}
		response.Success(c, gin.H{"fingerprint_id": fp.ID, "status": fp.Status, "version": fp.Version})
	}
}
