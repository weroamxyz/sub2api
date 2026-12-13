package guard

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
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

const fingerprintColumns = `fingerprint_id,platform,exact_hash,simhash,category,status,tenant_count,tenant_keys,hit_count,sample_excerpt,source_event_id,confirmed_by,first_seen_at,last_seen_at,expires_at,version`

type fingerprintScanner interface{ Scan(...any) error }

func scanFingerprint(row fingerprintScanner) (RefusalFingerprint, error) {
	var fp RefusalFingerprint
	var tenants []byte
	err := row.Scan(&fp.ID, &fp.Platform, &fp.ExactHash, &fp.SimHash, &fp.Category, &fp.Status, &fp.TenantCount, &tenants, &fp.HitCount, &fp.SampleExcerpt, &fp.SourceEventID, &fp.ConfirmedBy, &fp.FirstSeenAt, &fp.LastSeenAt, &fp.ExpiresAt, &fp.Version)
	if err == nil {
		err = json.Unmarshal(tenants, &fp.TenantKeys)
	}
	return fp, err
}

// Row locking plus a unique key makes independent tenant corroboration atomic
// across replicas. T3 requests never contribute a corroborating identity.
func (s *Store) ObserveFingerprint(ctx context.Context, platform string, tenant Tenant, text, category, eventID string) error {
	norm, hash := fingerprintText(text)
	if hash == "" {
		return nil
	}
	now := time.Now().UTC()
	var tx *sql.Tx
	var err error
	if s.DB != nil {
		tx, err = s.DB.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		_, err = tx.ExecContext(ctx, `INSERT INTO guard_refusal_fingerprints(fingerprint_id,platform,exact_hash,simhash,category,status,tenant_count,hit_count,first_seen_at,last_seen_at,expires_at) VALUES($1,$2,$3,$4,$5,'observed',0,0,$6,$6,$7) ON CONFLICT(platform,exact_hash) DO NOTHING`, newID(), platform, hash, int64(SimHash(norm)), category, now, now.Add(14*24*time.Hour))
		if err != nil {
			return err
		}
	} else {
		s.mu.Lock()
		defer s.mu.Unlock()
	}
	var fp RefusalFingerprint
	if tx != nil {
		fp, err = scanFingerprint(tx.QueryRowContext(ctx, "SELECT "+fingerprintColumns+" FROM guard_refusal_fingerprints WHERE platform=$1 AND exact_hash=$2 FOR UPDATE", platform, hash))
		if err != nil {
			return err
		}
	} else {
		fp = s.fingerprints[platform+":"+hash]
	}
	if fp.ID == "" || (!fp.ExpiresAt.After(now) && fp.Status != "dismissed") {
		fp = RefusalFingerprint{ID: newID(), Platform: platform, ExactHash: hash, SimHash: int64(SimHash(norm)), Category: category, Status: "observed", FirstSeenAt: now, Version: 1}
	}
	previousStatus := fp.Status
	if tenant.Trust != "T3" && tenant.Key != "" && !slices.Contains(fp.TenantKeys, tenant.Key) {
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
		_, err = tx.ExecContext(ctx, `UPDATE guard_refusal_fingerprints SET fingerprint_id=$1,simhash=$2,category=$3,status=$4,tenant_count=$5,tenant_keys=$6,hit_count=$7,sample_excerpt=$8,source_event_id=$9,first_seen_at=$10,last_seen_at=$11,expires_at=$12,version=$13 WHERE platform=$14 AND exact_hash=$15`, fp.ID, fp.SimHash, fp.Category, fp.Status, fp.TenantCount, string(tenants), fp.HitCount, fp.SampleExcerpt, fp.SourceEventID, fp.FirstSeenAt, fp.LastSeenAt, fp.ExpiresAt, fp.Version, platform, hash)
		if err != nil {
			return err
		}
		if previousStatus != "blocked" && fp.Status == "blocked" {
			_, err = tx.ExecContext(ctx, `INSERT INTO guard_admin_actions(id,actor,action,target_id,reason) VALUES($1,'guard','fingerprint_auto_block',$2,'corroborated by independent tenants')`, newID(), fp.ID)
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

func (s *Store) Fingerprints(ctx context.Context, platform, status string) ([]RefusalFingerprint, error) {
	out := []RefusalFingerprint{}
	if s.DB == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		for _, fp := range s.fingerprints {
			if fp.ExpiresAt.After(time.Now()) && (platform == "" || fp.Platform == platform) && (status == "" || fp.Status == status) {
				fp.TenantKeys = nil
				out = append(out, fp)
			}
		}
	} else {
		rows, err := s.DB.QueryContext(ctx, "SELECT "+fingerprintColumns+" FROM guard_refusal_fingerprints WHERE expires_at>NOW() AND ($1='' OR platform=$1) AND ($2='' OR status=$2) ORDER BY last_seen_at DESC,fingerprint_id", platform, status)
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
			out = append(out, fp)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(out, func(a, b RefusalFingerprint) int {
		if c := b.LastSeenAt.Compare(a.LastSeenAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}
func (s *Store) invalidateFingerprints() {
	s.fingerprintMu.Lock()
	s.fingerprintChecked = time.Time{}
	s.fingerprintGeneration++
	s.fingerprintMu.Unlock()
}
func (s *Store) blockedFingerprints(ctx context.Context) ([]RefusalFingerprint, error) {
	// Never acquire Store.mu while holding fingerprintMu: memory writes hold mu.
	s.fingerprintMu.Lock()
	if time.Since(s.fingerprintChecked) < 5*time.Second {
		out := s.fingerprintCache
		s.fingerprintMu.Unlock()
		return out, nil
	}
	generation := s.fingerprintGeneration
	s.fingerprintMu.Unlock()
	out, err := s.Fingerprints(ctx, "", "blocked")
	if err != nil {
		return nil, err
	}
	s.fingerprintMu.Lock()
	if generation == s.fingerprintGeneration {
		s.fingerprintCache = out
		s.fingerprintChecked = time.Now()
	}
	s.fingerprintMu.Unlock()
	return out, nil
}

func (s *Store) TouchFingerprint(ctx context.Context, id string) error {
	if s.DB != nil {
		_, err := s.DB.ExecContext(ctx, `UPDATE guard_refusal_fingerprints SET hit_count=hit_count+1,last_seen_at=NOW(),expires_at=LEAST(NOW()+INTERVAL '14 days',first_seen_at+INTERVAL '30 days') WHERE fingerprint_id=$1 AND status='blocked' AND expires_at>NOW()`, id)
		if err == nil {
			s.invalidateFingerprints()
		}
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
	s.invalidateFingerprints()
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
	items, err := Default().Store.Fingerprints(c.Request.Context(), platform, status)
	if guardError(c, err) {
		return
	}
	response.Success(c, gin.H{"items": items})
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
