package guard

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

var ErrConflict = errors.New("control version conflict")
var ErrNotFound = errors.New("guard record not found")

type Store struct {
	DB                    *sql.DB
	fingerprints          map[string]RefusalFingerprint
	fingerprintMu         sync.Mutex
	fingerprintChecked    time.Time
	fingerprintGeneration uint64
	fingerprintCache      fingerprintSnapshot
	policy                *Policy
	analyzerConfig        *AnalyzerConfig
	analyzerSecret        []byte
	analysisJobs          map[string]AnalysisJob
	ruleCandidates        map[string]RuleCandidate
	analyzerRunMu         sync.Mutex
	mu                    sync.RWMutex
	events                map[string]Event
	controls              map[string]Control
}

func NewStore(db *sql.DB) *Store {
	return &Store{DB: db, analysisJobs: map[string]AnalysisJob{}, ruleCandidates: map[string]RuleCandidate{}, events: map[string]Event{}, controls: map[string]Control{}, fingerprints: map[string]RefusalFingerprint{}}
}
func (s *Store) SaveEvent(ctx context.Context, e Event) error {
	if s.DB == nil {
		s.mu.Lock()
		s.events[e.ID] = e
		s.mu.Unlock()
		return nil
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	snap, _ := json.Marshal(e.Evidence)
	th, _ := json.Marshal(e.Threshold)
	_, err = s.DB.ExecContext(ctx, `INSERT INTO guard_events(event_id,occurred_at,logical_request_id,provider_request_id,platform,stage,category,decision,api_key_id,tenant_key,account_id,summary,event,evidence_snapshot,evidence_expires_at,threshold) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) ON CONFLICT(event_id) DO NOTHING`, e.ID, e.OccurredAt, e.LogicalRequestID, e.ProviderRequestID, e.Platform, e.Stage, e.Category, e.Decision, e.APIKeyID, e.Key, e.AccountID, e.Summary, string(b), string(snap), e.EvidenceExpiresAt, string(th))
	return err
}
func (s *Store) Event(ctx context.Context, id string) (Event, error) {
	if s.DB == nil {
		s.mu.RLock()
		e, ok := s.events[id]
		s.mu.RUnlock()
		if !ok {
			return e, ErrNotFound
		}
		if time.Now().After(e.EvidenceExpiresAt) {
			e.Evidence = nil
			e.EvidenceStatus = "expired"
		}
		return e, nil
	}
	var e Event
	var b, snap, th []byte
	err := s.DB.QueryRowContext(ctx, `SELECT event,CASE WHEN evidence_expires_at>NOW() THEN evidence_snapshot ELSE NULL END,evidence_expires_at,threshold FROM guard_events WHERE event_id=$1`, id).Scan(&b, &snap, &e.EvidenceExpiresAt, &th)
	if errors.Is(err, sql.ErrNoRows) {
		return e, ErrNotFound
	}
	if err != nil {
		return e, err
	}
	if err = json.Unmarshal(b, &e); err != nil {
		return e, err
	}
	_ = json.Unmarshal(th, &e.Threshold)
	if len(snap) > 0 {
		_ = json.Unmarshal(snap, &e.Evidence)
	} else {
		e.EvidenceStatus = "expired"
	}
	return e, nil
}
func (s *Store) Events(ctx context.Context, f Filter, all bool) ([]Event, int64, error) {
	if s.DB == nil {
		s.mu.RLock()
		out := []Event{}
		for _, e := range s.events {
			if matches(e, f) {
				if time.Now().After(e.EvidenceExpiresAt) {
					e.EvidenceStatus = "expired"
					e.Evidence = nil
				}
				out = append(out, e)
			}
		}
		s.mu.RUnlock()
		sort.Slice(out, func(i, j int) bool {
			if out[i].OccurredAt.Equal(out[j].OccurredAt) {
				return out[i].ID > out[j].ID
			}
			return out[i].OccurredAt.After(out[j].OccurredAt)
		})
		n := int64(len(out))
		if !all {
			start := (f.Page - 1) * f.PageSize
			if start > len(out) {
				start = len(out)
			}
			end := start + f.PageSize
			if end > len(out) {
				end = len(out)
			}
			out = out[start:end]
		}
		return out, n, nil
	}
	clauses := []string{"occurred_at >= $1", "occurred_at < $2"}
	args := []any{f.Start, f.End}
	add := func(col string, v any) {
		args = append(args, v)
		clauses = append(clauses, fmt.Sprintf("%s=$%d", col, len(args)))
	}
	for _, p := range []struct{ col, val string }{{"platform", f.Platform}, {"stage", f.Stage}, {"category", f.Category}, {"decision", f.Decision}, {"tenant_key", f.TenantKey}} {
		if p.val != "" {
			add(p.col, p.val)
		}
	}
	if f.APIKeyID > 0 {
		add("api_key_id", f.APIKeyID)
	}
	if f.AccountID > 0 {
		add("account_id", f.AccountID)
	}
	if f.RequestID != "" {
		args = append(args, f.RequestID)
		clauses = append(clauses, fmt.Sprintf("(logical_request_id=$%d OR provider_request_id=$%d)", len(args), len(args)))
	}
	if f.Keyword != "" {
		args = append(args, "%"+escapeLike(f.Keyword)+"%")
		clauses = append(clauses, fmt.Sprintf("(summary ILIKE $%d OR event->>'tenant_label' ILIKE $%d OR event->>'api_key_name' ILIKE $%d)", len(args), len(args), len(args)))
	}
	where := strings.Join(clauses, " AND ")
	var total int64
	if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM guard_events WHERE "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	query := "SELECT event,evidence_expires_at FROM guard_events WHERE " + where + " ORDER BY occurred_at DESC,event_id DESC"
	if !all {
		args = append(args, f.PageSize, (f.Page-1)*f.PageSize)
		query += fmt.Sprintf(" LIMIT $%d OFFSET $%d", len(args)-1, len(args))
	}
	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	out := []Event{}
	for rows.Next() {
		var b []byte
		var e Event
		if err := rows.Scan(&b, &e.EvidenceExpiresAt); err != nil {
			return nil, 0, err
		}
		if err := json.Unmarshal(b, &e); err != nil {
			return nil, 0, err
		}
		if time.Now().After(e.EvidenceExpiresAt) {
			e.EvidenceStatus = "expired"
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
func matches(e Event, f Filter) bool {
	return !e.OccurredAt.Before(f.Start) && e.OccurredAt.Before(f.End) && (f.Platform == "" || e.Platform == f.Platform) && (f.Stage == "" || e.Stage == f.Stage) && (f.Category == "" || e.Category == f.Category) && (f.Decision == "" || e.Decision == f.Decision) && (f.TenantKey == "" || e.Key == f.TenantKey) && (f.APIKeyID == 0 || e.APIKeyID == f.APIKeyID) && (f.AccountID == 0 || e.AccountID == f.AccountID) && (f.RequestID == "" || e.LogicalRequestID == f.RequestID || e.ProviderRequestID == f.RequestID) && (f.Keyword == "" || strings.Contains(strings.ToLower(e.Summary+e.Label+e.APIKeyName), strings.ToLower(f.Keyword)))
}
func table(kind string) string {
	switch kind {
	case "deny":
		return "guard_denies"
	case "taint":
		return "guard_taints"
	case "quarantine":
		return "guard_account_quarantines"
	}
	panic("invalid guard control kind")
}

// Stored controls retain private replay lineage without exposing it through
// the public Control JSON contract used by the admin runtime API.
type storedControl struct {
	Control
	Lineage []string `json:"lineage,omitempty"`
}

func (s *Store) PutControl(ctx context.Context, c Control) error {
	if s.DB == nil {
		s.mu.Lock()
		s.controls[c.ID] = c
		s.mu.Unlock()
		return nil
	}
	b, err := json.Marshal(storedControl{Control: c, Lineage: c.Lineage})
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, "INSERT INTO "+table(c.Kind)+`(id,tenant_key,api_key_id,account_id,status,version,created_at,expires_at,payload) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(id) DO NOTHING`, c.ID, c.Key, c.APIKeyID, c.AccountID, c.Status, c.Version, c.CreatedAt, c.ExpiresAt, string(b))
	return err
}
func (s *Store) Controls(ctx context.Context, kind string) ([]Control, error) {
	out := []Control{}
	if s.DB == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		for _, c := range s.controls {
			if c.Kind == kind && c.Status == "active" && (c.ExpiresAt == nil || c.ExpiresAt.After(time.Now())) {
				out = append(out, c)
			}
		}
		return out, nil
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT payload,status,version FROM "+table(kind)+" WHERE status='active' AND (expires_at IS NULL OR expires_at>NOW()) ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var stored storedControl
		var b []byte
		var status string
		var version int
		if err := rows.Scan(&b, &status, &version); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &stored); err != nil {
			return nil, err
		}
		c := stored.Control
		c.Lineage = stored.Lineage
		c.Status = status
		c.Version = version
		out = append(out, c)
	}
	return out, rows.Err()
}
func (s *Store) Release(ctx context.Context, kind, id string, version int, reason, actor string) (int, error) {
	status := "released"
	if kind == "taint" {
		status = "cleared"
	}
	if s.DB == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		c, ok := s.controls[id]
		if !ok || c.Kind != kind {
			return 0, ErrNotFound
		}
		if c.Version != version || c.Status != "active" {
			return 0, ErrConflict
		}
		c.Status = status
		c.Version++
		s.controls[id] = c
		return c.Version, nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var next int
	err = tx.QueryRowContext(ctx, "UPDATE "+table(kind)+" SET status=$1,version=version+1 WHERE id=$2 AND status='active' AND version=$3 RETURNING version", status, id, version).Scan(&next)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrConflict
	}
	if err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO guard_admin_actions(id,actor,action,target_id,reason,previous_version,next_version) VALUES($1,$2,$3,$4,$5,$6,$7)`, newID(), actor, kind+"_"+status, id, Redact(reason), version, next)
	if err != nil {
		return 0, err
	}
	return next, tx.Commit()
}
func (s *Store) Audit(ctx context.Context, actor, action, id, reason string) error {
	if s.DB == nil {
		return nil
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO guard_admin_actions(id,actor,action,target_id,reason) VALUES($1,$2,$3,$4,$5)`, newID(), actor, action, id, Redact(reason))
	return err
}

// Prune removes previews earlier than event metadata. Never retain request bodies
// on successful requests. This is called periodically by the runtime.
func (s *Store) Prune(ctx context.Context) error {
	if err := s.pruneFingerprints(ctx); err != nil {
		return err
	}
	if s.DB == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		for id, e := range s.events {
			if time.Since(e.OccurredAt) > 30*24*time.Hour {
				delete(s.events, id)
			} else if time.Now().After(e.EvidenceExpiresAt) {
				e.Evidence = nil
				e.EvidenceStatus = "expired"
				s.events[id] = e
			}
		}
		return nil
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE guard_events SET evidence_snapshot=NULL WHERE evidence_expires_at<NOW() AND evidence_snapshot IS NOT NULL`)
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `DELETE FROM guard_events WHERE occurred_at < NOW()-INTERVAL '30 days'`)
	return err
}
