package guard

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

type analyzerQuery interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *Store) AnalyzerConfig(ctx context.Context) (AnalyzerConfig, error) {
	c := defaultAnalyzerConfig()
	if s.DB == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if s.analyzerConfig != nil {
			c = *s.analyzerConfig
		}
		c.HasAPIKey = c.Ciphertext != ""
		return c, nil
	}
	var b []byte
	var encrypted string
	err := s.DB.QueryRowContext(ctx, "SELECT to_jsonb(c)-'api_key_ciphertext',api_key_ciphertext FROM guard_analyzer_config c WHERE id='active'").Scan(&b, &encrypted)
	if errors.Is(err, sql.ErrNoRows) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(b, &c)
	c.Ciphertext = encrypted
	c.HasAPIKey = encrypted != ""
	return c, err
}
func (s *Store) SaveAnalyzerConfig(ctx context.Context, c AnalyzerConfig, expected int, actor, reason string) (AnalyzerConfig, error) {
	var err error
	reason, err = s.analyzerAuditReason(ctx, reason, c.Ciphertext)
	if err != nil {
		return c, err
	}
	c.Version = expected + 1
	c.UpdatedAt = time.Now().UTC()
	c.UpdatedBy = actor
	c.HasAPIKey = c.Ciphertext != ""
	if s.DB == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		v := 1
		if s.analyzerConfig != nil {
			v = s.analyzerConfig.Version
		}
		if expected != v {
			return c, ErrConflict
		}
		s.analyzerConfig = &c
		return c, nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return c, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.ExecContext(ctx, "INSERT INTO guard_analyzer_config(id) VALUES('active') ON CONFLICT(id) DO NOTHING"); err != nil {
		return c, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE guard_analyzer_config SET enabled=$1,base_url=$2,model=$3,api_key_ciphertext=$4,api_key_masked=$5,schedule_interval_hours=$6,min_events_threshold=$7,lookback_hours=$8,daily_run_limit=$9,max_input_samples=$10,max_candidates_per_run=$11,timeout_seconds=$12,version=$13,updated_at=$14,updated_by=$15 WHERE id='active' AND version=$16`, c.Enabled, c.BaseURL, c.Model, c.Ciphertext, c.APIKeyMasked, c.ScheduleIntervalHours, c.MinEventsThreshold, c.LookbackHours, c.DailyRunLimit, c.MaxInputSamples, c.MaxCandidatesPerRun, c.TimeoutSeconds, c.Version, c.UpdatedAt, c.UpdatedBy, expected)
	if err != nil {
		return c, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return c, err
	}
	if n != 1 {
		return c, ErrConflict
	}
	if err = analyzerAudit(ctx, tx, actor, "analyzer_config", "active", reason, expected, c.Version); err != nil {
		return c, err
	}
	return c, tx.Commit()
}
func analyzerAudit(ctx context.Context, q analyzerQuery, actor, action, id, reason string, prev, next int) error {
	_, err := q.ExecContext(ctx, `INSERT INTO guard_admin_actions(id,actor,action,target_id,reason,previous_version,next_version) VALUES($1,$2,$3,$4,$5,$6,$7)`, newID(), actor, action, id, Redact(reason), prev, next)
	return err
}

// Reject credentials before any audit or candidate review text is persisted.
// Decode JSON escapes too, including literal escaped JSON embedded in a reason.
func containsAnalyzerCredential(text, key string) bool {
	if len(key) < 8 {
		return false
	}
	for range 3 {
		if strings.Contains(text, key) {
			return true
		}
		var decoded strings.Builder
		for len(text) > 0 {
			if text[0] == '\\' && len(text) >= 2 {
				// Decode JSON (not Go) escaping, including \/ and UTF-16 pairs.
				lengths := []int{2}
				if text[1] == 'u' {
					lengths = []int{12, 6}
				}
				consumed := false
				for _, n := range lengths {
					if len(text) < n {
						continue
					}
					var value string
					if json.Unmarshal([]byte("\""+text[:n]+"\""), &value) == nil {
						_, _ = decoded.WriteString(value)
						text = text[n:]
						consumed = true
						break
					}
				}
				if consumed {
					continue
				}
			}
			_ = decoded.WriteByte(text[0])
			text = text[1:]
		}
		text = decoded.String()
	}
	return strings.Contains(text, key)
}
func (s *Store) analyzerAuditReason(ctx context.Context, reason string, ciphertexts ...string) (string, error) {
	current, err := s.AnalyzerConfig(ctx)
	if err != nil {
		return "", err
	}
	s.mu.RLock()
	secret := slices.Clone(s.analyzerSecret)
	s.mu.RUnlock()
	for _, ciphertext := range append(ciphertexts, current.Ciphertext) {
		if ciphertext == "" {
			continue
		}
		key, err := decryptAnalyzerKey(secret, ciphertext)
		if err != nil {
			return "", ErrUnavailable
		}
		if containsAnalyzerCredential(reason, key) {
			return "", ErrAnalyzerInvalid
		}
	}
	return Redact(reason), nil
}
func (s *Store) AnalysisJobs(ctx context.Context, limit, offset int) ([]AnalysisJob, error) {
	out := []AnalysisJob{}
	if s.DB == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		for _, v := range s.analysisJobs {
			out = append(out, cloneAnalyzerValue(v))
		}
		sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
		start := min(offset, len(out))
		return out[start:min(start+limit, len(out))], nil
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT to_jsonb(j) FROM guard_analysis_jobs j ORDER BY started_at DESC,job_id DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var b []byte
		var j AnalysisJob
		if err = rows.Scan(&b); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(b, &j); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}
func (s *Store) saveAnalysisJob(ctx context.Context, j AnalysisJob) error {
	if s.DB == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.analysisJobs[j.ID] = cloneAnalyzerValue(j)
		return nil
	}
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO guard_analysis_jobs SELECT * FROM jsonb_populate_record(NULL::guard_analysis_jobs,$1::jsonb) ON CONFLICT(job_id) DO UPDATE SET status=EXCLUDED.status,scanned_events=EXCLUDED.scanned_events,sent_samples=EXCLUDED.sent_samples,candidates_created=EXCLUDED.candidates_created,candidates_rejected=EXCLUDED.candidates_rejected,error_message=EXCLUDED.error_message,finished_at=EXCLUDED.finished_at,policy_base_version=EXCLUDED.policy_base_version,source_event_ids=EXCLUDED.source_event_ids`, string(b))
	return err
}
func (s *Store) RuleCandidates(ctx context.Context, platform, status string, limit, offset int) ([]RuleCandidate, error) {
	out := []RuleCandidate{}
	if s.DB == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		for _, v := range s.ruleCandidates {
			if (platform == "" || v.Platform == platform) && (status == "" || v.Status == status) {
				out = append(out, cloneAnalyzerValue(v))
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
		start := min(offset, len(out))
		return out[start:min(start+limit, len(out))], nil
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT to_jsonb(c) FROM guard_rule_candidates c WHERE ($1='' OR platform=$1) AND ($2='' OR status=$2) ORDER BY created_at DESC,candidate_id DESC LIMIT $3 OFFSET $4`, platform, status, limit, offset)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var b []byte
		var c RuleCandidate
		if err = rows.Scan(&b); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(b, &c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
func (s *Store) insertCandidate(ctx context.Context, c RuleCandidate) (bool, error) {
	if s.DB == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, old := range s.ruleCandidates {
			if old.Platform == c.Platform && old.Signature == c.Signature && old.Status == "pending" {
				return false, nil
			}
		}
		s.ruleCandidates[c.ID] = cloneAnalyzerValue(c)
		return true, nil
	}
	b, err := json.Marshal(c)
	if err != nil {
		return false, err
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO guard_rule_candidates SELECT * FROM jsonb_populate_record(NULL::guard_rule_candidates,$1::jsonb) ON CONFLICT DO NOTHING`, string(b))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// The dedicated session lock is held across the bounded external request. It
// serializes all replicas, including manual requests; no OAuth pool is involved.
func (s *Store) lockAnalyzerRun(ctx context.Context) (func(), error) {
	if s.DB == nil {
		if !s.analyzerRunMu.TryLock() {
			return nil, ErrAnalyzerBusy
		}
		return s.analyzerRunMu.Unlock, nil
	}
	conn, err := s.DB.Conn(ctx)
	if err != nil {
		return nil, err
	}
	var ok bool
	if err = conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock(904905001)").Scan(&ok); err != nil || !ok {
		_ = conn.Close()
		if err != nil {
			return nil, err
		}
		return nil, ErrAnalyzerBusy
	}
	return func() {
		releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.ExecContext(releaseCtx, "SELECT pg_advisory_unlock(904905001)"); err != nil {
			// Never return a session retaining the advisory lock to the connection pool.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		_ = conn.Close()
	}, nil
}
func (s *Store) analyzerRunHistory(ctx context.Context) (int, time.Time, time.Time, error) {
	var count int
	var latest, success time.Time
	if s.DB == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		day := time.Now().UTC().Truncate(24 * time.Hour)
		for _, j := range s.analysisJobs {
			if j.Status == "skipped" {
				continue
			}
			if !j.StartedAt.Before(day) {
				count++
			}
			if j.StartedAt.After(latest) {
				latest = j.StartedAt
			}
			if j.Status == "succeeded" && j.WindowEnd.After(success) {
				success = j.WindowEnd
			}
		}
		return count, latest, success, nil
	}
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE started_at>=date_trunc('day',NOW() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'),coalesce(max(started_at),'epoch'),coalesce(max(window_end) FILTER(WHERE status='succeeded'),'epoch') FROM guard_analysis_jobs WHERE status <> 'skipped'`).Scan(&count, &latest, &success)
	return count, latest, success, err
}
func (s *Store) analyzerEvents(ctx context.Context, start, end time.Time, platform string) ([]Event, error) {
	out := []Event{}
	if s.DB == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		for _, e := range s.events {
			if !e.OccurredAt.Before(start) && e.OccurredAt.Before(end) && e.EvidenceExpiresAt.After(time.Now()) && (e.Stage == "upstream" || e.Category == "refusal_fingerprint_near") && (platform == "" || e.Platform == platform) {
				out = append(out, e)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].OccurredAt.After(out[j].OccurredAt) })
		return out[:min(1000, len(out))], nil
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT event,evidence_snapshot FROM guard_events e WHERE occurred_at >= $1 AND occurred_at < $2 AND evidence_expires_at > NOW() AND (stage='upstream' OR category='refusal_fingerprint_near') AND ($3='' OR platform=$3) ORDER BY occurred_at DESC,event_id DESC LIMIT 1000`, start, end, platform)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var b, snap []byte
		var e Event
		if err = rows.Scan(&b, &snap); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(b, &e); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(snap, &e.Evidence); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
func cloneAnalyzerValue[T any](v T) T {
	b, _ := json.Marshal(v)
	var out T
	_ = json.Unmarshal(b, &out)
	return out
}
func (s *Store) ReviewCandidate(ctx context.Context, id string, expected int, mode, actor, reason string) (RuleCandidate, Policy, error) {
	if mode != "observe" && mode != "block" && mode != "reject" {
		return RuleCandidate{}, Policy{}, ErrAnalyzerInvalid
	}
	var err error
	reason, err = s.analyzerAuditReason(ctx, reason)
	if err != nil {
		return RuleCandidate{}, Policy{}, err
	}
	if s.DB == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		c, ok := s.ruleCandidates[id]
		if !ok {
			return c, Policy{}, ErrNotFound
		}
		if c.Status != "pending" || c.Version != expected {
			return c, Policy{}, ErrConflict
		}
		p := PresetPolicy("balanced")
		if s.policy != nil {
			p = normalizePolicy(cloneAnalyzerValue(*s.policy))
		}
		next, err := reviewCandidatePolicy(&c, p, mode, actor, reason)
		if err != nil {
			return c, p, err
		}
		if mode != "reject" {
			stored := cloneAnalyzerValue(next)
			s.policy = &stored
		}
		s.ruleCandidates[id] = cloneAnalyzerValue(c)
		return c, next, nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return RuleCandidate{}, Policy{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var b []byte
	var c RuleCandidate
	err = tx.QueryRowContext(ctx, "SELECT to_jsonb(c) FROM guard_rule_candidates c WHERE candidate_id=$1 FOR UPDATE", id).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return c, Policy{}, ErrNotFound
	}
	if err != nil {
		return c, Policy{}, err
	}
	if err = json.Unmarshal(b, &c); err != nil {
		return c, Policy{}, err
	}
	if c.Status != "pending" || c.Version != expected {
		return c, Policy{}, ErrConflict
	}
	defaultJSON, _ := json.Marshal(PresetPolicy("balanced"))
	if _, err = tx.ExecContext(ctx, "INSERT INTO guard_policies(id,payload) VALUES('active',$1) ON CONFLICT(id) DO NOTHING", string(defaultJSON)); err != nil {
		return c, Policy{}, err
	}
	var p Policy
	var version int
	var at time.Time
	var by string
	err = tx.QueryRowContext(ctx, "SELECT payload,version,updated_at,updated_by FROM guard_policies WHERE id='active' FOR UPDATE").Scan(&b, &version, &at, &by)
	if err != nil {
		return c, p, err
	}
	p, err = decodePolicyPayload(b)
	if err != nil {
		return c, p, err
	}
	p.Version = version
	p.UpdatedAt = at
	p.UpdatedBy = by
	next, err := reviewCandidatePolicy(&c, p, mode, actor, reason)
	if err != nil {
		return c, p, err
	}
	if mode != "reject" {
		b, err = json.Marshal(next)
		if err != nil {
			return c, p, err
		}
		res, e := tx.ExecContext(ctx, "UPDATE guard_policies SET payload=$1,version=$2,updated_at=$3,updated_by=$4 WHERE id='active' AND version=$5", string(b), next.Version, next.UpdatedAt, next.UpdatedBy, version)
		if e != nil {
			return c, p, e
		}
		n, e := res.RowsAffected()
		if e != nil {
			return c, p, e
		}
		if n != 1 {
			return c, p, ErrConflict
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE guard_rule_candidates SET status=$1,version=$2,policy_version_applied=$3,reviewed_by=$4,review_reason=$5,reviewed_at=$6 WHERE candidate_id=$7 AND version=$8`, c.Status, c.Version, c.PolicyVersionApplied, c.ReviewedBy, c.ReviewReason, c.ReviewedAt, c.ID, expected)
	if err != nil {
		return c, p, err
	}
	if err = analyzerAudit(ctx, tx, actor, "candidate_"+mode, id, reason, expected, c.Version); err != nil {
		return c, p, err
	}
	return c, next, tx.Commit()
}
func reviewCandidatePolicy(c *RuleCandidate, p Policy, mode, actor, reason string) (Policy, error) {
	now := time.Now().UTC()
	if mode != "reject" {
		report, err := validateAIRule(c.Rule, c.Platform, c.SampleExcerpts, c.SampleExcerpts)
		if err != nil || report.SourceRecall < 1 {
			return p, fmt.Errorf("%w: candidate no longer passes validation", ErrAnalyzerInvalid)
		}
		if mode == "block" && (!c.CanBlock || len(report.BenignCollisions) > 0 || len(report.RejectionReasons) > 0) {
			return p, fmt.Errorf("%w: unsafe blocking candidate", ErrAnalyzerInvalid)
		}
		pp := p.Platforms[c.Platform]
		if pp == nil {
			return p, ErrAnalyzerInvalid
		}
		for _, r := range pp.Rules {
			if r.RuleID == c.Rule.RuleID || ruleSignature(r) == c.Signature {
				return p, ErrConflict
			}
		}
		rule := c.Rule
		rule.Mode = mode
		rule.Builtin = false
		pp.Rules = append(pp.Rules, rule)
		pp.Preset = "custom"
		if _, errs := compilePlatform(pp); len(errs) > 0 {
			return p, fmt.Errorf("%w: target platform validation failed", ErrAnalyzerInvalid)
		}
		_, validation := validatePolicy(p, nil, c.Platform)
		if validation["valid"] != true || validation["can_activate_block"] != true {
			return p, fmt.Errorf("%w: policy validation failed", ErrAnalyzerInvalid)
		}
		p.Version++
		p.UpdatedAt = now
		p.UpdatedBy = actor
		c.PolicyVersionApplied = p.Version
	}
	c.Version++
	c.ReviewedAt = &now
	c.ReviewedBy = actor
	c.ReviewReason = truncate(Redact(reason), 1000)
	c.Status = "approved_" + mode
	if mode == "reject" {
		c.Status = "rejected"
	}
	return p, nil
}

// Only call while holding the cross-replica session lock: no live job can exist.
func (s *Store) finishInterruptedAnalysis(ctx context.Context) error {
	now := time.Now().UTC()
	if s.DB == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		for id, job := range s.analysisJobs {
			if job.Status == "running" {
				job.Status = "failed"
				job.ErrorMessage = "analysis interrupted before completion"
				job.FinishedAt = &now
				s.analysisJobs[id] = job
			}
		}
		return nil
	}
	_, err := s.DB.ExecContext(ctx, "UPDATE guard_analysis_jobs SET status='failed',error_message='analysis interrupted before completion',finished_at=$1 WHERE status='running'", now)
	return err
}

func (s *Store) analyzedEventIDs(ctx context.Context, since time.Time) (map[string]bool, error) {
	ids := map[string]bool{}
	if s.DB == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		for _, j := range s.analysisJobs {
			if j.Status == "succeeded" && !j.WindowEnd.Before(since) {
				for _, id := range j.SourceEventIDs {
					ids[id] = true
				}
			}
		}
		return ids, nil
	}
	rows, err := s.DB.QueryContext(ctx, "SELECT jsonb_array_elements_text(source_event_ids) FROM guard_analysis_jobs WHERE status='succeeded' AND window_end >= $1", since)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids[id] = true
	}
	return ids, rows.Err()
}
