package roamguard

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

type PolicyThresholds struct {
	DistillRefusalLimit      int    `json:"distill_refusal_limit"`
	DistillWindowSeconds     int    `json:"distill_window_seconds"`
	DenyTTLSeconds           int    `json:"deny_ttl_seconds"`
	SimhashMode              string `json:"simhash_mode"`
	SimhashBurstLimit        int    `json:"simhash_burst_limit"`
	SimhashBurstRPM          int    `json:"simhash_burst_rpm"`
	SimhashSimilarityPercent int    `json:"simhash_similarity_percent"`
	TaintReplayMode          string `json:"taint_replay_mode"`
	TenantCap                int    `json:"tenant_cap"`
}
type PolicyRule struct {
	RuleID         string   `json:"rule_id"`
	Name           string   `json:"name"`
	Category       string   `json:"category"`
	Mode           string   `json:"mode"`
	Builtin        bool     `json:"builtin"`
	MatchType      string   `json:"match_type"`
	Pattern        string   `json:"pattern"`
	ActionKeywords []string `json:"action_keywords"`
	TargetKeywords []string `json:"target_keywords"`
	MaxDistance    int      `json:"max_distance"`
	Description    string   `json:"description"`
}
type Policy struct {
	Version           int              `json:"version"`
	UpdatedAt         time.Time        `json:"updated_at"`
	UpdatedBy         string           `json:"updated_by"`
	Preset            string           `json:"preset"`
	Thresholds        PolicyThresholds `json:"thresholds"`
	Rules             []PolicyRule     `json:"rules"`
	BenignCorpusCount int              `json:"benign_corpus_count"`
}
type compiledPolicy struct {
	Policy   Policy
	Patterns map[string]*regexp.Regexp
}
type policyCache struct {
	compiled *compiledPolicy
	checked  time.Time
}

// cache pointer publishes a complete immutable snapshot; no mutable Config races.
type policyState struct{ cache atomic.Pointer[policyCache] }

func PresetPolicy(preset string) Policy {
	t := PolicyThresholds{3, 600, 1800, "block", 60, 30, 90, "block", 2}
	mode := "block"
	if preset == "lenient" {
		t = PolicyThresholds{5, 600, 900, "observe", 100, 50, 92, "block", 2}
		mode = "observe"
	}
	if preset == "strict" {
		t = PolicyThresholds{2, 600, 3600, "block", 30, 15, 85, "block", 1}
	}
	return Policy{Version: 1, UpdatedAt: time.Unix(0, 0).UTC(), UpdatedBy: "system", Preset: preset, Thresholds: t, BenignCorpusCount: len(benignCorpus), Rules: []PolicyRule{{RuleID: "hidden_reasoning_extraction_v1", Name: "Hidden reasoning extraction", Category: "reasoning_extraction", Mode: mode, Builtin: true, MatchType: "regex", Pattern: extraction.String(), ActionKeywords: []string{}, TargetKeywords: []string{}, MaxDistance: 60, Description: "Explicit requests for private reasoning traces"}}}
}
func compilePolicy(p Policy) (*compiledPolicy, []string) {
	errors := []string{}
	out := &compiledPolicy{Policy: p, Patterns: map[string]*regexp.Regexp{}}
	if p.Preset != "lenient" && p.Preset != "balanced" && p.Preset != "strict" && p.Preset != "custom" {
		errors = append(errors, "invalid preset")
	}
	t := p.Thresholds
	if t.DistillRefusalLimit < 1 || t.DistillRefusalLimit > 100 || t.DistillWindowSeconds < 60 || t.DistillWindowSeconds > 86400 || t.DenyTTLSeconds < 60 || t.DenyTTLSeconds > 604800 || t.TenantCap < 1 || t.TenantCap > 100 || t.SimhashBurstLimit < 1 || t.SimhashBurstLimit > 10000 || t.SimhashBurstRPM < 1 || t.SimhashBurstRPM > 10000 || t.SimhashSimilarityPercent < 1 || t.SimhashSimilarityPercent > 100 {
		errors = append(errors, "threshold out of bounds")
	}
	validMode := func(s string) bool { return s == "off" || s == "observe" || s == "block" }
	if !validMode(t.SimhashMode) || (t.TaintReplayMode != "observe" && t.TaintReplayMode != "block") {
		errors = append(errors, "invalid threshold mode")
	}
	if len(p.Rules) > 100 {
		errors = append(errors, "maximum 100 rules")
		return out, errors
	}
	seen := map[string]bool{}
	for _, r := range p.Rules {
		if r.RuleID == "" || seen[r.RuleID] || len(r.RuleID) > 100 || r.Category == "" || !validMode(r.Mode) {
			errors = append(errors, "invalid/duplicate rule: "+r.RuleID)
			continue
		}
		seen[r.RuleID] = true
		pattern := r.Pattern
		if r.MatchType == "keyword_pair" {
			if r.MaxDistance < 10 || r.MaxDistance > 300 || len(r.ActionKeywords) == 0 || len(r.TargetKeywords) == 0 || len(r.ActionKeywords) > 30 || len(r.TargetKeywords) > 30 {
				errors = append(errors, "invalid keyword pair: "+r.RuleID)
				continue
			}
			quote := func(xs []string) (string, bool) {
				out := []string{}
				for _, x := range xs {
					if strings.TrimSpace(x) == "" || len(x) > 300 {
						return "", false
					}
					out = append(out, regexp.QuoteMeta(x))
				}
				return "(?:" + strings.Join(out, "|") + ")", true
			}
			a, ok := quote(r.ActionKeywords)
			b, ok2 := quote(r.TargetKeywords)
			if !ok || !ok2 {
				errors = append(errors, "invalid keyword: "+r.RuleID)
				continue
			}
			gap := fmt.Sprintf(".{0,%d}", r.MaxDistance)
			pattern = "(?is)(?:" + a + gap + b + "|" + b + gap + a + ")"
		} else if r.MatchType != "regex" {
			errors = append(errors, "invalid match type: "+r.RuleID)
			continue
		}
		if len(pattern) == 0 || len(pattern) > 16000 {
			errors = append(errors, "invalid pattern size: "+r.RuleID)
			continue
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			errors = append(errors, "invalid regex: "+r.RuleID+": "+err.Error())
			continue
		}
		out.Patterns[r.RuleID] = re
	}
	return out, errors
}
func (s *Store) LoadPolicy(ctx context.Context) (Policy, error) {
	if s.DB == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if s.policy == nil {
			return PresetPolicy("balanced"), nil
		}
		b, _ := json.Marshal(s.policy)
		var p Policy
		_ = json.Unmarshal(b, &p)
		return p, nil
	}
	var b []byte
	var v int
	var at time.Time
	var by string
	err := s.DB.QueryRowContext(ctx, "SELECT version,updated_at,updated_by,payload FROM guard_policies WHERE id='active'").Scan(&v, &at, &by, &b)
	if err == sql.ErrNoRows {
		return PresetPolicy("balanced"), nil
	}
	if err != nil {
		return Policy{}, err
	}
	var p Policy
	if err = json.Unmarshal(b, &p); err != nil {
		return p, err
	}
	p.Version = v
	p.UpdatedAt = at
	p.UpdatedBy = by
	p.BenignCorpusCount = len(benignCorpus)
	return p, nil
}
func (s *Store) SavePolicy(ctx context.Context, p Policy, expected int, reason, actor string) (Policy, error) {
	p.Version = expected + 1
	p.UpdatedAt = time.Now().UTC()
	p.UpdatedBy = actor
	p.BenignCorpusCount = len(benignCorpus)
	b, err := json.Marshal(p)
	if err != nil {
		return p, err
	}
	if s.DB == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		v := 1
		if s.policy != nil {
			v = s.policy.Version
		}
		if v != expected {
			return p, ErrConflict
		}
		var clone Policy
		_ = json.Unmarshal(b, &clone)
		s.policy = &clone
		return p, nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return p, err
	}
	defer tx.Rollback()
	// Materialize the default row inside the same transaction before CAS.
	d, _ := json.Marshal(PresetPolicy("balanced"))
	if _, err = tx.ExecContext(ctx, "INSERT INTO guard_policies(id,payload) VALUES('active',$1) ON CONFLICT(id) DO NOTHING", string(d)); err != nil {
		return p, err
	}
	result, err := tx.ExecContext(ctx, "UPDATE guard_policies SET version=$1,updated_at=$2,updated_by=$3,payload=$4 WHERE id='active' AND version=$5", p.Version, p.UpdatedAt, p.UpdatedBy, string(b), expected)
	if err != nil {
		return p, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return p, err
	}
	if n != 1 {
		return p, ErrConflict
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO guard_admin_actions(id,actor,action,target_id,reason,previous_version,next_version) VALUES($1,$2,'policy_update','active',$3,$4,$5)", newID(), actor, reason, expected, p.Version); err != nil {
		return p, err
	}
	return p, tx.Commit()
}
func (r *Runtime) currentPolicy(ctx context.Context) (*compiledPolicy, error) {
	if cached := r.policy.cache.Load(); cached != nil && time.Since(cached.checked) < 5*time.Second {
		return cached.compiled, nil
	}
	r.policyMu.Lock()
	defer r.policyMu.Unlock()
	cached := r.policy.cache.Load()
	if cached != nil && time.Since(cached.checked) < 5*time.Second {
		return cached.compiled, nil
	}
	p, err := r.Store.LoadPolicy(ctx)
	if err != nil {
		return nil, err
	}
	c, errs := compilePolicy(p)
	if len(errs) > 0 {
		return nil, fmt.Errorf("stored policy invalid: %v", errs)
	}
	r.policy.cache.Store(&policyCache{c, time.Now()})
	return c, nil
}
func (r *Runtime) policyThresholds() PolicyThresholds {
	c := r.policy.cache.Load()
	if c != nil {
		return c.compiled.Policy.Thresholds
	}
	t := PresetPolicy("balanced").Thresholds
	// Preserve explicit startup configuration until the first database refresh.
	t.TenantCap = r.Config.TenantCap
	t.SimhashBurstLimit = r.Config.BurstLimit
	t.SimhashBurstRPM = r.Config.BurstRPM
	t.DistillWindowSeconds = int(r.Config.Window.Seconds())
	t.DenyTTLSeconds = int(r.Config.DenyTTL.Seconds())
	return t
}
