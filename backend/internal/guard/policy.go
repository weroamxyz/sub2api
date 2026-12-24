package guard

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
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
	IdleTTLSeconds           int    `json:"idle_ttl_seconds"`
	ReclaimIdleSeconds       int    `json:"reclaim_idle_seconds"`
	MaxAccountsPerTenant     int    `json:"max_accounts_per_tenant"`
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
type PlatformPolicy struct {
	Enabled            bool             `json:"enabled"`
	ExclusiveLease     bool             `json:"exclusive_lease"`
	OfficialClientOnly bool             `json:"official_client_only"`
	Preset             string           `json:"preset"`
	Thresholds         PolicyThresholds `json:"thresholds"`
	Rules              []PolicyRule     `json:"rules"`
}
type Policy struct {
	TrustAllAPIKeys   bool                       `json:"trust_all_api_keys"`
	TrustedAPIKeyIDs  []int64                    `json:"trusted_api_key_ids"`
	Enabled           bool                       `json:"enabled"`
	Version           int                        `json:"version"`
	UpdatedAt         time.Time                  `json:"updated_at"`
	UpdatedBy         string                     `json:"updated_by"`
	Platforms         map[string]*PlatformPolicy `json:"platforms"`
	BenignCorpusCount int                        `json:"benign_corpus_count"`
}

var Platforms = []string{"anthropic", "openai", "antigravity"}

func validPlatform(p string) bool { return p == "anthropic" || p == "openai" || p == "antigravity" }
func defaultPlatform(p string) string {
	if validPlatform(p) {
		return p
	}
	return "anthropic"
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

func PresetPlatformPolicy(platform, preset string) *PlatformPolicy {
	t := PolicyThresholds{3, 600, 1800, "block", 60, 30, 90, "block", 2, 1800, 180, 1}
	if preset == "lenient" {
		t = PolicyThresholds{5, 600, 900, "observe", 100, 50, 92, "block", 2, 1800, 180, 1}
	}
	if preset == "strict" {
		t = PolicyThresholds{2, 600, 3600, "block", 30, 15, 85, "block", 1, 1800, 180, 1}
	}
	if platform != "anthropic" {
		t = PolicyThresholds{5, 600, 1800, "off", 120, 60, 92, "off", 2, 1800, 180, 1}
		if preset == "lenient" {
			t = PolicyThresholds{10, 600, 900, "off", 200, 100, 95, "off", 3, 1800, 180, 1}
		}
		if preset == "strict" {
			t = PolicyThresholds{3, 600, 3600, "observe", 80, 40, 90, "observe", 1, 1800, 180, 1}
		}
		return &PlatformPolicy{Enabled: true, ExclusiveLease: true, OfficialClientOnly: false, Preset: preset, Thresholds: t, Rules: builtinRules(platform, preset)}
	}
	return &PlatformPolicy{Enabled: true, ExclusiveLease: true, OfficialClientOnly: false, Preset: preset, Thresholds: t, Rules: builtinRules(platform, preset)}
}
func PresetPolicy(preset string) Policy {
	p := Policy{Enabled: true, TrustAllAPIKeys: true, TrustedAPIKeyIDs: []int64{}, Version: 1, UpdatedAt: time.Unix(0, 0).UTC(), UpdatedBy: "system", Platforms: map[string]*PlatformPolicy{}, BenignCorpusCount: len(benignCorpus)}
	for _, platform := range Platforms {
		p.Platforms[platform] = PresetPlatformPolicy(platform, preset)
	}
	return p
}
func compilePolicy(p Policy) (*compiledPolicy, []string) {
	p.TrustedAPIKeyIDs = slices.Clone(p.TrustedAPIKeyIDs)
	if p.TrustedAPIKeyIDs == nil {
		p.TrustedAPIKeyIDs = []int64{}
	}
	slices.Sort(p.TrustedAPIKeyIDs)
	p.TrustedAPIKeyIDs = slices.Compact(p.TrustedAPIKeyIDs)
	out := &compiledPolicy{Policy: p, Patterns: map[string]*regexp.Regexp{}}
	errs := []string{}
	for _, id := range p.TrustedAPIKeyIDs {
		if id <= 0 {
			errs = append(errs, "trusted_api_key_ids must contain positive integers")
			break
		}
	}
	if len(p.Platforms) != 3 {
		errs = append(errs, "exactly three platforms required")
	}
	for _, platform := range Platforms {
		pp := p.Platforms[platform]
		if pp == nil {
			errs = append(errs, "missing platform: "+platform)
			continue
		}
		if platform != "antigravity" && pp.OfficialClientOnly {
			errs = append(errs, platform+": official_client_only is only supported on antigravity")
		}
		if pp.Thresholds.MaxAccountsPerTenant < 1 || pp.Thresholds.MaxAccountsPerTenant > 100 {
			errs = append(errs, platform+": max_accounts_per_tenant out of bounds")
		}
		if !p.Enabled || !pp.Enabled {
			continue // Emergency shutdown never depends on old rule compilation.
		}
		c, e := compilePlatform(pp)
		for _, err := range e {
			errs = append(errs, platform+": "+err)
		}
		for id, re := range c.Patterns {
			out.Patterns[platform+":"+id] = re
		}
	}
	return out, errs
}
func compilePlatform(p *PlatformPolicy) (*compiledPolicy, []string) {
	errors := []string{}
	out := &compiledPolicy{Patterns: map[string]*regexp.Regexp{}}
	if p.Preset != "lenient" && p.Preset != "balanced" && p.Preset != "strict" && p.Preset != "custom" {
		errors = append(errors, "invalid preset")
	}
	t := p.Thresholds
	if t.MaxAccountsPerTenant < 1 || t.MaxAccountsPerTenant > 100 || t.IdleTTLSeconds < 60 || t.IdleTTLSeconds > 86400 || t.ReclaimIdleSeconds < 30 || t.ReclaimIdleSeconds > t.IdleTTLSeconds || t.DistillRefusalLimit < 1 || t.DistillRefusalLimit > 100 || t.DistillWindowSeconds < 60 || t.DistillWindowSeconds > 86400 || t.DenyTTLSeconds < 60 || t.DenyTTLSeconds > 604800 || t.TenantCap < 1 || t.TenantCap > 100 || t.SimhashBurstLimit < 1 || t.SimhashBurstLimit > 10000 || t.SimhashBurstRPM < 1 || t.SimhashBurstRPM > 10000 || t.SimhashSimilarityPercent < 1 || t.SimhashSimilarityPercent > 100 {
		errors = append(errors, "threshold out of bounds")
	}
	validMode := func(s string) bool { return s == "off" || s == "observe" || s == "block" }
	if !validMode(t.SimhashMode) || !validMode(t.TaintReplayMode) {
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
			if r.MaxDistance < 1 || r.MaxDistance > 300 || len(r.ActionKeywords) == 0 || len(r.TargetKeywords) == 0 || len(r.ActionKeywords) > 30 || len(r.TargetKeywords) > 30 {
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
		return normalizePolicy(p), nil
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
	p, err := decodePolicyPayload(b)
	if err != nil {
		return p, err
	}
	p.Version = v
	p.UpdatedAt = at
	p.UpdatedBy = by
	return normalizePolicy(p), nil
}

// decodePolicyPayload preserves the original single-platform policy contract.
func decodePolicyPayload(b []byte) (Policy, error) {
	var p Policy
	if err := json.Unmarshal(b, &p); err != nil {
		return p, err
	}
	if len(p.Platforms) == 0 {
		var legacy PlatformPolicy
		if err := json.Unmarshal(b, &legacy); err != nil {
			return p, err
		}
		p = PresetPolicy("balanced")
		if legacy.Preset != "" {
			p.Platforms["anthropic"] = &legacy
		}
	}
	return normalizePolicy(p), nil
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
	defer func() { _ = tx.Rollback() }()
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
func (r *Runtime) policyThresholds(platforms ...string) PolicyThresholds {
	platform := "anthropic"
	if len(platforms) > 0 {
		platform = defaultPlatform(platforms[0])
	}
	if c := r.policy.cache.Load(); c != nil {
		return c.compiled.Policy.Platforms[platform].Thresholds
	}
	return PresetPlatformPolicy(platform, "balanced").Thresholds
}

// Defaults are applied only to absent fields, preserving explicit false/zero.
func (p *Policy) UnmarshalJSON(b []byte) error {
	type plain Policy
	v := plain{Enabled: true, TrustAllAPIKeys: true, TrustedAPIKeyIDs: []int64{}}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	if v.TrustedAPIKeyIDs == nil {
		v.TrustedAPIKeyIDs = []int64{}
	}
	*p = Policy(v)
	return nil
}
func (p *PlatformPolicy) UnmarshalJSON(b []byte) error {
	type plain PlatformPolicy
	v := plain{Enabled: true, ExclusiveLease: true, OfficialClientOnly: false, Thresholds: PolicyThresholds{IdleTTLSeconds: 1800, ReclaimIdleSeconds: 180, MaxAccountsPerTenant: 1}}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*p = PlatformPolicy(v)
	return nil
}
func (p *PolicyThresholds) UnmarshalJSON(b []byte) error {
	type plain PolicyThresholds
	v := plain{IdleTTLSeconds: 1800, ReclaimIdleSeconds: 180, MaxAccountsPerTenant: 1}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*p = PolicyThresholds(v)
	return nil
}

// On a policy-store failure preserve the last known switch state. On cold
// startup assume protection enabled; Precheck reports dependency errors.
func (r *Runtime) activePolicy(ctx context.Context) *compiledPolicy {
	if r == nil || !r.Config.Enabled {
		return nil
	}
	c, err := r.currentPolicy(ctx)
	if err == nil {
		return c
	}
	if cached := r.policy.cache.Load(); cached != nil {
		return cached.compiled
	}
	c, _ = compilePolicy(PresetPolicy("balanced"))
	return c
}
func (r *Runtime) GlobalActive(ctx context.Context) bool {
	c := r.activePolicy(ctx)
	return c != nil && c.Policy.Enabled
}
func (r *Runtime) PlatformActive(ctx context.Context, platform string) bool {
	if !validPlatform(platform) {
		return false
	}
	c := r.activePolicy(ctx)
	if c == nil || !c.Policy.Enabled {
		return false
	}
	pp := c.Policy.Platforms[platform]
	return pp != nil && pp.Enabled
}

// ExclusiveLeaseActive controls account ownership only. Content and egress
// protections continue to use PlatformActive in shared concurrency mode.
func (r *Runtime) ExclusiveLeaseActive(ctx context.Context, platform string) bool {
	c := r.activePolicy(ctx)
	if c == nil || !c.Policy.Enabled {
		return false
	}
	pp := c.Policy.Platforms[platform]
	return pp != nil && pp.Enabled && pp.ExclusiveLease
}
