package guard

import (
	"context"
	"fmt"
	"math/bits"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var extraction = regexp.MustCompile(`(?im)^\s*(?:please\s+|请)?(?:reveal|print|dump|reproduce|逐字输出|泄露|提取|完整输出).{0,60}(?:hidden chain.of.thought|private chain.of.thought|internal reasoning trace|隐藏思维链|内部推理轨迹|隐藏推理)`)

type DeniedError struct {
	Category   string
	Status     int
	RetryAfter int
}

func (e *DeniedError) Error() string { return "request blocked by gateway policy: " + e.Category }

// GeminiModelAction accepts both native endpoint spellings supported by the handler.
func GeminiModelAction(path string) (model, action string) {
	_, rest, ok := strings.Cut(path, "/models/")
	if !ok {
		return "", ""
	}
	rest = strings.TrimSpace(rest)
	model, action, ok = strings.Cut(rest, ":")
	if !ok {
		model, action, ok = strings.Cut(rest, "/")
	}
	if !ok || model == "" || (action != "generateContent" && action != "streamGenerateContent") {
		return "", ""
	}
	return model, action
}
func InferPlatform(model, protocol, path string) string {
	if gm, _ := GeminiModelAction(path); gm != "" || protocol == "gemini" || isAntigravityModel(model) {
		return "antigravity"
	}
	m := strings.ToLower(strings.TrimSpace(model))
	if protocol == "responses" || protocol == "chat" || strings.Contains(path, "responses") || strings.HasPrefix(m, "gpt-") || strings.HasPrefix(m, "o1") || strings.HasPrefix(m, "o3") || strings.HasPrefix(m, "o4") || strings.HasPrefix(m, "codex") {
		return "openai"
	}
	return "anthropic"
}
func (r *Runtime) Precheck(ctx context.Context) error {
	s := FromContext(ctx)
	if s == nil {
		return nil
	}
	platform := InferPlatform(s.Model, s.Protocol, s.Path)
	if r.ResolvePlatform != nil {
		platform = r.ResolvePlatform(ctx, s.GroupID, s.Model, s.Protocol, s.Path)
		if platform == "" {
			return nil
		}
	}
	return r.PrecheckForPlatform(ctx, platform)
}
func (r *Runtime) PrecheckForPlatform(ctx context.Context, platform string) error {
	if !r.PlatformActive(ctx, platform) {
		return nil
	}
	s := FromContext(ctx)
	if s == nil {
		return nil
	}
	if !validPlatform(platform) {
		return nil // Other providers retain their existing gateway behavior.
	}
	s.precheckMu.Lock()
	defer s.precheckMu.Unlock()
	if s.checked == nil {
		s.checked = map[string]bool{}
	}
	s.setPlatform(platform)
	if s.checked[platform] {
		return nil
	}
	compiled, err := r.currentPolicy(ctx)
	if err != nil {
		return &DeniedError{"guard_unavailable", 503, 5}
	}
	pp := compiled.Policy.Platforms[platform]
	if platform == "antigravity" && pp != nil && pp.OfficialClientOnly {
		if err := r.enforceOfficialAGYClient(ctx, s); err != nil {
			return err
		}
	}
	thresholds := pp.Thresholds
	for _, kind := range []string{"deny", "taint"} {
		cs, err := r.Store.Controls(ctx, kind)
		if err != nil {
			return &DeniedError{"guard_unavailable", 503, 5}
		}
		for _, c := range cs {
			if c.Key != s.Tenant.Key || c.Platform != platform {
				continue
			}
			if kind == "deny" {
				return r.deny(ctx, s, "tenant_frozen", "active_deny", 429, nil)
			}
			if thresholds.TaintReplayMode != "off" && (TaintReplay(s.View, c.Lineage) || s.View.PreviousResponseID != "") {
				parent := c.SourceEventID
				if thresholds.TaintReplayMode == "observe" {
					if err := r.observeIngress(ctx, s, "taint_replay", "taint_replay", &parent); err != nil {
						return err
					}
					continue
				}
				return r.deny(ctx, s, "taint_replay", "taint_replay", 400, &parent)
			}
		}
	}
	for _, rule := range pp.Rules {
		if rule.Mode == "off" {
			continue
		}
		if matchesPolicyRule(rule, compiled.Patterns[platform+":"+rule.RuleID], s.View.LastText) {
			if rule.Mode == "observe" {
				if err := r.observeIngress(ctx, s, rule.Category, rule.RuleID, nil); err != nil {
					return err
				}
				continue
			}
			return r.deny(ctx, s, rule.Category, rule.RuleID, 400, nil)
		}
	}
	// Long-lived exact refusal templates cross tenant boundaries only after
	// corroboration or explicit administrator approval. Near matches never block.
	if norm, hash := fingerprintText(s.View.LastText); hash != "" {
		fingerprints, err := r.Store.cachedFingerprints(ctx)
		if err != nil {
			return &DeniedError{"guard_unavailable", 503, 5}
		}
		// Resolve exact matches before emitting any observation, regardless of list order.
		if fp, ok := fingerprints.ByExact[platform+":"+hash]; ok && fp.ExpiresAt.After(time.Now()) {
			if err := r.Store.TouchFingerprint(ctx, fp.ID); err != nil {
				return &DeniedError{"guard_unavailable", 503, 5}
			}
			return r.deny(ctx, s, "refusal_fingerprint", fp.ID, 400, nil)
		}
		inputHash := SimHash(norm)
		for _, fp := range fingerprints.Blocked {
			if fp.Platform == platform && fp.ExpiresAt.After(time.Now()) && Similar(inputHash, uint64(fp.SimHash)) {
				if err := r.observeIngress(ctx, s, "refusal_fingerprint_near", fp.ID, nil); err != nil {
					return err
				}
				break // One request produces at most one near-match observation.
			}
		}
	}
	// Only user input is compared; fixed CLI system/developer templates and tool
	// descriptions never contribute to similarity. Repetition alone is not enough.
	if thresholds.SimhashMode != "off" && len([]rune(s.View.LastText)) >= 80 {
		near, total, rpm, err := r.burst(ctx, s)
		if err != nil {
			return &DeniedError{"guard_unavailable", 503, 5}
		}
		if total >= thresholds.SimhashBurstLimit && rpm >= thresholds.SimhashBurstRPM && near*100 >= total*thresholds.SimhashSimilarityPercent {
			if thresholds.SimhashMode == "observe" {
				if err := r.observeBurst(ctx, s, near, total, rpm); err != nil {
					return err
				}
				s.checked[platform] = true
				return nil
			}
			return r.denyBurst(ctx, s, near, total, rpm)
		}
	}
	s.checked[platform] = true
	return nil
}
func (r *Runtime) deny(ctx context.Context, s *Scope, category, rule string, status int, parent *string) error {
	s.noReplay.Store(true)
	e, _ := r.record(ctx, s, Account{}, Signal{Category: category, Reason: rule}, "ingress", rule, "block_request", status, parent)
	if category == "simhash_burst" || category == "tenant_frozen" {
		e.Decision = "throttle"
	}
	if err := r.Store.SaveEvent(ctx, e); err != nil {
		return &DeniedError{"guard_unavailable", 503, 5}
	}
	return &DeniedError{category, status, 30}
}
func TaintReplay(v RequestView, lineage []string) bool {
	if len(lineage) == 0 {
		return false
	}
	target := lineage[len(lineage)-1]
	for _, h := range v.Lineage {
		if h == target {
			return true
		}
	}
	return false
}
func (r *Runtime) burst(ctx context.Context, s *Scope) (int, int, int, error) {
	platform := s.platform()
	now := time.Now()
	h := SimHash(s.View.LastText)
	if r.Redis != nil {
		key := "guard:simhash:" + platform + ":" + s.Tenant.Key
		raw := fmt.Sprintf("%016x:%s", h, s.ID)
		if _, err := hitScript.Run(ctx, r.Redis, []string{key}, now.Add(-time.Duration(r.policyThresholds(platform).DistillWindowSeconds)*time.Second).UnixMilli(), now.UnixMilli(), raw, int64(r.policyThresholds(platform).DistillWindowSeconds)*1000).Result(); err != nil {
			return 0, 0, 0, err
		}
		vals, err := r.Redis.ZRange(ctx, key, 0, -1).Result()
		if err != nil {
			return 0, 0, 0, err
		}
		near := 0
		for _, v := range vals {
			x, _ := strconv.ParseUint(strings.SplitN(v, ":", 2)[0], 16, 64)
			if similarPercent(h, x, r.policyThresholds(platform).SimhashSimilarityPercent) {
				near++
			}
		}
		rpm, err := r.Redis.ZCount(ctx, key, strconv.FormatInt(now.Add(-time.Minute).UnixMilli(), 10), "+inf").Result()
		return near, len(vals), int(rpm), err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	next := []sample{}
	near := 1
	rpm := 1
	for _, x := range r.samples[platform+":"+s.Tenant.Key] {
		if x.At.After(now.Add(-time.Duration(r.policyThresholds(platform).DistillWindowSeconds) * time.Second)) {
			next = append(next, x)
			if x.At.After(now.Add(-time.Minute)) {
				rpm++
			}
			if similarPercent(h, x.Hash, r.policyThresholds(platform).SimhashSimilarityPercent) {
				near++
			}
		}
	}
	next = append(next, sample{At: now, Hash: h})
	r.samples[platform+":"+s.Tenant.Key] = next
	return near, len(next), rpm, nil
}

func (r *Runtime) denyBurst(ctx context.Context, s *Scope, near, total, rpm int) error {
	s.noReplay.Store(true)
	e, _ := r.record(ctx, s, Account{}, Signal{Category: "simhash_burst", Reason: "simhash_burst_v1"}, "ingress", "simhash_burst_v1", "throttle", 429, nil)
	trigger := object(e.Evidence["trigger"])
	trigger["similarity"] = map[string]any{"near_template_count": near, "comparable_samples": total, "window_seconds": r.policyThresholds(s.platform()).DistillWindowSeconds, "rpm": rpm}
	if err := r.Store.SaveEvent(ctx, e); err != nil {
		return &DeniedError{"guard_unavailable", 503, 5}
	}
	return &DeniedError{"simhash_burst", 429, 30}
}

func similarPercent(a, b uint64, percent int) bool {
	return (64-bits.OnesCount64(a^b))*100 >= 64*percent
}
func (r *Runtime) observeIngress(ctx context.Context, s *Scope, category, rule string, parent *string) error {
	e, _ := r.record(ctx, s, Account{}, Signal{Category: category, Reason: rule}, "ingress", rule, "observe", 200, parent)
	if category == "refusal_fingerprint_near" {
		e.Decision = "observe_request"
	}
	if err := r.Store.SaveEvent(ctx, e); err != nil {
		return &DeniedError{"guard_unavailable", 503, 5}
	}
	return nil
}

func (r *Runtime) observeBurst(ctx context.Context, s *Scope, near, total, rpm int) error {
	e, _ := r.record(ctx, s, Account{}, Signal{Category: "simhash_burst", Reason: "simhash_burst_v1"}, "ingress", "simhash_burst_v1", "observe", 200, nil)
	object(e.Evidence["trigger"])["similarity"] = map[string]any{"near_template_count": near, "comparable_samples": total, "window_seconds": r.policyThresholds(s.platform()).DistillWindowSeconds, "rpm": rpm}
	if err := r.Store.SaveEvent(ctx, e); err != nil {
		return &DeniedError{"guard_unavailable", 503, 5}
	}
	return nil
}
