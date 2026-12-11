package roamguard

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
func (r *Runtime) Precheck(ctx context.Context) error {
	if r == nil || !r.Config.Enabled {
		return nil
	}
	s := FromContext(ctx)
	if s == nil {
		return nil
	}
	compiled, err := r.currentPolicy(ctx)
	if err != nil {
		return &DeniedError{"guard_unavailable", 503, 5}
	}
	thresholds := compiled.Policy.Thresholds
	for _, kind := range []string{"deny", "taint"} {
		cs, err := r.Store.Controls(ctx, kind)
		if err != nil {
			return &DeniedError{"guard_unavailable", 503, 5}
		}
		for _, c := range cs {
			if c.Key != s.Tenant.Key {
				continue
			}
			if kind == "deny" {
				return r.deny(ctx, s, "tenant_frozen", "active_deny", 429, nil)
			}
			if TaintReplay(s.View, c.Lineage) || s.View.PreviousResponseID != "" {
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
	for _, rule := range compiled.Policy.Rules {
		if rule.Mode == "off" {
			continue
		}
		if compiled.Patterns[rule.RuleID].MatchString(s.View.LastText) {
			if rule.Mode == "observe" {
				if err := r.observeIngress(ctx, s, rule.Category, rule.RuleID, nil); err != nil {
					return err
				}
				continue
			}
			return r.deny(ctx, s, rule.Category, rule.RuleID, 400, nil)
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
				return r.observeBurst(ctx, s, near, total, rpm)
			}
			return r.denyBurst(ctx, s, near, total, rpm)
		}
	}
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
	now := time.Now()
	h := SimHash(s.View.LastText)
	if r.Redis != nil {
		key := "roamguard:simhash:" + s.Tenant.Key
		raw := fmt.Sprintf("%016x:%s", h, s.ID)
		if _, err := hitScript.Run(ctx, r.Redis, []string{key}, now.Add(-time.Duration(r.policyThresholds().DistillWindowSeconds)*time.Second).UnixMilli(), now.UnixMilli(), raw, int64(r.policyThresholds().DistillWindowSeconds)*1000).Result(); err != nil {
			return 0, 0, 0, err
		}
		vals, err := r.Redis.ZRange(ctx, key, 0, -1).Result()
		if err != nil {
			return 0, 0, 0, err
		}
		near := 0
		for _, v := range vals {
			x, _ := strconv.ParseUint(strings.SplitN(v, ":", 2)[0], 16, 64)
			if similarPercent(h, x, r.policyThresholds().SimhashSimilarityPercent) {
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
	for _, x := range r.samples[s.Tenant.Key] {
		if x.At.After(now.Add(-time.Duration(r.policyThresholds().DistillWindowSeconds) * time.Second)) {
			next = append(next, x)
			if x.At.After(now.Add(-time.Minute)) {
				rpm++
			}
			if similarPercent(h, x.Hash, r.policyThresholds().SimhashSimilarityPercent) {
				near++
			}
		}
	}
	next = append(next, sample{At: now, Hash: h})
	r.samples[s.Tenant.Key] = next
	return near, len(next), rpm, nil
}

func (r *Runtime) denyBurst(ctx context.Context, s *Scope, near, total, rpm int) error {
	s.noReplay.Store(true)
	e, _ := r.record(ctx, s, Account{}, Signal{Category: "simhash_burst", Reason: "simhash_burst_v1"}, "ingress", "simhash_burst_v1", "throttle", 429, nil)
	trigger := e.Evidence["trigger"].(map[string]any)
	trigger["similarity"] = map[string]any{"near_template_count": near, "comparable_samples": total, "window_seconds": r.policyThresholds().DistillWindowSeconds, "rpm": rpm}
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
	if err := r.Store.SaveEvent(ctx, e); err != nil {
		return &DeniedError{"guard_unavailable", 503, 5}
	}
	return nil
}

func (r *Runtime) observeBurst(ctx context.Context, s *Scope, near, total, rpm int) error {
	e, _ := r.record(ctx, s, Account{}, Signal{Category: "simhash_burst", Reason: "simhash_burst_v1"}, "ingress", "simhash_burst_v1", "observe", 200, nil)
	e.Evidence["trigger"].(map[string]any)["similarity"] = map[string]any{"near_template_count": near, "comparable_samples": total, "window_seconds": r.policyThresholds().DistillWindowSeconds, "rpm": rpm}
	if err := r.Store.SaveEvent(ctx, e); err != nil {
		return &DeniedError{"guard_unavailable", 503, 5}
	}
	return nil
}
