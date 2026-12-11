package roamguard

import (
	"context"
	"fmt"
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
				return r.deny(ctx, s, "taint_replay", "taint_replay", 400, &parent)
			}
		}
	}
	if extraction.MatchString(s.View.LastText) {
		return r.deny(ctx, s, "reasoning_extraction", "hidden_reasoning_extraction_v1", 400, nil)
	}
	// Only user input is compared; fixed CLI system/developer templates and tool
	// descriptions never contribute to similarity. Repetition alone is not enough.
	if len([]rune(s.View.LastText)) >= 80 {
		near, total, rpm, err := r.burst(ctx, s)
		if err != nil {
			return &DeniedError{"guard_unavailable", 503, 5}
		}
		if total >= r.Config.BurstLimit && rpm >= r.Config.BurstRPM && near*100 >= total*90 {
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
		if _, err := hitScript.Run(ctx, r.Redis, []string{key}, now.Add(-r.Config.Window).UnixMilli(), now.UnixMilli(), raw, r.Config.Window.Milliseconds()).Result(); err != nil {
			return 0, 0, 0, err
		}
		vals, err := r.Redis.ZRange(ctx, key, 0, -1).Result()
		if err != nil {
			return 0, 0, 0, err
		}
		near := 0
		for _, v := range vals {
			x, _ := strconv.ParseUint(strings.SplitN(v, ":", 2)[0], 16, 64)
			if Similar(h, x) {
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
		if x.At.After(now.Add(-r.Config.Window)) {
			next = append(next, x)
			if x.At.After(now.Add(-time.Minute)) {
				rpm++
			}
			if Similar(h, x.Hash) {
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
	trigger["similarity"] = map[string]any{"near_template_count": near, "comparable_samples": total, "window_seconds": int(r.Config.Window.Seconds()), "rpm": rpm}
	if err := r.Store.SaveEvent(ctx, e); err != nil {
		return &DeniedError{"guard_unavailable", 503, 5}
	}
	return &DeniedError{"simhash_burst", 429, 30}
}
