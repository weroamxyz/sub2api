package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/internal/pkg/adminaccess"
	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/gin-gonic/gin"
)

type AdminHandler struct{}

func NewAdminHandler() *AdminHandler { return &AdminHandler{} }
func (h *AdminHandler) Register(g *gin.RouterGroup) {
	g.Use(func(c *gin.Context) {
		if adminaccess.RestrictedFromContext(c.Request.Context()) != nil {
			response.Error(c, 403, "full administrator permission required")
			c.Abort()
			return
		}
		if Default() == nil {
			response.Error(c, 503, "guard unavailable")
			c.Abort()
		}
	})
	g.GET("/analyzer", h.Analyzer)
	g.PUT("/analyzer", h.UpdateAnalyzer)
	g.POST("/analyzer/test", h.TestAnalyzer)
	g.POST("/analyzer/run", h.RunAnalyzer)
	g.GET("/analyzer/jobs", h.AnalyzerJobs)
	g.GET("/candidates", h.Candidates)
	g.POST("/candidates/:id/approve", h.ReviewCandidate(false))
	g.POST("/candidates/:id/reject", h.ReviewCandidate(true))
	g.GET("/policy", h.Policy)
	g.POST("/policy/validate", h.ValidatePolicy)
	g.PUT("/policy", h.UpdatePolicy)
	g.GET("/policy/export-samples", h.ExportPolicySamples)
	g.GET("/overview", h.Overview)
	g.GET("/requests", h.Requests)
	g.GET("/events/:id", h.Event)
	g.GET("/events/:id/evidence", h.Evidence)
	g.GET("/runtime", h.Runtime)
	g.GET("/fingerprints", h.Fingerprints)
	g.POST("/fingerprints/:id/block", h.fingerprintAction("blocked"))
	g.POST("/fingerprints/:id/dismiss", h.fingerprintAction("dismissed"))
	g.POST("/leases/:id/release", h.releaseLease)
	g.POST("/denies/:id/release", h.release("deny"))
	g.POST("/taints/:id/clear", h.release("taint"))
	g.POST("/account-quarantines/:id/release", h.release("quarantine"))
}
func parseFilter(c *gin.Context) (Filter, error) {
	f := Filter{End: time.Now().UTC(), Page: 1, PageSize: 20, Platform: c.Query("platform"), Stage: c.Query("stage"), Category: c.Query("category"), Decision: c.Query("decision"), TenantKey: c.Query("tenant_key"), RequestID: c.Query("request_id"), Keyword: c.Query("keyword")}
	f.Start = f.End.Add(-24 * time.Hour)
	for _, item := range []struct {
		k string
		p *time.Time
	}{{"start_time", &f.Start}, {"end_time", &f.End}} {
		if v := c.Query(item.k); v != "" {
			t, e := time.Parse(time.RFC3339Nano, v)
			if e != nil {
				return f, fmt.Errorf("invalid %s", item.k)
			}
			*item.p = t
		}
	}
	if !f.Start.Before(f.End) || f.End.Sub(f.Start) > 31*24*time.Hour {
		return f, errors.New("time window must be positive and at most 31 days")
	}
	for _, item := range []struct {
		k string
		p *int64
	}{{"api_key_id", &f.APIKeyID}, {"account_id", &f.AccountID}} {
		if v := c.Query(item.k); v != "" {
			n, e := strconv.ParseInt(v, 10, 64)
			if e != nil || n < 1 {
				return f, fmt.Errorf("invalid %s", item.k)
			}
			*item.p = n
		}
	}
	for _, item := range []struct {
		k string
		p *int
	}{{"page", &f.Page}, {"page_size", &f.PageSize}} {
		if v := c.Query(item.k); v != "" {
			n, e := strconv.Atoi(v)
			if e != nil || n < 1 {
				return f, fmt.Errorf("invalid %s", item.k)
			}
			*item.p = n
		}
	}
	if f.PageSize > 100 {
		f.PageSize = 100
	}
	if f.Page > 100000 {
		return f, errors.New("page too large")
	}
	return f, nil
}
func (h *AdminHandler) Requests(c *gin.Context) {
	f, err := parseFilter(c)
	if err != nil {
		response.Error(c, 400, err.Error())
		return
	}
	items, n, err := Default().Store.Events(c.Request.Context(), f, false)
	if err != nil {
		response.Error(c, 503, "guard query unavailable")
		return
	}
	response.Paginated(c, items, n, f.Page, f.PageSize)
}
func (h *AdminHandler) Event(c *gin.Context) {
	r := Default()
	e, err := r.Store.Event(c.Request.Context(), c.Param("id"))
	if guardError(c, err) {
		return
	}
	f := Filter{Start: e.OccurredAt.Add(-24 * time.Hour), End: time.Now().Add(time.Second), APIKeyID: e.APIKeyID, TenantKey: e.Key, Page: 1, PageSize: 20}
	events, _, err := r.Store.Events(c.Request.Context(), f, false)
	if guardError(c, err) {
		return
	}
	timeline := []any{}
	for _, x := range events {
		timeline = append(timeline, gin.H{"event_id": x.ID, "occurred_at": x.OccurredAt, "stage": x.Stage, "category": x.Category, "decision": x.Decision, "summary": x.Summary})
	}
	response.Success(c, gin.H{"event": e, "threshold": e.Threshold, "evidence_meta": gin.H{"status": e.EvidenceStatus, "expires_at": e.EvidenceExpiresAt}, "timeline": timeline})
}
func (h *AdminHandler) Evidence(c *gin.Context) {
	r := Default()
	e, err := r.Store.Event(c.Request.Context(), c.Param("id"))
	if guardError(c, err) {
		return
	}
	if err := r.Store.Audit(c.Request.Context(), actor(c), "evidence_read", e.ID, "administrator evidence access"); guardError(c, err) {
		return
	}
	response.Success(c, gin.H{"event_id": e.ID, "evidence_status": e.EvidenceStatus, "expires_at": e.EvidenceExpiresAt, "snapshot": e.Evidence})
}
func actor(c *gin.Context) string {
	subject, _ := c.Get("user")
	return fmt.Sprintf("admin:%v", subject)
}
func guardError(c *gin.Context, err error) bool {
	if err == nil {
		return false
	}
	status := 503
	message := "guard operation unavailable"
	if errors.Is(err, ErrNotFound) {
		status = 404
		message = "guard record not found"
	}
	if errors.Is(err, ErrConflict) {
		status = 409
		message = "control version conflict; refresh before retry"
	}
	response.Error(c, status, message)
	return true
}
func controlJSON(c Control) map[string]any {
	b, _ := json.Marshal(c)
	m := map[string]any{}
	_ = json.Unmarshal(b, &m)
	delete(m, "id")
	delete(m, "kind")
	key := c.Kind + "_id"
	if c.Kind == "quarantine" {
		key = "quarantine_id"
	}
	m[key] = c.ID
	if c.Kind == "taint" {
		m["parent_event_id"] = c.SourceEventID
	}
	return m
}
func runtimeData(c *gin.Context) (gin.H, error) {
	r := Default()
	globalEnabled := r.GlobalActive(c.Request.Context())
	leases, e := r.Leases.Snapshot(c.Request.Context())
	if e != nil {
		return nil, e
	}
	enabled := map[string]bool{}
	exclusive := map[string]bool{}
	for _, platform := range Platforms {
		enabled[platform] = r.PlatformActive(c.Request.Context(), platform)
		exclusive[platform] = r.ExclusiveLeaseActive(c.Request.Context(), platform)
	}
	p, err := r.currentPolicy(c.Request.Context())
	if err != nil {
		return nil, err
	}
	out := gin.H{"trust_all_api_keys": p.Policy.TrustAllAPIKeys, "guard_enabled": globalEnabled, "platform_enabled": enabled, "exclusive_lease": exclusive, "as_of": time.Now().UTC(), "lease_mode": "pressure_reclaim", "idle_ttl_seconds": int(r.Config.IdleTTL.Seconds()), "reclaim_idle_seconds": int(r.Config.ReclaimIdle.Seconds()), "leases": leases}
	for _, k := range []string{"deny", "taint", "quarantine"} {
		cs, e := r.Store.Controls(c.Request.Context(), k)
		if e != nil {
			return nil, e
		}
		arr := []any{}
		for _, v := range cs {
			arr = append(arr, controlJSON(v))
		}
		key := k + "s"
		if k == "deny" {
			key = "denies"
		}
		out[key] = arr
	}
	return out, nil
}
func (h *AdminHandler) Runtime(c *gin.Context) {
	data, err := runtimeData(c)
	if guardError(c, err) {
		return
	}
	response.Success(c, data)
}
func (h *AdminHandler) release(kind string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var b struct {
			Reason  string `json:"reason"`
			Version int    `json:"expected_version"`
		}
		if c.ShouldBindJSON(&b) != nil {
			response.Error(c, 400, "reason and expected_version are required")
			return
		}
		b.Reason = strings.TrimSpace(b.Reason)
		if utf8.RuneCountInString(b.Reason) < 3 || utf8.RuneCountInString(b.Reason) > 1000 || b.Version < 1 {
			response.Error(c, 400, "reason and expected_version are required")
			return
		}
		r := Default()
		var accountID int64
		if kind == "quarantine" {
			cs, err := r.Store.Controls(c.Request.Context(), kind)
			if guardError(c, err) {
				return
			}
			for _, x := range cs {
				if x.ID == c.Param("id") {
					accountID = x.AccountID
				}
			}
		}
		version, err := r.Store.Release(c.Request.Context(), kind, c.Param("id"), b.Version, b.Reason, actor(c))
		if guardError(c, err) {
			return
		}
		key := kind + "_id"
		status := "released"
		if kind == "taint" {
			status = "cleared"
		}
		data := gin.H{key: c.Param("id"), "status": status, "version": version}
		if kind == "quarantine" {
			schedulable := false
			if r.AccountSchedulable != nil {
				var lookupErr error
				schedulable, lookupErr = r.AccountSchedulable(c.Request.Context(), accountID)
				if lookupErr != nil {
					guardError(c, ErrUnavailable)
					return
				}
				blocked, err := r.AccountQuarantined(c.Request.Context(), accountID)
				schedulable = schedulable && err == nil && !blocked
			}
			data["account_schedulable"] = schedulable
		}
		response.Success(c, data)
	}
}
func (h *AdminHandler) Overview(c *gin.Context) {
	f, err := parseFilter(c)
	if err != nil {
		response.Error(c, 400, err.Error())
		return
	}
	grain := c.DefaultQuery("granularity", "1h")
	duration := time.Hour
	switch grain {
	case "5m":
		duration = 5 * time.Minute
	case "1h":
	case "1d":
		duration = 24 * time.Hour
	default:
		response.Error(c, 400, "invalid granularity")
		return
	}
	r := Default()
	events, _, err := r.Store.Events(c.Request.Context(), f, true)
	if guardError(c, err) {
		return
	}
	evaluated, err := r.evaluated(c.Request.Context(), f)
	if guardError(c, err) {
		return
	}
	rt, err := runtimeData(c)
	if guardError(c, err) {
		return
	}
	sets := map[string]map[string]bool{}
	inc := func(key, id string) {
		if sets[key] == nil {
			sets[key] = map[string]bool{}
		}
		sets[key][id] = true
	}
	categories := map[string]int{}
	rules := map[string]int{}
	tenants := map[string]map[string]any{}
	tenantSeen := map[string]map[string]bool{}
	buckets := map[int64]map[string]any{}
	bucketSets := map[string]map[string]bool{}
	for _, e := range events {
		inc("triggered", e.LogicalRequestID)
		if e.Stage == "ingress" && e.Decision != "observe" && e.Decision != "observe_request" {
			inc("precheck", e.LogicalRequestID)
		}
		if e.Stage == "upstream" {
			inc("upstream", e.LogicalRequestID)
		}
		if e.Category == "frontier_llm" || e.Category == "reasoning_extraction" {
			inc("distillation", e.LogicalRequestID)
		}
		if e.Stage == "terminal" {
			inc("terminal", e.ID)
		}
		if e.Stage == "lease" || e.Decision == "throttle" {
			inc("throttled", e.LogicalRequestID)
		}
		categories[e.Category]++
		for _, rule := range e.RuleIDs {
			rules[rule]++
		}
		tk := fmt.Sprintf("%d:%s", e.APIKeyID, e.Key)
		if tenants[tk] == nil {
			tenants[tk] = map[string]any{"api_key_id": e.APIKeyID, "api_key_name": e.APIKeyName, "tenant_key": e.Key, "tenant_label": e.Label, "tenant_trust": e.Trust, "triggered_requests": 0, "blocked_requests": 0, "latest_event_id": e.ID}
			tenantSeen[tk] = map[string]bool{}
		}
		if !tenantSeen[tk][e.LogicalRequestID] {
			triggered, _ := tenants[tk]["triggered_requests"].(int)
			tenants[tk]["triggered_requests"] = triggered + 1
			tenantSeen[tk][e.LogicalRequestID] = true
		}
		if e.Stage == "ingress" && e.Decision != "observe" && e.Decision != "observe_request" && !tenantSeen[tk]["blocked:"+e.LogicalRequestID] {
			blocked, _ := tenants[tk]["blocked_requests"].(int)
			tenants[tk]["blocked_requests"] = blocked + 1
			tenantSeen[tk]["blocked:"+e.LogicalRequestID] = true
		}
		ts := e.OccurredAt.UTC().Truncate(duration).Unix()
		if buckets[ts] == nil {
			buckets[ts] = map[string]any{"bucket_start": time.Unix(ts, 0).UTC(), "triggered_requests": 0, "precheck_blocked": 0, "upstream_refused": 0, "account_terminal": 0, "by_platform": map[string]int{"anthropic": 0, "antigravity": 0, "openai": 0}, "by_category": map[string]int{"frontier_llm": 0, "reasoning_extraction": 0, "cyber": 0, "content_filter": 0, "taint_replay": 0, "simhash_burst": 0, "tos_violation": 0, "csam": 0, "cbrn": 0, "bio": 0, "jailbreak": 0, "refusal_fingerprint": 0, "refusal_fingerprint_near": 0, "other": 0}}
		}
		b := buckets[ts]
		count := func(field string) {
			key := fmt.Sprintf("%d:%s", ts, field)
			if bucketSets[key] == nil {
				bucketSets[key] = map[string]bool{}
			}
			if !bucketSets[key][e.LogicalRequestID] {
				current, _ := b[field].(int)
				b[field] = current + 1
				bucketSets[key][e.LogicalRequestID] = true
			}
		}
		count("triggered_requests")
		if e.Stage == "ingress" && e.Decision != "observe" && e.Decision != "observe_request" {
			count("precheck_blocked")
		}
		if e.Stage == "upstream" {
			count("upstream_refused")
		}
		if e.Stage == "terminal" {
			count("account_terminal")
		}
		if byPlatform, ok := b["by_platform"].(map[string]int); ok {
			byPlatform[e.Platform]++
		}
		cat := e.Category
		bc, _ := b["by_category"].(map[string]int)
		if _, ok := bc[cat]; !ok {
			cat = "other"
		}
		bc[cat]++
	}
	trends := []any{}
	for ts := f.Start.UTC().Truncate(duration); ts.Before(f.End); ts = ts.Add(duration) {
		if b := buckets[ts.Unix()]; b != nil {
			trends = append(trends, b)
		} else {
			trends = append(trends, gin.H{"bucket_start": ts, "triggered_requests": 0, "precheck_blocked": 0, "upstream_refused": 0, "account_terminal": 0, "by_platform": map[string]int{"anthropic": 0, "antigravity": 0, "openai": 0}, "by_category": map[string]int{"frontier_llm": 0, "reasoning_extraction": 0, "cyber": 0, "content_filter": 0, "taint_replay": 0, "simhash_burst": 0, "tos_violation": 0, "csam": 0, "cbrn": 0, "bio": 0, "jailbreak": 0, "refusal_fingerprint": 0, "refusal_fingerprint_near": 0, "other": 0}})
		}
	}
	tops := []map[string]any{}
	for _, x := range tenants {
		tops = append(tops, x)
	}
	sort.Slice(tops, func(i, j int) bool {
		left, _ := tops[i]["triggered_requests"].(int)
		right, _ := tops[j]["triggered_requests"].(int)
		return left > right
	})
	if len(tops) > 10 {
		tops = tops[:10]
	}
	rate := 0.0
	if evaluated > 0 {
		rate = float64(len(sets["triggered"])) / float64(evaluated)
	}
	leases, _ := rt["leases"].([]Lease)
	denies, _ := rt["denies"].([]any)
	taints, _ := rt["taints"].([]any)
	quarantines, _ := rt["quarantines"].([]any)
	response.Success(c, gin.H{"window": gin.H{"start_time": f.Start, "end_time": f.End, "granularity": grain}, "as_of": time.Now().UTC(), "kpis": gin.H{"evaluated_requests": evaluated, "triggered_requests": len(sets["triggered"]), "trigger_events": len(events), "precheck_blocked_requests": len(sets["precheck"]), "upstream_refused_requests": len(sets["upstream"]), "distillation_or_reasoning_requests": len(sets["distillation"]), "account_terminal_events": len(sets["terminal"]), "throttled_or_busy_requests": len(sets["throttled"]), "trigger_rate": rate}, "trends": trends, "top_tenants": tops, "top_categories": rankCounts(categories, "category"), "top_rules": rankCounts(rules, "rule_id"), "runtime_summary": gin.H{"active_leases": len(leases), "active_tenant_denies": len(denies), "active_taints": len(taints), "active_account_quarantines": len(quarantines)}})
}
func rankCounts(counts map[string]int, key string) []map[string]any {
	out := []map[string]any{}
	for k, v := range counts {
		out = append(out, map[string]any{key: k, "count": v})
	}
	sort.Slice(out, func(i, j int) bool {
		left, _ := out[i]["count"].(int)
		right, _ := out[j]["count"].(int)
		return left > right
	})
	if len(out) > 20 {
		out = out[:20]
	}
	return out
}

// The durable intent precedes the Redis mutation, so database outages cannot
// produce an unaudited emergency release. The completion records its outcome.
func (h *AdminHandler) releaseLease(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id < 1 {
		response.Error(c, 400, "positive account_id is required")
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if c.ShouldBindJSON(&body) != nil {
		response.Error(c, 400, "reason is required")
		return
	}
	body.Reason = strings.TrimSpace(body.Reason)
	if n := utf8.RuneCountInString(body.Reason); n < 3 || n > 1000 {
		response.Error(c, 400, "reason must contain 3 to 1000 characters")
		return
	}
	r := Default()
	ctx := c.Request.Context()
	target := strconv.FormatInt(id, 10)
	if guardError(c, r.Store.Audit(ctx, actor(c), "lease_release_requested", target, body.Reason)) {
		return
	}
	if guardError(c, r.Leases.Reset(ctx, id)) {
		return
	}
	if guardError(c, r.Store.Audit(ctx, actor(c), "lease_released", target, body.Reason)) {
		return
	}
	response.Success(c, gin.H{"released": true, "account_id": id})
}
