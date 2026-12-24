package guard

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

type contextKey struct{}
type Scope struct {
	runtime                   *Runtime
	Platform                  string
	checked                   map[string]bool
	precheckMu                sync.Mutex
	Tenant                    Tenant
	Client                    ClientSignal
	clientHeaders             http.Header
	rawBody                   []byte
	ID, Path, Protocol, Model string
	View                      RequestView
	mu                        sync.Mutex
	seen                      map[string]bool
	wsHash                    string
	tenantHeader              string
	wsCompleted               bool
	ingressChecked            bool
	evaluatedPlatform         string
	evaluatedBucket           int64
	GroupID                   *int64
	waitUntil                 time.Time
	noReplay                  atomic.Bool
	busy                      atomic.Bool
	releases                  map[string]func()
	closed                    bool
	active                    map[int64]int
	eligible                  []Account
	hasEligible               bool
	skipped                   map[int64]bool
	accountMetadata           []Account
}

func (s *Scope) platform() string            { s.mu.Lock(); defer s.mu.Unlock(); return s.Platform }
func (s *Scope) setPlatform(platform string) { s.mu.Lock(); s.Platform = platform; s.mu.Unlock() }

func WithScope(ctx context.Context, s *Scope) context.Context {
	return context.WithValue(ctx, contextKey{}, s)
}

// WithEligibleCandidates carries the scheduler's filtered pool through selection
// and its eventual wait plan, which runs with the original request context.
func WithEligibleCandidates(ctx context.Context, accounts []Account) context.Context {
	copyAccounts := append([]Account{}, accounts...)
	if s := FromContext(ctx); s != nil {
		s.mu.Lock()
		s.eligible = copyAccounts
		s.hasEligible = true
		s.mu.Unlock()
	}
	return context.WithValue(ctx, eligibleCandidatesKey{}, copyAccounts)
}

type eligibleCandidatesKey struct{}

func EligibleCandidates(ctx context.Context) ([]Account, bool) {
	if accounts, ok := ctx.Value(eligibleCandidatesKey{}).([]Account); ok {
		return accounts, true
	}
	if s := FromContext(ctx); s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		return append([]Account{}, s.eligible...), s.hasEligible
	}
	return nil, false
}
func FromContext(ctx context.Context) *Scope {
	if ctx == nil {
		return nil
	}
	s, _ := ctx.Value(contextKey{}).(*Scope)
	return s
}

// RememberAccountMetadata retains known health outside the eligible pool. It
// never makes a filtered account eligible or grants ownership of any lease.
func RememberAccountMetadata(ctx context.Context, accounts []Account) {
	if s := FromContext(ctx); s != nil {
		s.mu.Lock()
		s.accountMetadata = append([]Account{}, accounts...)
		s.mu.Unlock()
	}
}

// SkippedCandidate identifies policy rejections that cannot improve by waiting
// for this account, so sticky and fallback schedulers must try another one.
func SkippedCandidate(ctx context.Context, id int64) bool {
	s := FromContext(ctx)
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.skipped[id]
}
func (s *Scope) setSkipped(id int64, skipped bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.skipped == nil {
		s.skipped = map[int64]bool{}
	}
	s.skipped[id] = skipped
}
func NoReplay(ctx context.Context) bool {
	s := FromContext(ctx)
	if s == nil || !s.noReplay.Load() {
		return false
	}
	r := s.runtime
	if r == nil {
		r = Default()
	}
	if r == nil {
		return false
	}
	return r.PlatformActive(ctx, s.platform())
}
func newID() string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b[:])
}

type sample struct {
	At      time.Time
	Hash    uint64
	Request string
}
type Runtime struct {
	Analyzer                   *Analyzer
	policy                     policyState
	policyMu                   sync.Mutex
	Config                     Config
	Store                      *Store
	Leases                     *LeasePool
	Redis                      *redis.Client
	ResolvePlatform            func(context.Context, *int64, string, string, string) string
	ResolveAccount             func(context.Context, int64) (Account, error)
	ResolveAccounts            func(context.Context, []int64, string) ([]Account, error)
	AccountSchedulable         func(context.Context, int64) (bool, error)
	AccountSchedulableForModel func(context.Context, int64, string) (bool, error)
	PoolCandidates             func(context.Context, string, *int64, string) ([]Account, error)
	mu                         sync.Mutex
	samples                    map[string][]sample
	hits                       map[string][]sample
	evals                      map[string]int64
}

var defaultRuntime atomic.Pointer[Runtime]

func New(c Config, store *Store, rdb *redis.Client) *Runtime {
	r := &Runtime{Config: c, Store: store, Redis: rdb, samples: map[string][]sample{}, hits: map[string][]sample{}, evals: map[string]int64{}}
	r.Analyzer = NewAnalyzer(store, c.Secret, nil)
	r.Leases = NewLeasePool(c, rdb)
	r.Leases.Prepare = r.leaseAdmission
	r.Leases.DynamicMaxAccounts = func(platform string) int { return r.policyThresholds(platform).MaxAccountsPerTenant }
	r.Leases.DynamicCap = func(platform string) int { return r.policyThresholds(platform).TenantCap }
	r.Leases.DynamicTiming = func(platform string) (time.Duration, time.Duration) {
		t := r.policyThresholds(platform)
		return time.Duration(t.IdleTTLSeconds) * time.Second, time.Duration(t.ReclaimIdleSeconds) * time.Second
	}
	return r
}
func SetDefault(r *Runtime) { defaultRuntime.Store(r) }
func Default() *Runtime     { return defaultRuntime.Load() }
func (r *Runtime) Begin(h http.Header, body []byte, id int64, name, path string) *Scope {
	ctx := context.Background()
	trusted := r.isTrustedAPIKey(ctx, id)
	clientHeaders := cloneClientHeaders(h)
	clientSignal := snapshotClientSignal(clientHeaders, trusted)
	tenantHeader := firstHeaderValueFold(h, "X-Sub2API-Tenant-ID")
	t := r.extractTenant(ctx, h, body, id, name)
	protocol := "anthropic"
	geminiModel, _ := GeminiModelAction(path)
	if geminiModel != "" {
		protocol = "gemini"
	}
	if contains(path, "responses") {
		protocol = "responses"
	} else if contains(path, "chat/completions") {
		protocol = "chat"
	}
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	if m == nil {
		m = map[string]any{}
	}
	if protocol == "gemini" {
		m["model"] = geminiModel
	}
	return &Scope{runtime: r, tenantHeader: tenantHeader, Tenant: t, Client: clientSignal, clientHeaders: clientHeaders, rawBody: body, ID: newID(), Path: path, Protocol: protocol, Model: text(m["model"]), View: ViewRequest(body), seen: map[string]bool{}, active: map[int64]int{}, checked: map[string]bool{}}
}
func contains(s, x string) bool {
	for i := 0; i+len(x) <= len(s); i++ {
		if s[i:i+len(x)] == x {
			return true
		}
	}
	return false
}
func (r *Runtime) record(ctx context.Context, s *Scope, a Account, signal Signal, stage, rule, decision string, status int, parent *string) (Event, error) {
	now := time.Now()
	s.mu.Lock()
	scopeID := s.ID
	protocol := s.Protocol
	path := s.Path
	model := s.Model
	tenant := s.Tenant
	view := s.View
	s.mu.Unlock()
	e := Event{ID: newID(), OccurredAt: now, LogicalRequestID: scopeID, Platform: a.Platform, InboundProtocol: protocol, RequestPath: path, Model: model, Tenant: tenant, AccountID: a.ID, AccountName: a.Name, ProxyID: a.ProxyID, ProxyName: a.ProxyName, EgressMode: "direct", Stage: stage, SignalSource: a.Platform, Category: signal.Category, ProviderReason: signal.Reason, Severity: "medium", Decision: decision, ActionStatus: "applied", HTTPStatusUpstream: status, StopReason: signal.StopReason, Summary: truncate(Redact(signal.Reason+": "+signal.Explanation), 256), EvidenceStatus: "available", ParentEventID: parent, RuleIDs: []string{}, NoReplay: s.noReplay.Load(), EvidenceExpiresAt: now.Add(r.Config.EvidenceTTL)}
	if e.Platform == "" {
		e.Platform = s.platform()
		if e.Platform == "" {
			e.Platform = InferPlatform(model, protocol, path)
		}
		e.SignalSource = "local"
	}
	if rule != "" {
		e.RuleIDs = append(e.RuleIDs, rule)
	}
	if a.ProxyID != nil {
		e.EgressMode = "proxy"
	}
	if stage == "ingress" || stage == "lease" {
		e.HTTPStatusClient = status
		e.HTTPStatusUpstream = 0
	} else {
		e.HTTPStatusClient = status
	}
	if signal.Terminal || signal.Category == "reasoning_extraction" || signal.Category == "frontier_llm" {
		e.Severity = "high"
	}
	e.Evidence = Evidence(view, signal, rule, e.HTTPStatusUpstream, parent)
	return e, nil
}
func (r *Runtime) Observe(ctx context.Context, a Account, status int, providerID string, signal Signal) {
	if !r.PlatformActive(ctx, a.Platform) {
		return
	}
	s := FromContext(ctx)
	if s == nil {
		s = &Scope{runtime: r, ID: newID(), Tenant: Tenant{Trust: "T3", Label: "unknown_subtenant"}, seen: map[string]bool{}, active: map[int64]int{}, checked: map[string]bool{}}
	}
	s.noReplay.Store(true)
	s.mu.Lock()
	s.Platform = a.Platform
	key := fmt.Sprintf("%d:%s:%t", a.ID, signal.Category, signal.Terminal)
	if s.seen[key] {
		s.mu.Unlock()
		return
	}
	s.seen[key] = true
	tenant := s.Tenant
	view := s.View
	scopeID := s.ID
	s.mu.Unlock()
	stage := "upstream"
	decision := "block_request"
	if signal.Terminal {
		stage = "terminal"
		decision = "quarantine_account"
	}
	e, _ := r.record(ctx, s, a, signal, stage, "", decision, status, nil)
	e.ProviderRequestID = providerID
	if signal.Terminal {
		c := Control{ID: newID(), Kind: "quarantine", AccountID: a.ID, AccountName: a.Name, Platform: a.Platform, Category: signal.Category, ReasonCode: signal.Reason, Reason: e.Summary, Status: "active", CreatedAt: time.Now(), Version: 1, SourceEventID: e.ID}
		if err := r.Store.PutControl(ctx, c); err != nil {
			slog.Error("guard quarantine persistence failed", "account_id", a.ID, "error", err)
			e.ActionStatus = "failed"
		} else {
			e.QuarantineID = c.ID
		}
	} else if tenant.Key != "" {
		thresholds := r.policyThresholds(a.Platform)
		until := time.Now().Add(time.Duration(thresholds.DenyTTLSeconds) * time.Second)
		c := Control{ID: newID(), Kind: "taint", Tenant: tenant, Platform: a.Platform, Category: signal.Category, Reason: signal.Reason, Status: "active", CreatedAt: time.Now(), ExpiresAt: &until, Version: 1, SourceEventID: e.ID, Lineage: append([]string{}, view.Lineage...)}
		if err := r.Store.PutControl(ctx, c); err != nil {
			slog.Error("guard taint persistence failed", "error", err)
			e.ActionStatus = "partial"
		} else {
			e.TaintID = c.ID
		}
		if bucket, limit := refusalTier(signal.Category, thresholds.DistillRefusalLimit); bucket != "" {
			count, err := r.hit(ctx, bucket+":"+a.Platform+":"+tenant.Key, scopeID)
			e.Threshold = Threshold{thresholds.DistillWindowSeconds, count, limit}
			if err != nil {
				slog.Error("guard counter failed", "error", err)
			} else if count >= limit && tenant.Trust != "T3" {
				deny := c
				deny.ID = newID()
				deny.Kind = "deny"
				deny.Lineage = nil
				if err := r.Store.PutControl(ctx, deny); err != nil {
					slog.Error("guard deny persistence failed", "error", err)
				} else {
					e.DenyID = deny.ID
					e.Decision = "quarantine_tenant"
					e.EffectiveUntil = &until
				}
			}
		}
	}
	if !signal.Terminal {
		if err := r.Store.ObserveFingerprint(ctx, a.Platform, tenant, view.LastText, signal.Category, e.ID); err != nil {
			slog.Error("guard fingerprint persistence failed", "event_id", e.ID, "error", err)
			e.ActionStatus = "partial"
		}
	}
	if err := r.Store.SaveEvent(ctx, e); err != nil {
		slog.Error("guard event persistence failed", "event_id", e.ID, "error", err)
	}
}

var hitScript = redis.NewScript(`redis.call('ZREMRANGEBYSCORE',KEYS[1],'-inf',ARGV[1]);redis.call('ZADD',KEYS[1],ARGV[2],ARGV[3]);redis.call('PEXPIRE',KEYS[1],ARGV[4]);return redis.call('ZCARD',KEYS[1])`)

func (r *Runtime) hit(ctx context.Context, key, id string) (int, error) {
	platform := "anthropic"
	parts := strings.Split(key, ":")
	if len(parts) > 1 {
		platform = defaultPlatform(parts[1])
	}
	now := time.Now()
	if r.Redis != nil {
		n, e := hitScript.Run(ctx, r.Redis, []string{"guard:window:" + key}, now.Add(-time.Duration(r.policyThresholds(platform).DistillWindowSeconds)*time.Second).UnixMilli(), now.UnixMilli(), id, int64(r.policyThresholds(platform).DistillWindowSeconds)*1000).Int()
		return n, e
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.hits[key]
	next := []sample{}
	found := false
	for _, x := range list {
		if x.At.After(now.Add(-time.Duration(r.policyThresholds(platform).DistillWindowSeconds) * time.Second)) {
			next = append(next, x)
			if x.Request == id {
				found = true
			}
		}
	}
	if !found {
		next = append(next, sample{At: now, Request: id})
	}
	r.hits[key] = next
	return len(next), nil
}
func (r *Runtime) AccountQuarantined(ctx context.Context, id int64) (bool, error) {
	cs, e := r.Store.Controls(ctx, "quarantine")
	if e != nil {
		return true, e
	}
	for _, c := range cs {
		if c.AccountID == id {
			return true, nil
		}
	}
	return false, nil
}
func ValidateProxy(configured bool, proxyURL string) error {
	if configured && proxyURL == "" {
		return fmt.Errorf("configured proxy unavailable: direct egress refused")
	}
	return nil
}

func (r *Runtime) logError(op string, err error) { slog.Error("guard "+op, "error", err) }

// Separate severity buckets prevent incidental content filters from consuming a
// high-risk policy budget. Unknown/null categories remain audit-only.
func refusalTier(category string, limit int) (string, int) {
	switch category {
	case "csam", "cbrn", "bio":
		return "refusal_critical", max(1, min(2, limit))
	case "frontier_llm", "reasoning_extraction", "cyber", "jailbreak":
		return "refusal", limit
	case "", "other", "null":
		return "", 0
	default:
		return "refusal_filter", max(limit*2, 6)
	}
}
