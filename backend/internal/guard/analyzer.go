package guard

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

type Analyzer struct {
	store          *Store
	secret         []byte
	identityMu     sync.RWMutex
	trustedProxies []netip.Prefix
	blockedHosts   map[string]bool
	blockedIPs     map[netip.Addr]struct{}
	lookup         func(context.Context, string, string) ([]netip.Addr, error)
	dial           func(context.Context, string, string) (net.Conn, error)
	testTransport  http.RoundTripper // test-only trusted injection, never configurable
	mu             sync.Mutex
	cancel         context.CancelFunc
	done           chan struct{}
	runCancel      context.CancelFunc
}

func NewAnalyzer(store *Store, secret []byte, selfURLs []string, trustedProxies ...string) *Analyzer {
	a := &Analyzer{store: store, secret: slices.Clone(secret), blockedHosts: map[string]bool{}, blockedIPs: map[netip.Addr]struct{}{}, lookup: net.DefaultResolver.LookupNetIP, dial: (&net.Dialer{Timeout: 10 * time.Second}).DialContext}
	for _, raw := range selfURLs {
		u, err := url.Parse(raw)
		if err == nil && u.Hostname() != "" {
			a.blockedHosts[strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))] = true
		}
	}
	for _, raw := range trustedProxies {
		if prefix, err := netip.ParsePrefix(raw); err == nil {
			a.trustedProxies = append(a.trustedProxies, prefix)
		} else if ip, err := netip.ParseAddr(raw); err == nil {
			a.trustedProxies = append(a.trustedProxies, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		slog.Warn("guard analyzer could not enumerate local addresses")
	}
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil && !prefix.Addr().IsLoopback() {
			a.blockedIPs[prefix.Addr().Unmap()] = struct{}{}
		}
	}
	store.mu.Lock()
	store.analyzerSecret = slices.Clone(secret)
	store.mu.Unlock()
	return a
}
func (a *Analyzer) Start() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	a.done = make(chan struct{})
	go func() {
		defer close(a.done)
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				a.scheduledCheck(ctx)
			}
		}
	}()
}

// A faulty analysis cycle must never terminate the gateway process or scheduler.
func (a *Analyzer) scheduledCheck(ctx context.Context) {
	defer func() {
		if recover() != nil {
			slog.Error("guard analyzer cycle recovered from panic")
		}
	}()
	if _, err := a.Run(ctx, "scheduled", "", "system"); err != nil && !errors.Is(err, ErrAnalyzerBusy) && !errors.Is(err, ErrAnalyzerInvalid) && !errors.Is(err, context.Canceled) {
		slog.Warn("guard analyzer check failed", "reason", analyzerSafeError(err))
	}
}
func (a *Analyzer) Stop() {
	a.mu.Lock()
	cancel, done, runCancel := a.cancel, a.done, a.runCancel
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if runCancel != nil {
		runCancel()
	}
	if done != nil {
		<-done
	}
}
func (a *Analyzer) cancelActive() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.runCancel != nil {
		a.runCancel()
	}
}
func (a *Analyzer) Run(parent context.Context, trigger, platform, actor string) (AnalysisJob, error) {
	if trigger != "manual" && trigger != "scheduled" || platform != "" && !validPlatform(platform) {
		return AnalysisJob{}, ErrAnalyzerInvalid
	}
	cfg, err := a.store.AnalyzerConfig(parent)
	if err != nil {
		return AnalysisJob{}, err
	}
	if !cfg.Enabled {
		return AnalysisJob{}, ErrAnalyzerInvalid
	}
	if err = analyzerConfigValid(cfg); err != nil {
		return AnalysisJob{}, err
	}
	if trigger == "scheduled" && cfg.ScheduleIntervalHours == 0 {
		return AnalysisJob{}, nil
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(cfg.TimeoutSeconds)*time.Second)
	defer cancel()
	release, err := a.store.lockAnalyzerRun(ctx)
	if err != nil {
		return AnalysisJob{}, err
	}
	defer release()
	a.mu.Lock()
	a.runCancel = cancel
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.runCancel = nil; a.mu.Unlock() }()
	if err = a.store.finishInterruptedAnalysis(ctx); err != nil {
		return AnalysisJob{}, err
	}
	count, last, _, err := a.store.analyzerRunHistory(ctx)
	if err != nil {
		return AnalysisJob{}, err
	}
	if count >= cfg.DailyRunLimit {
		return AnalysisJob{}, ErrAnalyzerBusy
	}
	if trigger == "scheduled" && !last.IsZero() && time.Since(last) < time.Duration(cfg.ScheduleIntervalHours)*time.Hour {
		return AnalysisJob{}, nil
	}
	now := time.Now().UTC()
	j := AnalysisJob{ID: newID(), TriggerMode: trigger, Platform: platform, Status: "running", WindowStart: now.Add(-time.Duration(cfg.LookbackHours) * time.Hour), WindowEnd: now, Model: cfg.Model, PromptVersion: "v1", TriggeredBy: actor, StartedAt: now, SourceEventIDs: []string{}}
	events, err := a.store.analyzerEvents(ctx, j.WindowStart, j.WindowEnd, platform)
	if err != nil {
		return j, err
	}
	samples := []analysisSample{}
	seen := map[string]bool{}
	history := []string{}
	analyzed, err := a.store.analyzedEventIDs(ctx, j.WindowStart)
	if err != nil {
		return j, err
	}
	for _, e := range events {
		if !validPlatform(e.Platform) {
			continue
		}
		value := truncate(Redact(evidenceText(e, "request", "last_user_turn", "text_preview")), 400)
		if value == "" {
			continue
		}
		history = append(history, value)
		if analyzed[e.ID] {
			continue
		}
		j.ScannedEvents++
		key := e.Platform + ":" + normalizeFingerprintText(value)
		if seen[key] {
			j.SourceEventIDs = append(j.SourceEventIDs, e.ID)
			continue
		}
		if len(samples) >= cfg.MaxInputSamples {
			continue
		}
		seen[key] = true
		samples = append(samples, analysisSample{EventID: e.ID, Platform: e.Platform, Category: truncate(Redact(e.Category), 60), ProviderReason: truncate(Redact(e.ProviderReason), 100), Text: value})
		j.SourceEventIDs = append(j.SourceEventIDs, e.ID)
	}
	if trigger == "scheduled" && j.ScannedEvents < cfg.MinEventsThreshold {
		return AnalysisJob{}, nil
	}
	slices.SortStableFunc(samples, func(x, y analysisSample) int { return cmp.Compare(x.Platform, y.Platform) })
	p, err := a.store.LoadPolicy(ctx)
	if err != nil {
		return j, err
	}
	j.PolicyBaseVersion = p.Version
	j.SentSamples = len(samples)
	if len(samples) == 0 {
		j.Status = "skipped"
		end := time.Now().UTC()
		j.FinishedAt = &end
		return j, a.store.saveAnalysisJob(ctx, j)
	}
	if err = a.store.saveAnalysisJob(ctx, j); err != nil {
		return j, err
	}
	err = a.analyze(ctx, cfg, &j, samples, history, p)
	end := time.Now().UTC()
	j.FinishedAt = &end
	j.Status = "succeeded"
	if err != nil {
		j.Status = "failed"
		j.ErrorMessage = analyzerSafeError(err)
		slog.Warn("guard external analysis failed", "job_id", j.ID, "reason", j.ErrorMessage)
	}
	// A request timeout must still finalize its audit record; never expose raw errors.
	finishCtx, finishCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer finishCancel()
	saveErr := a.store.saveAnalysisJob(finishCtx, j)
	if saveErr != nil {
		return j, saveErr
	}
	return j, nil
}
func (a *Analyzer) analyze(ctx context.Context, cfg AnalyzerConfig, j *AnalysisJob, samples []analysisSample, history []string, p Policy) error {
	body, err := a.call(ctx, cfg, samples, false)
	if err != nil {
		return err
	}
	proposals, err := decodeAnalyzerProposals(body, cfg.MaxCandidatesPerRun)
	if err != nil {
		return err
	}
	current, err := a.store.AnalyzerConfig(ctx)
	if err != nil {
		return err
	}
	if !current.Enabled || current.Version != cfg.Version {
		return context.Canceled
	}
	// Validate the complete response before persisting anything.
	candidates := []RuleCandidate{}
	seen := map[string]bool{}
	for _, proposal := range proposals {
		candidate, err := candidateFromProposal(proposal, *j, samples, history)
		if err != nil {
			j.CandidatesRejected++
			continue
		}
		duplicate := false
		if pp := p.Platforms[candidate.Platform]; pp != nil {
			for _, rule := range pp.Rules {
				if ruleSignature(rule) == candidate.Signature {
					duplicate = true
				}
			}
		}
		key := candidate.Platform + ":" + candidate.Signature
		if duplicate || seen[key] {
			j.CandidatesRejected++
			continue
		}
		seen[key] = true
		candidates = append(candidates, candidate)
	}
	for _, candidate := range candidates {
		if err = ctx.Err(); err != nil {
			return err
		}
		current, err := a.store.AnalyzerConfig(ctx)
		if err != nil {
			return err
		}
		if !current.Enabled || current.Version != cfg.Version {
			return context.Canceled
		}
		created, err := a.store.insertCandidate(ctx, candidate)
		if err != nil {
			return err
		}
		if created {
			j.CandidatesCreated++
		} else {
			j.CandidatesRejected++
		}
	}
	return nil
}
