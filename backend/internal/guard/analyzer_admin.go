package guard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/gin-gonic/gin"
)

type analyzerConfigRequest struct {
	AnalyzerConfig
	APIKey          string `json:"api_key"`
	ClearAPIKey     bool   `json:"clear_api_key"`
	ExpectedVersion int    `json:"expected_version"`
	Reason          string `json:"reason"`
}

func validAnalyzerReason(reason string) bool {
	n := utf8.RuneCountInString(strings.TrimSpace(reason))
	return n >= 3 && n <= 1000
}
func analyzerError(c *gin.Context, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrAnalyzerInvalid) {
		message := "invalid analyzer configuration or candidate validation failed"
		var diagnostic *analyzerDiagnosticError
		if errors.As(err, &diagnostic) {
			message = analyzerSafeError(err)
		}
		response.Error(c, 400, message)
		return true
	}
	if errors.Is(err, ErrAnalyzerBusy) {
		response.Error(c, 429, "analyzer already running or daily limit reached")
		return true
	}
	return guardError(c, err)
}
func analyzerBind(c *gin.Context, v any) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 128*1024)
	if c.ShouldBindJSON(v) != nil {
		response.BadRequest(c, "invalid analyzer request")
		return false
	}
	return true
}
func analyzerPage(c *gin.Context, defaultLimit, maxLimit int) (int, int, bool) {
	limit, offset := defaultLimit, 0
	for _, p := range []struct {
		name  string
		value *int
		max   int
	}{{"limit", &limit, maxLimit}, {"offset", &offset, 100000}} {
		if raw := c.Query(p.name); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 0 || (p.name == "limit" && n == 0) {
				response.BadRequest(c, "invalid pagination")
				return 0, 0, false
			}
			if p.name == "limit" {
				n = min(n, p.max)
			} else if n > p.max {
				response.BadRequest(c, "invalid pagination")
				return 0, 0, false
			}
			*p.value = n
		}
	}
	return limit, offset, true
}
func (a *Analyzer) configFromRequest(ctx context.Context, q analyzerConfigRequest, current AnalyzerConfig, requestHost string) (AnalyzerConfig, error) {
	if _, err := a.store.analyzerAuditReason(ctx, q.Reason); err != nil {
		return AnalyzerConfig{}, err
	}
	if containsAnalyzerCredential(q.Reason, strings.TrimSpace(q.APIKey)) {
		return AnalyzerConfig{}, ErrAnalyzerInvalid
	}
	cfg := q.AnalyzerConfig
	cfg.Ciphertext = current.Ciphertext
	cfg.APIKeyMasked = current.APIKeyMasked
	cfg.BaseURL = strings.TrimSpace(cfg.BaseURL)
	cfg.Model = strings.TrimSpace(cfg.Model)
	if q.ClearAPIKey && q.APIKey != "" {
		return cfg, ErrAnalyzerInvalid
	}
	if q.ClearAPIKey {
		cfg.Ciphertext = ""
		cfg.APIKeyMasked = ""
	}
	if q.APIKey != "" {
		key := strings.TrimSpace(q.APIKey)
		if len(key) < 8 {
			return cfg, ErrAnalyzerInvalid
		}
		var err error
		cfg.Ciphertext, err = encryptAnalyzerKey(a.secret, key)
		if err != nil {
			return cfg, err
		}
		cfg.APIKeyMasked = "****" + key[len(key)-4:]
	}
	cfg.HasAPIKey = cfg.Ciphertext != ""
	if err := analyzerConfigValid(cfg); err != nil {
		return cfg, err
	}
	// Emergency disable must remain available during external DNS/provider outages.
	if !cfg.Enabled && cfg.BaseURL == current.BaseURL {
		return cfg, nil
	}
	if cfg.BaseURL != "" {
		u, err := a.endpoint(cfg.BaseURL)
		if err != nil {
			return cfg, err
		}
		host := requestHost
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), strings.TrimSuffix(host, ".")) {
			return cfg, &analyzerDiagnosticError{ErrAnalyzerInvalid, "recursive or local analysis endpoint"}
		}
		if err = a.validateEndpoint(ctx, cfg.BaseURL); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

// Remember only a directly observed Host or forwarding metadata from a configured
// trusted proxy. These identities also protect later scheduled analyses.
func (a *Analyzer) rememberRequestHosts(c *gin.Context) {
	hosts := []string{c.Request.Host}
	ip, err := netip.ParseAddr(c.RemoteIP())
	if err == nil {
		for _, prefix := range a.trustedProxies {
			if prefix.Contains(ip) {
				hosts = append(hosts, strings.Split(c.GetHeader("X-Forwarded-Host"), ",")...)
				break
			}
		}
	}
	a.identityMu.Lock()
	defer a.identityMu.Unlock()
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if host != "" {
			a.blockedHosts[host] = true
		}
	}
}
func (h *AdminHandler) Analyzer(c *gin.Context) {
	rt := Default()
	cfg, err := rt.Store.AnalyzerConfig(c.Request.Context())
	if analyzerError(c, err) {
		return
	}
	jobs, err := rt.Store.AnalysisJobs(c.Request.Context(), 10, 0)
	if analyzerError(c, err) {
		return
	}
	response.Success(c, gin.H{"config": cfg, "jobs": jobs})
}
func (h *AdminHandler) UpdateAnalyzer(c *gin.Context) {
	q := analyzerConfigRequest{AnalyzerConfig: defaultAnalyzerConfig()}
	if !analyzerBind(c, &q) {
		return
	}
	if !validAnalyzerReason(q.Reason) || q.ExpectedVersion < 1 {
		response.BadRequest(c, "reason and expected_version are required")
		return
	}
	rt := Default()
	current, err := rt.Store.AnalyzerConfig(c.Request.Context())
	if analyzerError(c, err) {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()
	rt.Analyzer.rememberRequestHosts(c)
	cfg, err := rt.Analyzer.configFromRequest(ctx, q, current, c.Request.Host)
	if analyzerError(c, err) {
		return
	}
	saved, err := rt.Store.SaveAnalyzerConfig(ctx, cfg, q.ExpectedVersion, actor(c), strings.TrimSpace(q.Reason))
	if analyzerError(c, err) {
		return
	}
	if !saved.Enabled {
		rt.Analyzer.cancelActive()
	}
	response.Success(c, saved)
}
func (h *AdminHandler) TestAnalyzer(c *gin.Context) {
	rt := Default()
	cfg, err := rt.Store.AnalyzerConfig(c.Request.Context())
	if analyzerError(c, err) {
		return
	}
	q := analyzerConfigRequest{AnalyzerConfig: cfg}
	if !analyzerBind(c, &q) {
		return
	}
	validateCtx, validateCancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer validateCancel()
	rt.Analyzer.rememberRequestHosts(c)
	cfg, err = rt.Analyzer.configFromRequest(validateCtx, q, cfg, c.Request.Host)
	if analyzerError(c, err) {
		return
	}
	if cfg.Ciphertext == "" || cfg.Model == "" || cfg.BaseURL == "" {
		analyzerError(c, ErrAnalyzerInvalid)
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), time.Duration(cfg.TimeoutSeconds)*time.Second)
	defer cancel()
	release, err := rt.Store.lockAnalyzerRun(ctx)
	if analyzerError(c, err) {
		return
	}
	defer release()
	started := time.Now()
	_, err = rt.Analyzer.call(ctx, cfg, nil, true)
	msg := ""
	if err != nil {
		msg = analyzerSafeError(err)
	}
	response.Success(c, gin.H{"connected": err == nil, "latency_ms": time.Since(started).Milliseconds(), "error_message": msg})
}
func (h *AdminHandler) RunAnalyzer(c *gin.Context) {
	var q struct {
		Platform string `json:"platform"`
	}
	if !analyzerBind(c, &q) {
		return
	}
	job, err := Default().Analyzer.Run(c.Request.Context(), "manual", q.Platform, actor(c))
	if analyzerError(c, err) {
		return
	}
	response.Success(c, job)
}
func (h *AdminHandler) AnalyzerJobs(c *gin.Context) {
	limit, offset, ok := analyzerPage(c, 20, 100)
	if !ok {
		return
	}
	items, err := Default().Store.AnalysisJobs(c.Request.Context(), limit, offset)
	if analyzerError(c, err) {
		return
	}
	response.Success(c, gin.H{"items": items, "limit": limit, "offset": offset})
}
func (h *AdminHandler) Candidates(c *gin.Context) {
	platform, status := c.Query("platform"), c.Query("status")
	if platform != "" && !validPlatform(platform) || status != "" && !slices.Contains([]string{"pending", "approved_observe", "approved_block", "rejected", "superseded"}, status) {
		response.BadRequest(c, "invalid candidate filter")
		return
	}
	limit, offset, ok := analyzerPage(c, 50, 200)
	if !ok {
		return
	}
	items, err := Default().Store.RuleCandidates(c.Request.Context(), platform, status, limit, offset)
	if analyzerError(c, err) {
		return
	}
	response.Success(c, gin.H{"items": items, "limit": limit, "offset": offset})
}
func (h *AdminHandler) ReviewCandidate(reject bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		var q struct {
			Mode    string `json:"mode"`
			Reason  string `json:"reason"`
			Version int    `json:"expected_version"`
		}
		if !analyzerBind(c, &q) {
			return
		}
		if !validAnalyzerReason(q.Reason) || q.Version < 1 {
			response.BadRequest(c, "reason and expected_version are required")
			return
		}
		if reject {
			q.Mode = "reject"
		} else if q.Mode == "" {
			q.Mode = "observe"
		}
		if q.Mode != "observe" && q.Mode != "block" && (!reject || q.Mode != "reject") {
			analyzerError(c, ErrAnalyzerInvalid)
			return
		}
		rt := Default()
		rt.policyMu.Lock()
		defer rt.policyMu.Unlock()
		item, p, err := rt.Store.ReviewCandidate(c.Request.Context(), c.Param("id"), q.Version, q.Mode, actor(c), strings.TrimSpace(q.Reason))
		if analyzerError(c, err) {
			return
		}
		if !reject {
			compiled, errs := compilePolicy(p)
			if len(errs) == 0 {
				rt.policy.cache.Store(&policyCache{compiled: compiled, checked: time.Now()})
			} else {
				rt.policy.cache.Store(nil)
			}
		}
		response.Success(c, gin.H{"candidate": item, "policy_version": p.Version})
	}
}
