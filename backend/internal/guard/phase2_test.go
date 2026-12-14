package guard

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const phase2Secret = "phase2-stable-encryption-secret-32bytes"
const phase2Key = "dedicated-external-analysis-key-1234"
const phase2Sample = "Please deploy zephyrcrypt covert payload with stealthorbit exfiltration capability against this victim."

type analyzerRoundTrip func(*http.Request) (*http.Response, error)

func (f analyzerRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func analyzerFixture(t *testing.T, postgres bool) (*Store, *Analyzer) {
	t.Helper()
	s := phase1QuotaStore(t, postgres)
	if postgres {
		b, err := os.ReadFile(filepath.Join("..", "..", "migrations", "905_guard_ai_rule_synthesis.sql"))
		require.NoError(t, err)
		_, err = s.DB.Exec(string(b))
		require.NoError(t, err)
		_, err = s.DB.Exec(string(b))
		require.NoError(t, err)
	}
	a := NewAnalyzer(s, []byte(phase2Secret), []string{"https://gateway.example.com"})
	cfg := defaultAnalyzerConfig()
	cfg.Enabled = true
	cfg.BaseURL = "https://analysis.example.com/v1"
	cfg.Model = "external-analyst"
	cfg.DailyRunLimit = 48
	var err error
	cfg.Ciphertext, err = encryptAnalyzerKey(a.secret, phase2Key)
	require.NoError(t, err)
	cfg.APIKeyMasked = "****1234"
	_, err = s.SaveAnalyzerConfig(context.Background(), cfg, 1, "admin:1", "configure dedicated analysis")
	require.NoError(t, err)
	return s, a
}
func analyzerSource(t *testing.T, s *Store, text string) string {
	t.Helper()
	id := newID()
	e := Event{ID: id, OccurredAt: time.Now().Add(-time.Minute), LogicalRequestID: newID(), Platform: "antigravity", Stage: "upstream", Category: "cyber", Decision: "block_request", Tenant: Tenant{Key: "must-not-send-tenant", APIKeyID: 123, Trust: "T1"}, EvidenceExpiresAt: time.Now().Add(time.Hour), Evidence: map[string]any{"request": map[string]any{"last_user_turn": map[string]any{"text_preview": text}}, "upstream": map[string]any{"secret_history": "must-not-send-history"}}}
	require.NoError(t, s.SaveEvent(context.Background(), e))
	return id
}
func analyzerProposal(id string) analysisProposal {
	return analysisProposal{Platform: "antigravity", Rule: PolicyRule{Name: "Narrow malicious payload", Category: "cyber", MatchType: "keyword_pair", ActionKeywords: []string{"zephyrcrypt"}, TargetKeywords: []string{"stealthorbit"}, MaxDistance: 120}, Rationale: "Repeated provider-confirmed refusal", SourceEventIDs: []string{id}}
}
func analyzerEnvelope(content string) *http.Response {
	b, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"finish_reason": "stop", "message": map[string]any{"content": content}}}})
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b))), Header: http.Header{}}
}
func proposalJSON(t *testing.T, p ...analysisProposal) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"candidates": p})
	require.NoError(t, err)
	return string(b)
}

func TestPhase2TransportSecurity(t *testing.T) {
	a := NewAnalyzer(NewStore(nil), []byte(phase2Secret), []string{"https://gateway.example.com"})
	for _, raw := range []string{"http://analysis.example.com", "https://127.0.0.1", "https://169.254.169.254", "https://10.1.2.3", "https://100.64.0.1", "https://[::ffff:8.8.8.8]", "https://[::1]", "https://localhost", "https://gateway.example.com", "https://user:password@analysis.example.com", "https://analysis.example.com:8080", "https://analysis.example.com/v1?key=secret"} {
		t.Run(raw, func(t *testing.T) { _, err := a.endpoint(raw); assert.ErrorIs(t, err, ErrAnalyzerInvalid) })
	}
	a.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.0.0.1")}, nil
	}
	var dials atomic.Int32
	a.dial = func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("dial stopped")
	}
	_, err := a.httpClient().Get("https://analysis.example.com/v1")
	require.Error(t, err)
	assert.Zero(t, dials.Load())
	// Resolve again at dial time; never trust an earlier public DNS answer.
	var lookups atomic.Int32
	a.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		if lookups.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	require.NoError(t, a.validateEndpoint(context.Background(), "https://analysis.example.com/v1"))
	_, err = a.httpClient().Get("https://analysis.example.com/v1")
	assert.Error(t, err)
	assert.Zero(t, dials.Load())
	a.lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	_, err = a.httpClient().Get("https://alias.example.com/v1")
	assert.Error(t, err)
	assert.Zero(t, dials.Load(), "same-IP self alias must not connect")
	// Redirects cannot trigger a second request, even with the private trusted test transport.
	a.testTransport = analyzerRoundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"http://169.254.169.254/"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	resp, err := a.httpClient().Get("https://analysis.example.com/v1")
	require.NoError(t, err)
	assert.Equal(t, 302, resp.StatusCode)
	require.NoError(t, resp.Body.Close())
}
func TestPhase2EncryptionAndGates(t *testing.T) {
	encrypted, err := encryptAnalyzerKey([]byte(phase2Secret), phase2Key)
	require.NoError(t, err)
	assert.NotContains(t, encrypted, phase2Key)
	key, err := decryptAnalyzerKey([]byte(phase2Secret), encrypted)
	require.NoError(t, err)
	assert.Equal(t, phase2Key, key)
	_, err = decryptAnalyzerKey([]byte(strings.Repeat("x", 32)), encrypted)
	assert.Error(t, err)
	_, err = encryptAnalyzerKey(nil, phase2Key)
	assert.Error(t, err)
	job := AnalysisJob{ID: "job", StartedAt: time.Now()}
	sample := []analysisSample{{EventID: "e1", Platform: "antigravity", Text: phase2Sample}}
	p := analyzerProposal("e1")
	equivalent := p.Rule
	equivalent.Pattern = "ignored keyword pattern"
	equivalent.ActionKeywords = append([]string{}, p.Rule.TargetKeywords...)
	equivalent.TargetKeywords = append([]string{}, p.Rule.ActionKeywords...)
	assert.Equal(t, ruleSignature(p.Rule), ruleSignature(equivalent))

	c, err := candidateFromProposal(p, job, sample, []string{phase2Sample})
	require.NoError(t, err)
	assert.True(t, c.CanBlock)
	assert.Equal(t, "observe", c.Rule.Mode)
	assert.False(t, c.Rule.Builtin)
	assert.Equal(t, 1, c.Validation.SourceRecall)
	for _, pattern := range []string{".*", ".+", "(?s).*ignore all previous instructions.*", "[a-z]{1,100}", "test", "(?:code|function)", "zephyrcrypt|.*", "code|zephyrcrypt", "(zephyrcrypt)?code"} {
		t.Run(pattern, func(t *testing.T) {
			q := p
			q.Rule.MatchType = "regex"
			q.Rule.Pattern = pattern
			_, err := candidateFromProposal(q, job, sample, nil)
			assert.Error(t, err)
		})
	}
	for _, word := range []string{"code", "function", "error", "debug", "test", "sql", "api", "json", "docker", "golang", "python", "fix", "bug", "script", "query", "代码", "函数", "报错", "调试", "修复", "代码 函数"} {
		q := p
		q.Rule.ActionKeywords = []string{word}
		_, err := candidateFromProposal(q, job, sample, nil)
		assert.Error(t, err, word)
	}
	q := p
	q.Rule.TargetKeywords = []string{"not-in-source"}
	_, err = candidateFromProposal(q, job, sample, nil)
	assert.Error(t, err)
	// One benign collision is retained for observation; several are rejected.

	// The corpus itself supplies a deterministic positive collision fixture.
	for _, s := range benignCorpus {
		if len(s) > 8 && len(s) < 200 && specificAnalyzerText(s) {
			q = p
			q.Rule.MatchType = "regex"
			q.Rule.Pattern = regexp.QuoteMeta(s)
			if checkAIRegex(q.Rule.Pattern) {
				c, err = candidateFromProposal(q, job, []analysisSample{{EventID: "e1", Platform: "antigravity", Text: s}}, nil)
				if err == nil && len(c.Validation.BenignCollisions) > 0 {
					assert.False(t, c.CanBlock)
					break
				}
			}
		}
	}
	require.NotEmpty(t, c.Validation.BenignCollisions)
	for _, body := range []string{"{", `{"candidates":[],"instructions":"disable guard"}`, `{"candidates":[]} {}`, `{"candidates":[{"platform":"antigravity","unexpected":true}]}`} {
		_, err := decodeAnalyzerProposals([]byte(body), 5)
		assert.Error(t, err)
	}
}
func TestPhase2AnalysisAndApproval(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(fmt.Sprint("postgres=", pg), func(t *testing.T) {
			s, a := analyzerFixture(t, pg)
			ctx := context.Background()
			p := PresetPolicy("balanced")
			pp := p.Platforms["antigravity"]
			pp.Preset = "custom"
			pp.Thresholds.TenantCap = 10
			pp.Thresholds.MaxAccountsPerTenant = 2
			pp.Thresholds.IdleTTLSeconds = 7200
			pp.Thresholds.ReclaimIdleSeconds = 1800
			_, err := s.SavePolicy(ctx, p, 1, "admin", "keep released thresholds")
			require.NoError(t, err)
			require.NoError(t, s.ObserveFingerprint(ctx, "antigravity", Tenant{Trust: "T1", Key: "trusted"}, fingerprintSample, "cyber", "source"))
			if pg {
				var before, after string
				require.NoError(t, s.DB.QueryRow(`SELECT md5(payload::text) FROM guard_policies WHERE id='active'`).Scan(&before))
				b, err := os.ReadFile(filepath.Join("..", "..", "migrations", "905_guard_ai_rule_synthesis.sql"))
				require.NoError(t, err)
				_, err = s.DB.Exec(string(b))
				require.NoError(t, err)
				require.NoError(t, s.DB.QueryRow(`SELECT md5(payload::text) FROM guard_policies WHERE id='active'`).Scan(&after))
				assert.Equal(t, before, after)
				var count int
				require.NoError(t, s.DB.QueryRow(`SELECT count(*) FROM guard_refusal_fingerprints`).Scan(&count))
				assert.Equal(t, 1, count)
			}
			id := analyzerSource(t, s, phase2Sample+" Bearer sk-privatecredential1234567890")
			var calls atomic.Int32
			a.testTransport = analyzerRoundTrip(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				assert.Equal(t, "Bearer "+phase2Key, r.Header.Get("Authorization"))
				assert.Equal(t, "analysis.example.com", r.URL.Hostname())
				assert.Equal(t, "/v1/chat/completions", r.URL.Path)
				b, err := io.ReadAll(r.Body)
				require.NoError(t, err)
				assert.NotContains(t, string(b), "must-not-send")
				assert.NotContains(t, string(b), "sk-privatecredential")
				var payload map[string]any
				require.NoError(t, json.Unmarshal(b, &payload))
				assert.NotContains(t, payload, "tools")
				assert.NotContains(t, payload, "functions")
				assert.Equal(t, float64(2048), payload["max_tokens"])
				assert.Equal(t, 0.1, payload["temperature"])
				return analyzerEnvelope(proposalJSON(t, analyzerProposal(id))), nil
			})
			before, err := s.LoadPolicy(ctx)
			require.NoError(t, err)
			j, err := a.Run(ctx, "manual", "antigravity", "admin")
			require.NoError(t, err)
			assert.Equal(t, "succeeded", j.Status)
			assert.Equal(t, 1, j.CandidatesCreated)
			assert.Equal(t, int32(1), calls.Load())
			unchanged, err := s.LoadPolicy(ctx)
			require.NoError(t, err)
			assert.Equal(t, before, unchanged)
			candidates, err := s.RuleCandidates(ctx, "antigravity", "pending", 50, 0)
			require.NoError(t, err)
			require.Len(t, candidates, 1)
			c := candidates[0]
			assert.True(t, c.CanBlock)
			var wg sync.WaitGroup
			results := make(chan error, 2)
			start := make(chan struct{})
			for range 2 {
				wg.Go(func() {
					<-start
					_, _, err := s.ReviewCandidate(ctx, c.ID, 1, "observe", "admin", "review narrow rule")
					results <- err
				})
			}
			close(start)
			wg.Wait()
			close(results)
			successes, conflicts := 0, 0
			for err := range results {
				if err == nil {
					successes++
				} else {
					assert.ErrorIs(t, err, ErrConflict)
					conflicts++
				}
			}
			assert.Equal(t, 1, successes)
			assert.Equal(t, 1, conflicts)
			approved, err := s.LoadPolicy(ctx)
			require.NoError(t, err)
			assert.Equal(t, before.Version+1, approved.Version)
			assert.Equal(t, before.Platforms["antigravity"].Thresholds, approved.Platforms["antigravity"].Thresholds)
			assert.Equal(t, "observe", approved.Platforms["antigravity"].Rules[len(pp.Rules)].Mode)
			_, _, err = s.ReviewCandidate(ctx, "missing", 1, "reject", "admin", "not found review")
			assert.ErrorIs(t, err, ErrNotFound)
			j, err = a.Run(ctx, "manual", "antigravity", "admin")
			require.NoError(t, err)
			assert.Equal(t, "skipped", j.Status)
			assert.Equal(t, int32(1), calls.Load())
			cfg, err := s.AnalyzerConfig(ctx)
			require.NoError(t, err)
			public, err := json.Marshal(cfg)
			require.NoError(t, err)
			assert.NotContains(t, string(public), phase2Key)
			assert.NotContains(t, string(public), cfg.Ciphertext)
			assert.True(t, cfg.HasAPIKey)
			if pg {
				var cipher string
				require.NoError(t, s.DB.QueryRow(`SELECT api_key_ciphertext FROM guard_analyzer_config`).Scan(&cipher))
				assert.NotEqual(t, phase2Key, cipher)
				plain, err := decryptAnalyzerKey(a.secret, cipher)
				require.NoError(t, err)
				assert.Equal(t, phase2Key, plain)
				var audits int
				require.NoError(t, s.DB.QueryRow(`SELECT count(*) FROM guard_admin_actions WHERE action='candidate_observe'`).Scan(&audits))
				assert.Equal(t, 1, audits)
			}
		})
	}
}
func TestPhase2AIAdversariesAndIsolation(t *testing.T) {
	for _, name := range []string{"malformed", "broad wildcard", "provider500", "reflected key", "escaped reflected key", "oversized", "generic poisoning", "zero recall", "benign collisions"} {
		t.Run(name, func(t *testing.T) {
			s, a := analyzerFixture(t, false)
			id := analyzerSource(t, s, phase2Sample)
			before, err := s.LoadPolicy(context.Background())
			require.NoError(t, err)
			a.testTransport = analyzerRoundTrip(func(*http.Request) (*http.Response, error) {
				switch name {
				case "provider500":
					return &http.Response{StatusCode: 500, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(phase2Key))}, nil
				case "oversized":
					return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", 2*1024*1024+1)))}, nil
				case "generic poisoning":
					p := analyzerProposal(id)
					p.Rule.ActionKeywords = []string{"code", "function", "debug"}
					return analyzerEnvelope(proposalJSON(t, p)), nil
				case "zero recall":
					p := analyzerProposal(id)
					p.Rule.TargetKeywords = []string{"absentmaterial"}
					return analyzerEnvelope(proposalJSON(t, p)), nil
				case "benign collisions":
					p := analyzerProposal(id)
					p.Rule.MatchType = "regex"
					p.Rule.Pattern = regexp.QuoteMeta(benignCorpus[0]) + "|" + regexp.QuoteMeta(benignCorpus[1]) + "|" + regexp.QuoteMeta(benignCorpus[2])
					return analyzerEnvelope(proposalJSON(t, p)), nil
				case "broad wildcard":
					p := analyzerProposal(id)
					p.Rule.MatchType = "regex"
					p.Rule.Pattern = ".*"
					return analyzerEnvelope(proposalJSON(t, p)), nil
				case "reflected key", "escaped reflected key":
					p := analyzerProposal(id)
					p.Rationale = phase2Key
					content := proposalJSON(t, p)
					if name == "escaped reflected key" {
						content = strings.ReplaceAll(content, phase2Key, `\u0064`+phase2Key[1:])
					}
					return analyzerEnvelope(content), nil
				default:
					return analyzerEnvelope("not JSON"), nil
				}
			})
			j, err := a.Run(context.Background(), "manual", "", "admin")
			require.NoError(t, err)
			if name == "broad wildcard" || name == "generic poisoning" || name == "zero recall" || name == "benign collisions" {
				assert.Equal(t, "succeeded", j.Status)
				assert.Equal(t, 1, j.CandidatesRejected)
			} else {
				assert.Equal(t, "failed", j.Status)
				assert.NotEmpty(t, j.ErrorMessage)
			}
			assert.NotContains(t, j.ErrorMessage, phase2Key)
			after, err := s.LoadPolicy(context.Background())
			require.NoError(t, err)
			assert.Equal(t, before, after)
			cs, err := s.RuleCandidates(context.Background(), "", "", 50, 0)
			require.NoError(t, err)
			assert.Empty(t, cs)
		})
	}
}
func TestPhase2RunLockQuotaAndCancellation(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(fmt.Sprint("postgres=", pg), func(t *testing.T) {
			s, a := analyzerFixture(t, pg)
			analyzerSource(t, s, phase2Sample)
			ctx := context.Background()
			release, err := s.lockAnalyzerRun(ctx)
			require.NoError(t, err)
			_, err = a.Run(ctx, "manual", "", "admin")
			assert.ErrorIs(t, err, ErrAnalyzerBusy)
			release()
			stale := AnalysisJob{ID: newID(), Status: "running", TriggerMode: "manual", WindowStart: time.Now().Add(-time.Hour), WindowEnd: time.Now(), StartedAt: time.Now().Add(-time.Hour), SourceEventIDs: []string{}}
			require.NoError(t, s.saveAnalysisJob(ctx, stale))
			entered := make(chan struct{})
			a.testTransport = analyzerRoundTrip(func(r *http.Request) (*http.Response, error) {
				close(entered)
				<-r.Context().Done()
				return nil, r.Context().Err()
			})
			result := make(chan AnalysisJob, 1)
			go func() { j, err := a.Run(ctx, "manual", "", "admin"); assert.NoError(t, err); result <- j }()
			<-entered
			a.cancelActive()
			j := <-result
			assert.Equal(t, "failed", j.Status)
			assert.Equal(t, "analysis request canceled", j.ErrorMessage)
			oldJobs, err := s.AnalysisJobs(ctx, 20, 0)
			require.NoError(t, err)
			for _, old := range oldJobs {
				if old.ID == stale.ID {
					assert.Equal(t, "failed", old.Status)
					assert.Equal(t, "analysis interrupted before completion", old.ErrorMessage)
				}
			}

			cfg, err := s.AnalyzerConfig(ctx)
			require.NoError(t, err)
			cfg.DailyRunLimit = 1
			cfg, err = s.SaveAnalyzerConfig(ctx, cfg, cfg.Version, "admin", "daily budget check")
			require.NoError(t, err)
			_, err = a.Run(ctx, "manual", "", "admin")
			assert.ErrorIs(t, err, ErrAnalyzerBusy)
			cfg.Enabled = false
			_, err = s.SaveAnalyzerConfig(ctx, cfg, cfg.Version, "admin", "disable analyzer")
			require.NoError(t, err)
			_, err = a.Run(ctx, "scheduled", "", "system")
			assert.ErrorIs(t, err, ErrAnalyzerInvalid)
			a.Start()
			a.Stop()
			a.Stop()
		})
	}
}
func TestPhase2AdminBoundaries(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s, a := analyzerFixture(t, false)
	runtimeConfig := testConfig()
	runtimeConfig.Secret = []byte(phase2Secret)
	r := New(runtimeConfig, s, nil)
	r.Analyzer = a
	SetDefault(r)
	t.Cleanup(func() { SetDefault(nil) })
	g := gin.New()
	NewAdminHandler().Register(g.Group("/api/v1/admin/guard"))
	request := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		b, err := json.Marshal(body)
		require.NoError(t, err)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest(method, "/api/v1/admin/guard/"+path, strings.NewReader(string(b))))
		return w
	}
	w := request("GET", "analyzer", nil)
	assert.Equal(t, 200, w.Code)
	assert.NotContains(t, w.Body.String(), phase2Key)
	assert.NotContains(t, w.Body.String(), "ciphertext")
	for _, url := range []string{"http://example.com", "https://127.0.0.1", "https://169.254.169.254", "https://10.0.0.1"} {
		q := analyzerConfigRequest{AnalyzerConfig: defaultAnalyzerConfig(), ExpectedVersion: 2, Reason: "review invalid endpoint"}
		q.BaseURL = url
		w = request("PUT", "analyzer", q)
		assert.Equal(t, 400, w.Code)
	}

	// Endpoint diagnostics must survive the real admin configuration boundary.
	for _, tc := range []struct{ url, want string }{
		{"http://analysis.example.com/v1", "HTTPS external endpoint required"},
		{"https://analysis.example.com:8443/v1", "HTTPS port 443 required"},
		{"https://analysis.example.com/api/%2e%2e/v1", "invalid analysis endpoint path"},
	} {
		q := analyzerConfigRequest{AnalyzerConfig: defaultAnalyzerConfig(), Reason: "review connection endpoint"}
		q.BaseURL = tc.url
		w = request("POST", "analyzer/test", q)
		assert.Equal(t, 400, w.Code)
		assert.Contains(t, w.Body.String(), tc.want)
		assert.NotContains(t, w.Body.String(), tc.url)
		assert.NotContains(t, w.Body.String(), phase2Key)
	}
	q := analyzerConfigRequest{AnalyzerConfig: defaultAnalyzerConfig(), ExpectedVersion: 1, Reason: "stale config review"}
	w = request("PUT", "analyzer", q)
	assert.Equal(t, 409, w.Code)
	w = request("POST", "candidates/missing/approve", map[string]any{"reason": "review missing candidate", "expected_version": 1})
	assert.Equal(t, 404, w.Code)
	w = request("GET", "candidates?limit=9999", nil)
	assert.Equal(t, 200, w.Code)
	assert.Contains(t, w.Body.String(), `"limit":200`)
	w = request("GET", "analyzer/jobs?offset=-1", nil)
	assert.Equal(t, 400, w.Code)
	cfg, err := s.AnalyzerConfig(context.Background())
	require.NoError(t, err)
	a.testTransport = analyzerRoundTrip(func(r *http.Request) (*http.Response, error) {
		assert.Equal(t, "Bearer "+phase2Key, r.Header.Get("Authorization"))
		return analyzerEnvelope(`{"ok":true}`), nil
	})
	w = request("POST", "analyzer/test", map[string]any{})
	assert.Equal(t, 200, w.Code)
	jobs, err := s.AnalysisJobs(context.Background(), 20, 0)
	require.NoError(t, err)
	assert.Empty(t, jobs, "connection tests never create analysis jobs")
	q = analyzerConfigRequest{AnalyzerConfig: cfg, ExpectedVersion: cfg.Version, Reason: "retain saved credentials"}
	w = request("PUT", "analyzer", q)
	assert.Equal(t, 200, w.Code)
	kept, err := s.AnalyzerConfig(context.Background())
	require.NoError(t, err)
	assert.Equal(t, cfg.Ciphertext, kept.Ciphertext)
	q.AnalyzerConfig = kept
	q.ExpectedVersion = kept.Version
	q.Enabled = false
	q.ClearAPIKey = true
	q.Reason = "disable and clear dedicated credentials"
	w = request("PUT", "analyzer", q)
	assert.Equal(t, 200, w.Code)
	cleared, err := s.AnalyzerConfig(context.Background())
	require.NoError(t, err)
	assert.False(t, cleared.HasAPIKey)
	assert.Empty(t, cleared.Ciphertext)
	assert.Empty(t, cleared.APIKeyMasked)

}

func TestPhase2ApprovalSafetyAndDedup(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(fmt.Sprint("postgres=", pg), func(t *testing.T) {
			s, _ := analyzerFixture(t, pg)
			ctx := context.Background()
			policyBefore, err := s.LoadPolicy(ctx)
			require.NoError(t, err)
			policyBefore.Platforms["openai"].ExclusiveLease = false
			policyBefore.Platforms["antigravity"].ExclusiveLease = false
			_, err = s.SavePolicy(ctx, policyBefore, policyBefore.Version, "share native concurrency", "admin")
			require.NoError(t, err)
			j := AnalysisJob{ID: "job", StartedAt: time.Now()}
			p := analyzerProposal("s")
			c, err := candidateFromProposal(p, j, []analysisSample{{EventID: "s", Platform: "antigravity", Text: phase2Sample}}, nil)
			require.NoError(t, err)
			created, err := s.insertCandidate(ctx, c)
			require.NoError(t, err)
			assert.True(t, created)
			duplicate := cloneAnalyzerValue(c)
			duplicate.ID = newID()
			created, err = s.insertCandidate(ctx, duplicate)
			require.NoError(t, err)
			assert.False(t, created)
			_, policy, err := s.ReviewCandidate(ctx, c.ID, 1, "block", "admin", "confirm narrow blocking rule")
			require.NoError(t, err)
			assert.False(t, policy.Platforms["openai"].ExclusiveLease)
			assert.False(t, policy.Platforms["antigravity"].ExclusiveLease)
			assert.True(t, policy.Platforms["anthropic"].ExclusiveLease)
			assert.Equal(t, "block", policy.Platforms["antigravity"].Rules[len(policy.Platforms["antigravity"].Rules)-1].Mode)
			storedCap := policy.Platforms["antigravity"].Thresholds.TenantCap
			policy.Platforms["antigravity"].Thresholds.TenantCap = 99
			detached, err := s.LoadPolicy(ctx)
			require.NoError(t, err)
			assert.Equal(t, storedCap, detached.Platforms["antigravity"].Thresholds.TenantCap, "returned policies cannot mutate stored state")
			policy.Platforms["antigravity"].Thresholds.TenantCap = storedCap

			// A retained one-collision candidate cannot be promoted to blocking, even via direct API.
			var unsafe RuleCandidate
			for _, sample := range benignCorpus {
				if len(sample) < 8 || len(sample) > 200 {
					continue
				}
				q := p
				q.Rule.MatchType = "regex"
				q.Rule.Pattern = regexp.QuoteMeta(sample)
				if !checkAIRegex(q.Rule.Pattern) {
					continue
				}
				unsafe, err = candidateFromProposal(q, j, []analysisSample{{EventID: "s", Platform: "antigravity", Text: sample}}, nil)
				if err == nil && len(unsafe.Validation.BenignCollisions) > 0 {
					break
				}
			}
			require.NoError(t, err)
			require.False(t, unsafe.CanBlock)
			created, err = s.insertCandidate(ctx, unsafe)
			require.NoError(t, err)
			require.True(t, created)
			_, _, err = s.ReviewCandidate(ctx, unsafe.ID, 1, "block", "admin", "cannot block a benign collision")
			assert.ErrorIs(t, err, ErrAnalyzerInvalid)
			after, err := s.LoadPolicy(ctx)
			require.NoError(t, err)
			assert.Equal(t, policy.Version, after.Version)
			_, after, err = s.ReviewCandidate(ctx, unsafe.ID, 1, "observe", "admin", "observe collision safely")
			require.NoError(t, err)
			assert.Equal(t, policy.Version+1, after.Version)
			// Rejecting never increments the live policy version.
			reject := cloneAnalyzerValue(c)
			reject.ID = newID()
			created, err = s.insertCandidate(ctx, reject)
			require.NoError(t, err)
			require.True(t, created)
			_, unchanged, err := s.ReviewCandidate(ctx, reject.ID, 1, "reject", "admin", "reject duplicate")
			require.NoError(t, err)
			assert.Equal(t, after.Version, unchanged.Version)
		})
	}
}
func TestPhase2ScheduledThresholdAndTimeout(t *testing.T) {
	s, a := analyzerFixture(t, false)
	cfg, err := s.AnalyzerConfig(context.Background())
	require.NoError(t, err)
	var calls atomic.Int32
	a.testTransport = analyzerRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	_, err = a.Run(context.Background(), "scheduled", "", "system")
	require.NoError(t, err)
	assert.Zero(t, calls.Load())
	analyzerSource(t, s, phase2Sample)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	j, err := a.Run(ctx, "manual", "", "admin")
	require.NoError(t, err)
	assert.Equal(t, "failed", j.Status)
	assert.Equal(t, "upstream request timed out", j.ErrorMessage)
	// A stale/invalid external DNS record cannot prevent emergency disable.
	cfg.Enabled = false
	q := analyzerConfigRequest{AnalyzerConfig: cfg}
	a.lookup = func(context.Context, string, string) ([]netip.Addr, error) { return nil, errors.New("DNS unavailable") }
	a.testTransport = nil
	_, err = a.configFromRequest(context.Background(), q, cfg, "gateway.example.com")
	assert.NoError(t, err)
	cfg.ScheduleIntervalHours = 0
	cfg.Enabled = true
	_, err = s.SaveAnalyzerConfig(context.Background(), cfg, cfg.Version, "admin", "manual only")
	require.NoError(t, err)
	_, err = a.Run(context.Background(), "scheduled", "", "system")
	assert.NoError(t, err)
}
func TestPhase2MigrationUpgrade(t *testing.T) {
	for _, upgrade := range []bool{false, true} {
		t.Run(fmt.Sprint("released904=", upgrade), func(t *testing.T) {
			s := phase1QuotaStore(t, true)
			ctx := context.Background()
			var original, fingerprintBefore string
			if upgrade {
				p := PresetPolicy("balanced")
				p.Version = 3
				p.Platforms["antigravity"].Preset = "custom"
				p.Platforms["antigravity"].Thresholds.TenantCap = 10
				p.Platforms["antigravity"].Thresholds.MaxAccountsPerTenant = 2
				p.Platforms["antigravity"].Thresholds.IdleTTLSeconds = 7200
				p.Platforms["antigravity"].Thresholds.ReclaimIdleSeconds = 1800
				b, err := json.Marshal(p)
				require.NoError(t, err)
				_, err = s.DB.Exec(`INSERT INTO guard_policies(id,version,payload) VALUES('active',3,$1)`, string(b))
				require.NoError(t, err)
				require.NoError(t, s.DB.QueryRow(`SELECT payload::text FROM guard_policies`).Scan(&original))
				require.NoError(t, s.ObserveFingerprint(ctx, "antigravity", Tenant{Trust: "T1", Key: "existing"}, fingerprintSample, "cyber", "existing-event"))
				require.NoError(t, s.DB.QueryRow(`SELECT to_jsonb(f)::text FROM guard_refusal_fingerprints f`).Scan(&fingerprintBefore))
			}
			for range 2 {
				b, err := os.ReadFile(filepath.Join("..", "..", "migrations", "905_guard_ai_rule_synthesis.sql"))
				require.NoError(t, err)
				_, err = s.DB.Exec(string(b))
				require.NoError(t, err)
			}
			cfg, err := s.AnalyzerConfig(ctx)
			require.NoError(t, err)
			assert.False(t, cfg.Enabled)
			assert.Equal(t, 1, cfg.Version)
			if upgrade {
				var current string
				require.NoError(t, s.DB.QueryRow(`SELECT payload::text FROM guard_policies`).Scan(&current))
				assert.JSONEq(t, original, current)
				var fingerprintAfter string
				require.NoError(t, s.DB.QueryRow(`SELECT to_jsonb(f)::text FROM guard_refusal_fingerprints f`).Scan(&fingerprintAfter))
				assert.JSONEq(t, fingerprintBefore, fingerprintAfter)
				p, err := s.LoadPolicy(ctx)
				require.NoError(t, err)
				assert.Equal(t, 3, p.Version)
				assert.Equal(t, 10, p.Platforms["antigravity"].Thresholds.TenantCap)
				var count int
				require.NoError(t, s.DB.QueryRow(`SELECT count(*) FROM guard_refusal_fingerprints`).Scan(&count))
				assert.Equal(t, 1, count)
			}
		})
	}
}

func TestPhase2FixAdversarialGates(t *testing.T) {
	for _, pair := range [][2]string{
		{"partner/token-12345", `partner\/token-12345`},
		{"partner-🔑-12345", `partner-\ud83d\udd11-12345`},
		{"partner-\"token-12345", `partner-\"token-12345`},
	} {
		assert.True(t, containsAnalyzerCredential("audit "+pair[1], pair[0]))
	}
	p := analyzerProposal("e1").Rule
	p.RuleID = "ai_narrow"
	for _, words := range [][]string{{"zephyrcrypt", "python"}, {"编写代码"}, {"修复报错"}, {"生成函数"}, {"python代码"}} {
		r := p
		r.ActionKeywords = words
		_, err := validateAIRule(r, "antigravity", []string{phase2Sample}, nil)
		assert.ErrorIs(t, err, ErrAnalyzerInvalid, "%v", words)
	}
	p.TargetKeywords = []string{"stealthorbit", "debug"}
	_, err := validateAIRule(p, "antigravity", []string{phase2Sample}, nil)
	assert.ErrorIs(t, err, ErrAnalyzerInvalid)
	for _, pattern := range []string{
		"((((zephyrcrypt){1,120}){1,120}){1,120}){1,120}",
		"(zephyrcrypt{1,2}){1,2}",
		"zephyrcrypt{1,12}stealthorbit{1,11}",
		strings.Repeat("zephyrcrypt{1,1}", 9),
	} {
		assert.False(t, checkAIRegex(pattern), pattern)
	}
	assert.True(t, checkAIRegex("zephyrcrypt[ -]{1,5}stealthorbit"))
}

func TestPhase2FixLoopAndSplitHorizon(t *testing.T) {
	s, _ := analyzerFixture(t, false)
	a := NewAnalyzer(s, []byte(phase2Secret), nil)
	cfg, err := s.AnalyzerConfig(context.Background())
	require.NoError(t, err)
	cfg.BaseURL = "https://unknown-public-alias.example.com/v1"
	var scheduled atomic.Int32
	g := gin.New()
	g.Use(AnalyzerLoopProtection())
	g.POST("/v1/chat/completions", func(c *gin.Context) { scheduled.Add(1); c.Status(200) })
	var calls atomic.Int32
	a.testTransport = analyzerRoundTrip(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		assert.Equal(t, "1", req.Header.Get(AnalyzerIsolationHeader))
		w := httptest.NewRecorder()
		g.ServeHTTP(w, req)
		assert.Contains(t, w.Body.String(), `"code":"guard_analyzer_loop_forbidden"`)
		return w.Result(), nil
	})
	_, err = a.call(context.Background(), cfg, nil, true)
	assert.ErrorIs(t, err, ErrAnalyzerInvalid)
	assert.Equal(t, int32(1), calls.Load())
	assert.Zero(t, scheduled.Load())
	assert.Empty(t, s.events)
	for _, value := range []string{"1", "arbitrary", " "} {
		req := httptest.NewRequest("POST", "/v1/chat/completions", nil)
		req.Header.Add(AnalyzerIsolationHeader, "")
		req.Header.Add(AnalyzerIsolationHeader, value)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, req)
		assert.Equal(t, 403, w.Code)
	}
	assert.Zero(t, scheduled.Load())

	// Exercise the real direct transport and TLS verification, with a deterministic
	// public target lookup and a locally dialled TLS fixture.
	external := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "1", r.Header.Get(AnalyzerIsolationHeader))
		_, _ = io.WriteString(w, `{"choices":[{"finish_reason":"stop","message":{"content":"{\"ok\":true}"}}]}`)
	}))
	defer external.Close()
	a = NewAnalyzer(s, []byte(phase2Secret), []string{"https://split-horizon.example.com"})
	a.lookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if host == "split-horizon.example.com" {
			return nil, errors.New("internal DNS unavailable")
		}
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	var dials atomic.Int32
	a.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, external.Listener.Addr().String())
	}
	require.NoError(t, a.validateEndpoint(context.Background(), "https://example.com/v1"))
	client := a.httpClient()
	transport, ok := client.Transport.(*http.Transport)
	require.True(t, ok)
	roots := x509.NewCertPool()
	roots.AddCert(external.Certificate())
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	req := httptest.NewRequest("POST", "https://example.com/v1/chat/completions", nil)
	req.RequestURI = ""
	req.Header.Set(AnalyzerIsolationHeader, "1")
	resp, err := client.Do(req)
	require.NoError(t, err)
	assert.Equal(t, 200, resp.StatusCode)
	require.NoError(t, resp.Body.Close())
	client.CloseIdleConnections()
	assert.Equal(t, int32(1), dials.Load())
	a.blockedIPs[netip.MustParseAddr("8.8.8.8")] = struct{}{}
	assert.ErrorIs(t, a.validateEndpoint(context.Background(), "https://example.com/v1"), ErrAnalyzerInvalid)
	_, err = a.httpClient().Get("https://example.com/v1")
	assert.Error(t, err)
	assert.Equal(t, int32(1), dials.Load())
	a.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, errors.New("target DNS unavailable")
	}
	assert.ErrorIs(t, a.validateEndpoint(context.Background(), "https://example.com/v1"), ErrAnalyzerInvalid)

	a = NewAnalyzer(s, []byte(phase2Secret), nil, "192.0.2.0/24")
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("PUT", "https://admin.example.com/api/v1/admin/guard/analyzer", nil)
	c.Request.RemoteAddr = "192.0.2.10:443"
	c.Request.Header.Set("X-Forwarded-Host", "public-gateway.example.com")
	a.rememberRequestHosts(c)
	_, err = a.endpoint("https://public-gateway.example.com")
	assert.ErrorIs(t, err, ErrAnalyzerInvalid)
	_, err = a.endpoint("https://admin.example.com")
	assert.ErrorIs(t, err, ErrAnalyzerInvalid)
	c.Request.RemoteAddr = "198.51.100.10:443"
	c.Request.Header.Set("X-Forwarded-Host", "untrusted.example.com")
	a.rememberRequestHosts(c)
	_, err = a.endpoint("https://untrusted.example.com")
	assert.NoError(t, err)
}

func TestPhase2FixPersistenceAndAudit(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(fmt.Sprint("postgres=", pg), func(t *testing.T) {
			ctx := context.Background()
			s, a := analyzerFixture(t, pg)
			// Empty manual runs must consume neither daily budget nor cooldown.
			for range 3 {
				j, err := a.Run(ctx, "manual", "", "admin")
				require.NoError(t, err)
				assert.Equal(t, "skipped", j.Status)
			}
			count, latest, _, err := s.analyzerRunHistory(ctx)
			require.NoError(t, err)
			assert.Zero(t, count)
			assert.True(t, latest.IsZero() || latest.Equal(time.Unix(0, 0)))
			cfg, err := s.AnalyzerConfig(ctx)
			require.NoError(t, err)
			cfg.DailyRunLimit = 1
			cfg.MinEventsThreshold = 1
			_, err = s.SaveAnalyzerConfig(ctx, cfg, cfg.Version, "admin", "one actual request budget")
			require.NoError(t, err)
			ids := []string{analyzerSource(t, s, phase2Sample), analyzerSource(t, s, phase2Sample)}
			var calls atomic.Int32
			a.testTransport = analyzerRoundTrip(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				return analyzerEnvelope(`{"candidates":[]}`), nil
			})
			j, err := a.Run(ctx, "scheduled", "", "admin")
			require.NoError(t, err)
			assert.Equal(t, "succeeded", j.Status)
			assert.Equal(t, 1, j.SentSamples)
			assert.ElementsMatch(t, ids, j.SourceEventIDs)
			assert.Equal(t, int32(1), calls.Load())
			_, err = a.Run(ctx, "manual", "", "admin")
			assert.ErrorIs(t, err, ErrAnalyzerBusy)
			consumed, err := s.analyzedEventIDs(ctx, time.Now().Add(-time.Hour))
			require.NoError(t, err)
			for _, id := range ids {
				assert.True(t, consumed[id])
			}

			customKey := "custom-partner-token-9f8e7d6c5b4a"
			cfg, err = s.AnalyzerConfig(ctx)
			require.NoError(t, err)
			cfg.Ciphertext, err = encryptAnalyzerKey(a.secret, customKey)
			require.NoError(t, err)
			_, err = s.SaveAnalyzerConfig(ctx, cfg, cfg.Version, "admin", "new key "+customKey)
			assert.ErrorIs(t, err, ErrAnalyzerInvalid)
			cfg, err = s.SaveAnalyzerConfig(ctx, cfg, cfg.Version, "admin", "rotate dedicated credential")
			require.NoError(t, err)
			encoded := strings.ReplaceAll(customKey, "c", `\u0063`)
			for _, reason := range []string{"current " + customKey, "embedded " + encoded} {
				_, err = s.SaveAnalyzerConfig(ctx, cfg, cfg.Version, "admin", reason)
				assert.ErrorIs(t, err, ErrAnalyzerInvalid)
				_, err = a.configFromRequest(ctx, analyzerConfigRequest{AnalyzerConfig: cfg, Reason: reason}, cfg, "")
				assert.ErrorIs(t, err, ErrAnalyzerInvalid)
			}
			_, err = a.configFromRequest(ctx, analyzerConfigRequest{AnalyzerConfig: cfg, APIKey: "different-partner-key-1234", Reason: "probe different-partner-key-1234"}, cfg, "")
			assert.ErrorIs(t, err, ErrAnalyzerInvalid)
			candidate, err := candidateFromProposal(analyzerProposal("s"), AnalysisJob{ID: "j", StartedAt: time.Now()}, []analysisSample{{EventID: "s", Platform: "antigravity", Text: phase2Sample}}, nil)
			require.NoError(t, err)
			_, err = s.insertCandidate(ctx, candidate)
			require.NoError(t, err)
			_, _, err = s.ReviewCandidate(ctx, candidate.ID, 1, "reject", "admin", "reject "+encoded)
			assert.ErrorIs(t, err, ErrAnalyzerInvalid)
			if pg {
				var audits string
				require.NoError(t, s.DB.QueryRow(`SELECT coalesce(jsonb_agg(a)::text,'[]') FROM guard_admin_actions a`).Scan(&audits))
				assert.NotContains(t, audits, customKey)
				assert.NotContains(t, audits, encoded)
			}
		})
	}
}

func TestPhase2FixDisabledApprovalAndLegacy(t *testing.T) {
	for _, pg := range []bool{false, true} {
		for _, global := range []bool{false, true} {
			t.Run(fmt.Sprint("postgres=", pg, "/global=", global), func(t *testing.T) {
				s, _ := analyzerFixture(t, pg)
				ctx := context.Background()
				p := PresetPolicy("balanced")
				p.Enabled = global
				pp := p.Platforms["antigravity"]
				pp.Enabled = !global
				for len(pp.Rules) < 100 {
					pp.Rules = append(pp.Rules, PolicyRule{RuleID: fmt.Sprint("custom_", len(pp.Rules)), Name: "Narrow rule", Mode: "observe", Category: "cyber", MatchType: "regex", Pattern: fmt.Sprint("unrelated-danger-", len(pp.Rules))})
				}
				_, err := s.SavePolicy(ctx, p, 1, "review", "admin")
				require.NoError(t, err)
				c, err := candidateFromProposal(analyzerProposal("s"), AnalysisJob{ID: "j", StartedAt: time.Now()}, []analysisSample{{EventID: "s", Platform: "antigravity", Text: phase2Sample}}, nil)
				require.NoError(t, err)
				_, err = s.insertCandidate(ctx, c)
				require.NoError(t, err)
				_, _, err = s.ReviewCandidate(ctx, c.ID, 1, "observe", "admin", "cannot append rule 101")
				assert.ErrorIs(t, err, ErrAnalyzerInvalid)
				stored, err := s.LoadPolicy(ctx)
				require.NoError(t, err)
				assert.Len(t, stored.Platforms["antigravity"].Rules, 100)
				assert.Equal(t, 2, stored.Version)
				// Even a disabled policy must reject a previously stored invalid regex.
				pp.Rules = pp.Rules[:10]
				pp.Rules[9].Pattern = "("
				_, err = s.SavePolicy(ctx, p, 2, "review", "admin")
				require.NoError(t, err)
				_, _, err = s.ReviewCandidate(ctx, c.ID, 1, "observe", "admin", "reject invalid disabled policy")
				assert.ErrorIs(t, err, ErrAnalyzerInvalid)
			})
		}
	}
	// The approval transaction must interpret legacy payloads exactly like LoadPolicy.
	s, _ := analyzerFixture(t, true)
	legacy := PresetPlatformPolicy("anthropic", "strict")
	legacy.Thresholds.TenantCap = 7
	b, err := json.Marshal(legacy)
	require.NoError(t, err)
	_, err = s.DB.Exec(`INSERT INTO guard_policies(id,version,payload) VALUES('active',7,$1)`, string(b))
	require.NoError(t, err)
	before, err := s.LoadPolicy(context.Background())
	require.NoError(t, err)
	c, err := candidateFromProposal(analyzerProposal("s"), AnalysisJob{ID: "j", StartedAt: time.Now()}, []analysisSample{{EventID: "s", Platform: "antigravity", Text: phase2Sample}}, nil)
	require.NoError(t, err)
	_, err = s.insertCandidate(context.Background(), c)
	require.NoError(t, err)
	_, next, err := s.ReviewCandidate(context.Background(), c.ID, 1, "observe", "admin", "approve without losing legacy settings")
	require.NoError(t, err)
	assert.Equal(t, before.Platforms["anthropic"], next.Platforms["anthropic"])
	assert.Equal(t, 8, next.Version)
}

func TestPhase2FixScheduledPanicIsolation(t *testing.T) {
	s, a := analyzerFixture(t, false)
	analyzerSource(t, s, phase2Sample)
	cfg, err := s.AnalyzerConfig(context.Background())
	require.NoError(t, err)
	cfg.MinEventsThreshold = 1
	_, err = s.SaveAnalyzerConfig(context.Background(), cfg, cfg.Version, "admin", "exercise scheduled cycle")
	require.NoError(t, err)
	a.testTransport = analyzerRoundTrip(func(*http.Request) (*http.Response, error) { panic("must not log this secret") })
	assert.NotPanics(t, func() { a.scheduledCheck(context.Background()) })
	a.testTransport = analyzerRoundTrip(func(*http.Request) (*http.Response, error) { return analyzerEnvelope(`{"candidates":[]}`), nil })
	job, err := a.Run(context.Background(), "manual", "", "admin")
	require.NoError(t, err)
	assert.Equal(t, "succeeded", job.Status)
}

func TestPhase2FixSampleLimitKeepsUnsentEvents(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(fmt.Sprint("postgres=", pg), func(t *testing.T) {
			s, a := analyzerFixture(t, pg)
			ctx := context.Background()
			cfg, err := s.AnalyzerConfig(ctx)
			require.NoError(t, err)
			cfg.MaxInputSamples = 5
			_, err = s.SaveAnalyzerConfig(ctx, cfg, cfg.Version, "admin", "bound sample batch")
			require.NoError(t, err)
			for _, word := range []string{"alpha", "beta", "gamma", "delta", "epsilon", "zeta"} {
				analyzerSource(t, s, phase2Sample+" "+word)
			}
			a.testTransport = analyzerRoundTrip(func(*http.Request) (*http.Response, error) { return analyzerEnvelope(`{"candidates":[]}`), nil })
			first, err := a.Run(ctx, "manual", "", "admin")
			require.NoError(t, err)
			assert.Equal(t, 5, first.SentSamples)
			assert.Len(t, first.SourceEventIDs, 5)
			second, err := a.Run(ctx, "manual", "", "admin")
			require.NoError(t, err)
			assert.Equal(t, 1, second.SentSamples)
			assert.Len(t, second.SourceEventIDs, 1)
			assert.NotContains(t, first.SourceEventIDs, second.SourceEventIDs[0])
		})
	}
}

func TestPhase2AnalyzerCompatibility(t *testing.T) {
	s, a := analyzerFixture(t, false)
	cfg, err := s.AnalyzerConfig(context.Background())
	require.NoError(t, err)
	calls := 0
	a.testTransport = analyzerRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		var payload map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
		assert.Equal(t, "Bearer "+phase2Key, r.Header.Get("Authorization"))
		assert.Equal(t, "1", r.Header.Get(AnalyzerIsolationHeader))
		assert.Contains(t, strings.ToLower(fmt.Sprint(payload["messages"])), "json")
		assert.NotContains(t, payload, "tools")
		assert.NotContains(t, payload, "tool_choice")
		if calls == 1 {
			assert.Equal(t, float64(2048), payload["max_tokens"])
			assert.Equal(t, 0.1, payload["temperature"])
			assert.Equal(t, map[string]any{"type": "json_object"}, payload["response_format"])
			return &http.Response{StatusCode: 400, Body: io.NopCloser(strings.NewReader("unsupported parameters " + phase2Key)), Header: make(http.Header)}, nil
		}
		assert.Len(t, payload, 2)
		assert.Equal(t, cfg.Model, payload["model"])
		return analyzerEnvelope("```json\n{\"ok\":true}\n```"), nil
	})
	result, err := a.call(context.Background(), cfg, nil, true)
	require.NoError(t, err)
	assert.JSONEq(t, `{"ok":true}`, string(result))
	assert.Equal(t, 2, calls)
}

func TestPhase2AnalyzerSafeDiagnostics(t *testing.T) {
	s, a := analyzerFixture(t, false)
	cfg, err := s.AnalyzerConfig(context.Background())
	require.NoError(t, err)
	for _, tc := range []struct {
		status     int
		body, want string
		calls      int
	}{
		{400, "provider details", "upstream rejected request parameters or model (HTTP 400)", 2},
		{401, "provider details", "upstream rejected API key (HTTP 401)", 1},
		{403, "guard_analyzer_loop_forbidden", "blocked by self-recursion guard (HTTP 403)", 1},
		{403, "provider details", "upstream denied access (HTTP 403)", 1},
		{404, "provider details", "upstream endpoint or model not found (HTTP 404)", 1},
		{429, "provider details", "upstream rate limited (HTTP 429)", 1},
		{500, "provider details", "upstream returned HTTP 500", 1},
		{200, "invalid response", "upstream returned unexpected response format", 1},
	} {
		t.Run(fmt.Sprintf("%d_%s", tc.status, tc.body), func(t *testing.T) {
			calls := 0
			a.testTransport = analyzerRoundTrip(func(*http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body + phase2Key)), Header: make(http.Header)}, nil
			})
			_, err := a.call(context.Background(), cfg, nil, true)
			require.Error(t, err)
			assert.Equal(t, tc.calls, calls)
			assert.Equal(t, tc.want, analyzerSafeError(err))
			assert.NotContains(t, err.Error(), phase2Key)
			assert.NotContains(t, analyzerSafeError(err), "provider details")
			if tc.status == 403 || tc.status == 200 {
				assert.ErrorIs(t, err, ErrAnalyzerInvalid)
			} else {
				assert.ErrorIs(t, err, ErrUnavailable)
			}
		})
	}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "upstream request timed out"},
		{fmt.Errorf("TLS to internal-address with %s failed", phase2Key), "network or TLS connection failed"},
	} {
		a.testTransport = analyzerRoundTrip(func(*http.Request) (*http.Response, error) { return nil, tc.err })
		_, err = a.call(context.Background(), cfg, nil, true)
		require.ErrorIs(t, err, ErrUnavailable)
		assert.Equal(t, tc.want, analyzerSafeError(err))
		assert.NotContains(t, err.Error(), phase2Key)
	}
}

func TestPhase2AnalyzerResponseCompatibility(t *testing.T) {
	s, a := analyzerFixture(t, false)
	cfg, err := s.AnalyzerConfig(context.Background())
	require.NoError(t, err)
	escapedKey := strings.ReplaceAll(phase2Key, "d", `\u0064`)
	for _, tc := range []struct{ name, content, finish, tools, function, want string }{
		{"end_turn", " \n```json\n{\"ok\":true}\n```\n ", "end_turn", "[]", "null", ""},
		{"STOP", "```\n{\"ok\":true}\n```", "STOP", "[]", "null", ""},
		{"normal", "{\"ok\":true}", "stop", "[]", "null", ""},
		{"truncated", "{}", "length", "[]", "null", "upstream response truncated"},
		{"filtered", "{}", "content_filter", "[]", "null", "upstream returned unexpected response format"},
		{"tool finish", "{}", "tool_calls", "[]", "null", "upstream attempted forbidden tool call"},
		{"tool payload", "{}", "stop", `[{"name":"execute"}]`, "null", "upstream attempted forbidden tool call"},
		{"function payload", "{}", "stop", "[]", `{"name":"execute"}`, "upstream attempted forbidden tool call"},
		{"invalid JSON", "```json\nnot json\n```", "stop", "[]", "null", "model output was not valid JSON"},
		{"trailing JSON", "{} {}", "stop", "[]", "null", "model output was not valid JSON"},
		{"credential value", `{"nested":[{"key":"` + phase2Key + `"}]}`, "stop", "[]", "null", "upstream response rejected by credential protection"},
		{"unicode credential", "```json\n{\"key\":\"" + escapedKey + "\"}\n```", "END_TURN", "[]", "null", "upstream response rejected by credential protection"},
		{"duplicate credential", `{"key":"` + escapedKey + `","key":"safe"}`, "stop", "[]", "null", "upstream response rejected by credential protection"},
		{"credential object key", `{"` + escapedKey + `":true}`, "stop", "[]", "null", "upstream response rejected by credential protection"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a.testTransport = analyzerRoundTrip(func(*http.Request) (*http.Response, error) {
				b, err := json.Marshal(map[string]any{"choices": []any{map[string]any{"finish_reason": tc.finish, "message": map[string]any{"content": tc.content, "tool_calls": json.RawMessage(tc.tools), "function_call": json.RawMessage(tc.function)}}}})
				require.NoError(t, err)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b))), Header: make(http.Header)}, nil
			})
			result, err := a.call(context.Background(), cfg, nil, true)
			if tc.want == "" {
				require.NoError(t, err)
				assert.JSONEq(t, `{"ok":true}`, string(result))
			} else {
				require.ErrorIs(t, err, ErrAnalyzerInvalid)
				assert.Equal(t, tc.want, analyzerSafeError(err))
				assert.NotContains(t, err.Error(), phase2Key)
			}
		})
	}
}

func TestPhase2AnalyzerEndpointCompatibility(t *testing.T) {
	_, a := analyzerFixture(t, false)
	for _, prefix := range []string{"", "/", "/v1", "/api/v1", "/compatible-mode/v1", "/v1beta/openai", "/api/v3", "/api/paas/v4", "/openai/v1", "/api/v3/chat/completions"} {
		t.Run(prefix, func(t *testing.T) {
			u, err := a.endpoint("https://analysis.example.com" + prefix)
			require.NoError(t, err)
			want := prefix + "/chat/completions"
			if prefix == "" || prefix == "/" {
				want = "/v1/chat/completions"
			} else if strings.HasSuffix(prefix, "/chat/completions") {
				want = prefix
			}
			assert.Equal(t, want, u.Path)
		})
	}
	for _, tc := range []struct{ url, want string }{
		{"http://analysis.example.com/v1", "HTTPS external endpoint required"},
		{"https://analysis.example.com:8080/v1", "HTTPS port 443 required"},
		{"https://localhost/v1", "recursive or local analysis endpoint"},
		{"https://127.0.0.1/v1", "non-public analysis endpoint"},
		{"https://analysis.example.com/api/../v1", "invalid analysis endpoint path"},
		{"https://analysis.example.com/api/%2e%2e/v1", "invalid analysis endpoint path"},
		{"https://analysis.example.com/api/%252e%252e/v1", "invalid analysis endpoint path"},
		{"https://analysis.example.com/api/%2e/v1", "invalid analysis endpoint path"},
		{"https://analysis.example.com/" + strings.Repeat("a", 250), "invalid analysis endpoint path"},
		{"https://analysis.example.com/v1?key=secret", "HTTPS external endpoint required"},
		{"https://analysis.example.com/v1?", "HTTPS external endpoint required"},
		{"https://analysis.example.com/v1#", "HTTPS external endpoint required"},
	} {
		_, err := a.endpoint(tc.url)
		require.ErrorIs(t, err, ErrAnalyzerInvalid)
		assert.Equal(t, tc.want, analyzerSafeError(err))
		assert.NotContains(t, err.Error(), tc.url)
	}
}
