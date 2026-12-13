package guard

import (
	"context"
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
	r := New(testConfig(), s, nil)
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
	assert.Equal(t, "analysis request timed out", j.ErrorMessage)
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
