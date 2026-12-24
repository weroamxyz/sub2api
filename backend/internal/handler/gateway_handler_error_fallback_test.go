package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/guard"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	middleware "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGatewayEnsureForwardErrorResponse_WritesFallbackWhenNotWritten(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)

	h := &GatewayHandler{}
	wrote := h.ensureForwardErrorResponse(c, false)

	require.True(t, wrote)
	require.Equal(t, http.StatusBadGateway, w.Code)

	var parsed map[string]any
	err := json.Unmarshal(w.Body.Bytes(), &parsed)
	require.NoError(t, err)
	assert.Equal(t, "error", parsed["type"])
	errorObj, ok := parsed["error"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "upstream_error", errorObj["type"])
	assert.Equal(t, "Upstream request failed", errorObj["message"])
}

// Writer 已写后 ensureForwardErrorResponse 必须把错误以 SSE 形式追加，
// 而不是 silent EOF。非 /responses 路径走 legacy data:{"type":"error"} 分支。
func TestGatewayEnsureForwardErrorResponse_AppendsSSEAfterWritten(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.String(http.StatusTeapot, "already written")

	h := &GatewayHandler{}
	wrote := h.ensureForwardErrorResponse(c, false)

	require.True(t, wrote)
	require.Equal(t, http.StatusTeapot, w.Code)
	assert.Contains(t, w.Body.String(), "already written")
	assert.Contains(t, w.Body.String(), `data: {"type":"error"`)
}

func TestGatewayEnsureForwardErrorResponse_SkipsCommittedSSEError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, EndpointResponses, nil)
	c.Header("Content-Type", "text/event-stream")
	_, _ = c.Writer.WriteString("event: error\ndata: {\"type\":\"error\"}\n\n")
	service.MarkResponseCommitted(c)

	h := &GatewayHandler{}
	wrote := h.ensureForwardErrorResponse(c, true)

	require.False(t, wrote)
	require.Equal(t, 1, strings.Count(w.Body.String(), "event: error"))
}

// 客户端已断开且响应未提交：不补写 502，标记 499 供访问日志与 ops 归类。
func TestGatewayEnsureForwardErrorResponse_SkipsCanceledClient(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	ctx, cancel := context.WithCancel(context.Background())
	c.Request = httptest.NewRequest(http.MethodPost, EndpointMessages, nil).WithContext(ctx)
	cancel()

	h := &GatewayHandler{}
	wrote := h.ensureForwardErrorResponse(c, false)

	require.False(t, wrote)
	require.Equal(t, statusClientClosedRequest, c.Writer.Status())
	require.Empty(t, w.Body.String())
}

// 客户端已断开但流已开始：状态码已固化为 200，不再向断开的连接追加错误帧。
func TestGatewayEnsureForwardErrorResponse_CanceledClientAfterStreamStartedAppendsNothing(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	ctx, cancel := context.WithCancel(context.Background())
	c.Request = httptest.NewRequest(http.MethodPost, EndpointMessages, nil).WithContext(ctx)
	c.Header("Content-Type", "text/event-stream")
	_, _ = c.Writer.WriteString(":\n\n")
	cancel()

	h := &GatewayHandler{}
	wrote := h.ensureForwardErrorResponse(c, true)

	require.False(t, wrote)
	require.Equal(t, http.StatusOK, c.Writer.Status())
	require.Equal(t, ":\n\n", w.Body.String())
	require.Empty(t, service.GetOpsStreamErrors(c))
}

// case B 回归：Anthropic-backed /responses，Writer 已被写过时
// ensureForwardErrorResponse 仍要发 response.failed。
func TestGatewayEnsureForwardErrorResponse_ResponsesRouteAfterWrittenEmitsResponseFailed(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, EndpointResponses, nil)
	_, _ = c.Writer.WriteString(":\n\n")

	h := &GatewayHandler{}
	wrote := h.ensureForwardErrorResponse(c, false)

	require.True(t, wrote)
	body := w.Body.String()
	assert.Contains(t, body, ":\n\n")
	assert.Contains(t, body, "event: response.failed\n")
	assert.Contains(t, body, `"type":"response.failed"`)
}

func TestGatewayForwardErrorAlreadyCommunicated(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("json error already written", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, EndpointMessages, nil)
		before := c.Writer.Size()
		c.JSON(http.StatusBadGateway, gin.H{
			"type": "error",
			"error": gin.H{
				"type":    "upstream_error",
				"message": "Your Claude Code version (2.1.39) is below the minimum required version (2.1.81). Please update: npm update -g @anthropic-ai/claude-code",
			},
		})

		reported := gatewayForwardErrorAlreadyCommunicated(c, before, errors.New("upstream error: 400 message=version too low"))

		require.True(t, reported)
		body := w.Body.String()
		assert.NotContains(t, body, `data: {"type":"error"`)
	})

	t.Run("sse ping still needs fallback", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, EndpointMessages, nil)
		c.Header("Content-Type", "text/event-stream")
		before := c.Writer.Size()
		_, _ = c.Writer.WriteString(":\n\n")

		reported := gatewayForwardErrorAlreadyCommunicated(c, before, errors.New("stream read error: unexpected EOF"))

		require.False(t, reported)
	})

	t.Run("no write still needs fallback", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, EndpointMessages, nil)

		reported := gatewayForwardErrorAlreadyCommunicated(c, c.Writer.Size(), errors.New("upstream request failed"))

		require.False(t, reported)
	})

	// apikey 场景核心回归：复刻 GatewayService.handleErrorResponse 的 case 400 ——
	// 原样透传上游 JSON body 后返回 err。此时错误已经完整告知客户端，
	// handler 不得再追加 data:{"type":"error"} 帧，否则响应被污染成「JSON + 一行 data:」。
	t.Run("upstream 400 json passthrough via c.Data", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, EndpointMessages, nil)
		before := c.Writer.Size()
		upstreamBody := []byte(`{"type":"error","error":{"type":"upstream_error","message":"Your Claude Code version (2.1.39) is below the minimum required version (2.1.81). Please update: npm update -g @anthropic-ai/claude-code"}}`)
		c.Data(http.StatusBadRequest, "application/json", upstreamBody)

		reported := gatewayForwardErrorAlreadyCommunicated(c, before, errors.New("upstream error: 400 message=version too low"))

		require.True(t, reported)
		body := w.Body.String()
		assert.NotContains(t, body, `data: {"type":"error"`)
		// 客户端只应收到上游那一份错误，没有被追加第二份。
		assert.Equal(t, 1, strings.Count(body, `"type":"error"`))
	})

	// 流式已开始（已 flush 真实 SSE 事件，不只是 ping）+ 上游中途 400：
	// HTTP 200 已固化，仍需 handler 补协议级终止帧，故不算「已完整告知」。
	t.Run("streaming 400 mid-stream still needs fallback", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, EndpointMessages, nil)
		c.Header("Content-Type", "text/event-stream")
		before := c.Writer.Size()
		_, _ = c.Writer.WriteString("event: message_start\ndata: {\"type\":\"message_start\"}\n\n")

		reported := gatewayForwardErrorAlreadyCommunicated(c, before, errors.New("upstream error: 400 message=version too low"))

		require.False(t, reported)
	})

	// 防御边界：err 为 nil 时永远不算「已告知」，避免在成功路径误吞兜底逻辑。
	t.Run("nil error never reports communicated", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, EndpointMessages, nil)
		c.JSON(http.StatusOK, gin.H{"ok": true})

		reported := gatewayForwardErrorAlreadyCommunicated(c, 0, nil)

		require.False(t, reported)
	})
}

// These fixtures only replace external dependencies. HTTP routing, account
// selection, Antigravity forwarding and Handler error handling remain real.
type guardDeniedHandlerSnapshot struct {
	service.SchedulerCache
	account *service.Account
}

func (s *guardDeniedHandlerSnapshot) GetSnapshot(context.Context, service.SchedulerBucket) ([]*service.Account, bool, error) {
	return []*service.Account{s.account}, true, nil
}
func (s *guardDeniedHandlerSnapshot) GetAccount(context.Context, int64) (*service.Account, error) {
	return s.account, nil
}
func (s *guardDeniedHandlerSnapshot) UpdateLastUsed(context.Context, map[int64]time.Time) error {
	return nil
}

type guardDeniedHandlerGroupRepo struct {
	service.GroupRepository
	group *service.Group
}

func (r *guardDeniedHandlerGroupRepo) GetByID(context.Context, int64) (*service.Group, error) {
	return r.group, nil
}
func (r *guardDeniedHandlerGroupRepo) GetByIDLite(context.Context, int64) (*service.Group, error) {
	return r.group, nil
}

type guardDeniedHandlerAccountRepo struct {
	service.AccountRepository
	writes atomic.Int64
}

func (r *guardDeniedHandlerAccountRepo) SetError(context.Context, int64, string) error {
	r.writes.Add(1)
	return nil
}
func (r *guardDeniedHandlerAccountRepo) SetRateLimited(context.Context, int64, time.Time) error {
	r.writes.Add(1)
	return nil
}
func (r *guardDeniedHandlerAccountRepo) SetModelRateLimit(context.Context, int64, string, time.Time, ...string) error {
	r.writes.Add(1)
	return nil
}
func (r *guardDeniedHandlerAccountRepo) SetTempUnschedulable(context.Context, int64, time.Time, string) error {
	r.writes.Add(1)
	return nil
}
func (r *guardDeniedHandlerAccountRepo) SetOverloaded(context.Context, int64, time.Time) error {
	r.writes.Add(1)
	return nil
}
func (r *guardDeniedHandlerAccountRepo) SetSchedulable(context.Context, int64, bool) error {
	r.writes.Add(1)
	return nil
}
func (r *guardDeniedHandlerAccountRepo) UpdateExtra(context.Context, int64, map[string]any) error {
	r.writes.Add(1)
	return nil
}

type guardDeniedHandlerUsageRepo struct {
	service.UsageLogRepository
	writes atomic.Int64
}

func (r *guardDeniedHandlerUsageRepo) Create(context.Context, *service.UsageLog) (bool, error) {
	r.writes.Add(1)
	return true, nil
}
func (r *guardDeniedHandlerUsageRepo) CreateBestEffort(context.Context, *service.UsageLog) error {
	r.writes.Add(1)
	return nil
}

type guardDeniedHandlerUpstream struct {
	service.HTTPUpstream
	response   *http.Response
	accountIDs []int64
}

func (u *guardDeniedHandlerUpstream) Do(_ *http.Request, _ string, id int64, _ int) (*http.Response, error) {
	u.accountIDs = append(u.accountIDs, id)
	return u.response, nil
}

type guardDeniedHandlerRecorder struct {
	*httptest.ResponseRecorder
	headers, bodies int
}

func (r *guardDeniedHandlerRecorder) WriteHeader(status int) {
	r.headers++
	r.ResponseRecorder.WriteHeader(status)
}
func (r *guardDeniedHandlerRecorder) Write(body []byte) (int, error) {
	r.bodies++
	return r.ResponseRecorder.Write(body)
}

func TestGuardDeniedAntigravityHTTPHandlers(t *testing.T) {
	gin.SetMode(gin.TestMode)
	// Model an egress BeforeHTTP denial, not an ingress/selection denial.
	// Installing no global Guard ensures each test actually reaches httpUpstream.
	prior := guard.Default()
	guard.SetDefault(nil)
	t.Cleanup(func() { guard.SetDefault(prior) })
	for _, route := range []struct{ name, path, group, body string }{
		{"MessagesClaude", "/v1/messages", service.PlatformAnthropic, `{"model":"claude-sonnet-4-5","max_tokens":16,"messages":[{"role":"user","content":"explain sorting"}]}`},
		{"MessagesGemini", "/v1/messages", service.PlatformGemini, `{"model":"gemini-2.5-flash","max_tokens":16,"messages":[{"role":"user","content":"explain sorting"}]}`},
		{"GeminiV1BetaModels", "/v1beta/models/gemini-2.5-flash:generateContent", service.PlatformGemini, `{"contents":[{"role":"user","parts":[{"text":"explain sorting"}]}]}`},
		{"ChatCompletions", "/v1/chat/completions", service.PlatformAnthropic, `{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"explain sorting"}]}`},
		{"Responses", "/v1/responses", service.PlatformAnthropic, `{"model":"claude-sonnet-4-5","input":"explain sorting"}`},
	} {
		for _, denial := range []struct {
			status   int
			category string
		}{{403, "unofficial_client"}, {503, "account_quarantined"}} {
			t.Run(fmt.Sprintf("%s/%d", route.name, denial.status), func(t *testing.T) {
				groupID := int64(9601)
				group := &service.Group{ID: groupID, Hydrated: true, Platform: route.group, Status: service.StatusActive, AllowMessagesDispatch: true}
				available := true
				account := &service.Account{ID: 9602, Name: "local-guard-handler", Platform: service.PlatformAntigravity, Type: service.AccountTypeOAuth, Status: service.StatusActive, Schedulable: true, Concurrency: 0, Priority: 1, GuardProxyAvailable: &available,
					Credentials: map[string]any{"access_token": "fixture-token", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339), "project_id": "fixture-project"}, Extra: map[string]any{"mixed_scheduling": true}, AccountGroups: []service.AccountGroup{{AccountID: 9602, GroupID: groupID}}}
				snapshot := service.NewSchedulerSnapshotService(&guardDeniedHandlerSnapshot{account: account}, nil, nil, nil, nil)
				cfg := &config.Config{RunMode: config.RunModeSimple}
				cfg.Default.RateMultiplier = 1
				billing := service.NewBillingCacheService(nil, nil, nil, nil, nil, nil, cfg, nil)
				t.Cleanup(billing.Stop)
				usage := &guardDeniedHandlerUsageRepo{}
				accounts := &guardDeniedHandlerAccountRepo{}
				gateway := service.NewGatewayService(accounts, &guardDeniedHandlerGroupRepo{group: group}, usage, nil, nil, nil, nil, nil, cfg, snapshot, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil)
				payload, err := json.Marshal(map[string]any{"error": map[string]any{"type": "guard_policy", "code": denial.category, "message": "request blocked by gateway policy: " + denial.category}})
				require.NoError(t, err)
				header := make(http.Header)
				header.Set("Content-Type", "application/json")
				header.Set(guard.LocalGuardDeniedHeader, denial.category)
				if denial.status == 503 {
					header.Set("Retry-After", "5")
				}
				upstream := &guardDeniedHandlerUpstream{response: &http.Response{StatusCode: denial.status, Header: header, Body: io.NopCloser(strings.NewReader(string(payload)))}}
				agy := service.NewAntigravityGatewayService(accounts, nil, snapshot, service.NewAntigravityTokenProvider(accounts, nil, nil), nil, upstream, nil, nil)
				pool := service.NewUsageRecordWorkerPoolWithOptions(service.UsageRecordWorkerPoolOptions{WorkerCount: 1, QueueSize: 1})
				t.Cleanup(pool.Stop)
				h := &GatewayHandler{gatewayService: gateway, antigravityGatewayService: agy, billingCacheService: billing, usageRecordWorkerPool: pool, cfg: cfg, maxAccountSwitches: 1, maxAccountSwitchesGemini: 1,
					concurrencyHelper: NewConcurrencyHelper(service.NewConcurrencyService(nil), SSEPingFormatClaude, 0)}
				h.geminiCompatService = service.NewGeminiMessagesCompatService(nil, nil, nil, nil, nil, nil, nil, nil, cfg)
				engine := gin.New()
				engine.Use(func(c *gin.Context) {
					c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), ctxkey.Group, group))
					c.Set(string(middleware.ContextKeyAPIKey), &service.APIKey{ID: 9603, UserID: 9604, GroupID: &groupID, Group: group, Status: service.StatusActive, User: &service.User{ID: 9604, Status: service.StatusActive, Balance: 100, Concurrency: 0}})
					c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: 9604, Concurrency: 0})
					c.Next()
				})
				switch route.name {
				case "MessagesClaude", "MessagesGemini":
					engine.POST(route.path, h.Messages)
				case "GeminiV1BetaModels":
					engine.POST("/v1beta/models/*modelAction", h.GeminiV1BetaModels)
				case "ChatCompletions":
					engine.POST(route.path, h.ChatCompletions)
				case "Responses":
					engine.POST(route.path, h.Responses)
				}
				recorder := &guardDeniedHandlerRecorder{ResponseRecorder: httptest.NewRecorder()}
				request := httptest.NewRequest(http.MethodPost, route.path, strings.NewReader(route.body))
				request.Header.Set("Content-Type", "application/json")
				require.NotPanics(t, func() { engine.ServeHTTP(recorder, request) })
				pool.Stop() // Drain any accidental submission before checking write counts.
				require.Equal(t, []int64{account.ID}, upstream.accountIDs, "must reach the AGY outbound boundary exactly once")
				assert.Equal(t, denial.status, recorder.Code, recorder.Body.String())
				assert.JSONEq(t, string(payload), recorder.Body.String())
				assert.Equal(t, 1, recorder.headers)
				assert.Equal(t, 1, recorder.bodies)
				assert.Empty(t, recorder.Header().Get(guard.LocalGuardDeniedHeader))
				if denial.status == 503 {
					assert.Equal(t, "5", recorder.Header().Get("Retry-After"))
				}
				assert.Zero(t, pool.Stats().SubmittedTasks)
				assert.Zero(t, usage.writes.Load())
				assert.Zero(t, accounts.writes.Load())
			})
		}
	}
}
