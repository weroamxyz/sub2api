package guard

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/googleapi"
	"github.com/gin-gonic/gin"
)

const AnalyzerIsolationHeader = "X-Sub2API-Guard-Analyzer"
const LocalGuardDeniedHeader = "X-Sub2API-Local-Guard-Denied"

func IsLocalGuardDenied(resp *http.Response) bool {
	return resp != nil && strings.TrimSpace(firstHeaderValueFold(resp.Header, LocalGuardDeniedHeader)) != ""
}

func ClearLocalGuardDenied(resp *http.Response) {
	if resp == nil {
		return
	}
	for key := range resp.Header {
		if strings.EqualFold(strings.TrimSpace(key), LocalGuardDeniedHeader) {
			delete(resp.Header, key)
		}
	}
}

// AnalyzerLoopProtection runs before authentication, auditing and scheduling.
// It also protects deployments whose public origin is unknown or behind a CDN.
func AnalyzerLoopProtection() gin.HandlerFunc {
	return func(c *gin.Context) {
		for _, value := range c.Request.Header.Values(AnalyzerIsolationHeader) {
			if value != "" {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": gin.H{"code": "guard_analyzer_loop_forbidden", "message": "Analyzer requests cannot enter this gateway"}})
				return
			}
		}
		c.Next()
	}
}

// Ingress runs after API key authentication. It preserves the exact body bytes.
// Non-generation endpoints and websocket handshakes have no JSON body to check.
func Ingress(c *gin.Context, id int64, name string, groups ...*int64) bool {
	r := Default()
	ctx := c.Request.Context()
	if !r.GlobalActive(ctx) {
		StripInternalHeaders(c.Request.Header)
		return true
	}
	path := c.Request.URL.Path
	// A group can identify a disabled/unsupported provider without buffering any
	// body. Composite/unknown routes are deferred to actual-account admission.
	if r.ResolvePlatform != nil {
		var groupID *int64
		if len(groups) > 0 {
			groupID = groups[0]
		}
		p := r.ResolvePlatform(ctx, groupID, "", "", path)
		if p != "" && !r.PlatformActive(ctx, p) && !r.PlatformActive(ctx, "antigravity") {
			StripInternalHeaders(c.Request.Header)
			return true
		}
	}
	geminiModel, _ := GeminiModelAction(path)
	if !strings.Contains(path, "messages") && !strings.Contains(path, "responses") && !strings.Contains(path, "chat/completions") && geminiModel == "" {
		StripInternalHeaders(c.Request.Header)
		return true
	}
	var body []byte
	if c.Request.Body != nil {
		// Bound the precheck copy. Oversize inputs are rejected before allocation or
		// upstream transmission rather than bypassing policy on a truncated body.
		var err error
		body, err = io.ReadAll(io.LimitReader(c.Request.Body, 32<<20+1))
		_ = c.Request.Body.Close()
		if err != nil || len(body) > 32<<20 {
			StripInternalHeaders(c.Request.Header)
			abortIngress(c, 413, "request_too_large", "request exceeds guard inspection limit", "")
			return false
		}
		c.Request.Body = io.NopCloser(bytes.NewReader(body))
	}
	s := r.Begin(c.Request.Header, body, id, name, path)
	if len(groups) > 0 {
		s.GroupID = groups[0]
	}
	platform := InferPlatform(s.Model, s.Protocol, s.Path)
	if r.ResolvePlatform != nil {
		platform = r.ResolvePlatform(ctx, s.GroupID, s.Model, s.Protocol, s.Path)
	}
	if platform != "" && !r.PlatformActive(ctx, platform) && !r.PlatformActive(ctx, "antigravity") {
		StripInternalHeaders(c.Request.Header)
		return true
	}
	c.Request = c.Request.WithContext(WithScope(c.Request.Context(), s))
	c.Writer = &guardWriter{ResponseWriter: c.Writer, scope: s, ctx: c.Request.Context()}
	if r.Config.Enabled && c.Request.Method == http.MethodPost && platform != "" && r.PlatformActive(ctx, platform) {
		if platform != "" {
			r.Evaluate(c.Request.Context(), s, platform)
		}
		if err := r.Precheck(c.Request.Context()); err != nil {
			status := 503
			retry := 5
			var denied *DeniedError
			if errors.As(err, &denied) {
				status = denied.Status
				retry = denied.RetryAfter
			}
			if retry > 0 {
				c.Header("Retry-After", strconv.Itoa(retry))
			}
			abortIngress(c, status, "guard_policy", err.Error(), s.ID)
			return false
		}
	}
	if c.Request.Method == http.MethodPost && platform != "" && r.PlatformActive(ctx, platform) {
		s.ingressChecked = true
	}
	return true
}

// StripInternalHeaders removes reserved ingress metadata before any forwarding or auth return.
func StripInternalHeaders(h http.Header) {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-sub2api-") {
			delete(h, k)
		}
	}
}

type guardWriter struct {
	gin.ResponseWriter
	scope *Scope
	ctx   context.Context
}

func (w *guardWriter) WriteHeader(code int) {
	if code >= 500 && Busy(w.ctx) {
		code = 429
		if r := Default(); r != nil {
			r.LeaseBlocked(w.ctx, ErrBusy)
		}
		w.Header().Set("Retry-After", "3")
	}
	w.ResponseWriter.WriteHeader(code)
}

func abortIngress(c *gin.Context, status int, kind, message, requestID string) {
	if strings.Contains(c.Request.URL.Path, "/v1beta/") {
		c.AbortWithStatusJSON(status, gin.H{"error": gin.H{"code": status, "message": message, "status": googleIngressStatus(status)}, "request_id": requestID})
		return
	}
	c.AbortWithStatusJSON(status, gin.H{"error": gin.H{"type": kind, "message": message}, "request_id": requestID})
}

func googleIngressStatus(status int) string {
	if status == 503 {
		return "UNAVAILABLE"
	}
	return googleapi.HTTPStatusToGoogleStatus(status)
}
