package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/guard"
	"github.com/Wei-Shaw/sub2api/internal/pkg/googleapi"
	"github.com/gin-gonic/gin"
)

const statusClientClosedRequest = 499

const (
	gatewayQueueFullCode        = "gateway_queue_full"
	gatewayConcurrencyLimitCode = "gateway_concurrency_limit"
)

func concurrencyErrorResponse(err error, slotType string) (int, string, string, string) {
	var denied *guard.DeniedError
	if errors.As(err, &denied) {
		return denied.Status, "guard_policy", "", denied.Error()
	}
	var waitQueueFullErr *WaitQueueFullError
	if errors.As(err, &waitQueueFullErr) {
		return http.StatusTooManyRequests, "rate_limit_error", gatewayQueueFullCode,
			"Too many pending requests, please retry later"
	}

	var concurrencyErr *ConcurrencyError
	if errors.As(err, &concurrencyErr) {
		if concurrencyErr.SlotType != "" {
			slotType = concurrencyErr.SlotType
		}
		return http.StatusTooManyRequests, "rate_limit_error", gatewayConcurrencyLimitCode,
			fmt.Sprintf("Concurrency limit exceeded for %s, please retry later", slotType)
	}

	if errors.Is(err, context.Canceled) {
		return statusClientClosedRequest, "api_error", "", "context canceled"
	}

	return http.StatusServiceUnavailable, "api_error", "", "Service temporarily unavailable, please retry later"
}

// Guard denials are policy decisions, never scheduling capacity failures. Keep
// the same envelope as ingress even when account selection deferred evaluation.
func handleGuardDeniedError(c *gin.Context, err error) bool {
	var denied *guard.DeniedError
	if !errors.As(err, &denied) {
		return false
	}
	if denied.RetryAfter > 0 {
		c.Header("Retry-After", strconv.Itoa(denied.RetryAfter))
	}
	payload := guardDeniedPayload(c, denied)
	if c.Writer.Written() && strings.HasPrefix(strings.ToLower(c.Writer.Header().Get("Content-Type")), "text/event-stream") {
		if inboundIsResponses(c) {
			writeResponsesFailedSSE(c, "guard_policy", "", denied.Error())
		} else {
			c.SSEvent("error", payload)
			c.Writer.Flush()
		}
		c.Abort()
		return true
	}
	c.AbortWithStatusJSON(denied.Status, payload)
	return true
}

func guardDeniedPayload(c *gin.Context, denied *guard.DeniedError) gin.H {
	requestID := ""
	if scope := guard.FromContext(c.Request.Context()); scope != nil {
		requestID = scope.ID
	}
	if strings.Contains(c.Request.URL.Path, "/v1beta/") {
		status := googleapi.HTTPStatusToGoogleStatus(denied.Status)
		if denied.Status == http.StatusServiceUnavailable {
			status = "UNAVAILABLE"
		}
		return gin.H{"error": gin.H{"code": denied.Status, "status": status, "message": denied.Error()}, "request_id": requestID}
	}
	return gin.H{"error": gin.H{"type": "guard_policy", "message": denied.Error()}, "request_id": requestID}
}
