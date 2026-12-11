package guard

import (
	"context"
	"encoding/json"
	"net/http"
)

// CheckWSFrame inspects every response.create rather than treating a long-lived
// upgraded connection as one evaluated request.
func (r *Runtime) CheckWSFrame(ctx context.Context, body []byte) error {
	if !r.PlatformActive(ctx, "openai") {
		return nil
	}
	scope := FromContext(ctx)
	if scope == nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil || text(m["type"]) != "response.create" {
		return nil
	}
	if response := object(m["response"]); response != nil {
		m = response
		body, _ = json.Marshal(m)
	}
	scope.mu.Lock()
	hash := digest(r.Config.Secret, "ws-frame", string(body))
	if hash == scope.wsHash && (!scope.wsCompleted || scope.noReplay.Load()) {
		blocked := scope.noReplay.Load()
		scope.mu.Unlock()
		if blocked {
			return &DeniedError{"no_replay", 400, 0}
		}
		return nil
	}
	scope.wsHash = hash
	scope.wsCompleted = false
	scope.evaluatedPlatform = ""
	scope.evaluatedBucket = 0
	scope.ID = newID()
	scope.Model = text(m["model"])
	scope.View = ViewRequest(body)
	scope.seen = map[string]bool{}
	scope.checked = map[string]bool{}
	scope.noReplay.Store(false)
	if scope.tenantHeader != "" || scope.Tenant.Trust == "T3" {
		h := http.Header{}
		h.Set("X-Sub2API-Tenant-ID", scope.tenantHeader)
		t := r.extractTenant(ctx, h, body, scope.Tenant.APIKeyID, scope.Tenant.APIKeyName)
		if scope.tenantHeader != "" || t.Trust != "T3" {
			scope.Tenant = t
		}
	}
	scope.mu.Unlock()
	r.Evaluate(ctx, scope, "openai")
	return r.PrecheckForPlatform(ctx, "openai")
}

// Outbound WS frames may have model/tool/cache normalization applied. Admission
// is anchored to the original inbound turn, so those rewrites do not create a
// second request or increment the burst counter again.
func (r *Runtime) CheckWSOutbound(ctx context.Context, body []byte) error {
	s := FromContext(ctx)
	if s == nil || !r.PlatformActive(ctx, "openai") {
		return nil
	}
	if s.noReplay.Load() {
		return &DeniedError{"no_replay", 400, 0}
	}
	s.mu.Lock()
	prepared := s.ingressChecked || s.wsHash != ""
	s.mu.Unlock()
	if prepared {
		return nil
	}
	return r.CheckWSFrame(ctx, body)
}

func (r *Runtime) MarkWSCompletion(ctx context.Context, body []byte) {
	s := FromContext(ctx)
	if s == nil || !r.PlatformActive(ctx, "openai") {
		return
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return
	}
	switch text(m["type"]) {
	case "response.completed", "response.done", "response.incomplete", "response.failed", "response.cancelled":
		s.mu.Lock()
		s.wsCompleted = true
		s.mu.Unlock()
	}
}
