package guard

import (
	"context"
	"encoding/json"
	"net/http"
)

// CheckWSFrame inspects every response.create rather than treating a long-lived
// upgraded connection as one evaluated request.
func (r *Runtime) CheckWSFrame(ctx context.Context, body []byte) error {
	if !r.GlobalActive(ctx) {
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
	model := text(m["model"])
	scope.mu.Lock()
	path := scope.Path
	groupID := scope.GroupID
	apiKeyID := scope.Tenant.APIKeyID
	scope.mu.Unlock()
	platform := InferPlatform(model, "responses", path)
	if r.ResolvePlatform != nil {
		if resolved := r.ResolvePlatform(ctx, groupID, model, "responses", path); resolved != "" {
			platform = resolved
		}
	}
	if platform == "" {
		platform = "openai"
	}
	trusted := r.isTrustedAPIKey(ctx, apiKeyID)
	if !r.PlatformActive(ctx, platform) {
		if !r.PlatformActive(ctx, "antigravity") {
			return nil
		}
		scope.mu.Lock()
		scope.Protocol = "responses"
		scope.Model = model
		scope.rawBody = body
		scope.View = ViewRequest(body)
		if scope.clientHeaders != nil {
			scope.Client = snapshotClientSignal(scope.clientHeaders, trusted)
		}
		scope.mu.Unlock()
		return nil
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
	scope.Protocol = "responses"
	scope.Model = model
	scope.rawBody = body
	scope.View = ViewRequest(body)
	if scope.clientHeaders != nil {
		scope.Client = snapshotClientSignal(scope.clientHeaders, trusted)
	}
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
	r.Evaluate(ctx, scope, platform)
	return r.PrecheckForPlatform(ctx, platform)
}

// Outbound WS frames may have model/tool/cache normalization applied. Admission
// is anchored to the original inbound turn, so those rewrites do not create a
// second request or increment the burst counter again.
func (r *Runtime) CheckWSOutbound(ctx context.Context, body []byte) error {
	s := FromContext(ctx)
	if s == nil || (!r.PlatformActive(ctx, "openai") && !r.PlatformActive(ctx, "antigravity")) {
		return nil
	}
	if NoReplay(ctx) {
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
	if s == nil || (!r.PlatformActive(ctx, "openai") && !r.PlatformActive(ctx, "antigravity")) {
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
