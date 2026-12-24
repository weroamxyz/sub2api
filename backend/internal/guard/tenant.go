package guard

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

type Tenant struct {
	APIKeyID   int64  `json:"api_key_id"`
	APIKeyName string `json:"api_key_name"`
	Key        string `json:"tenant_key"`
	Label      string `json:"tenant_label"`
	Trust      string `json:"tenant_trust"`
	Source     string `json:"tenant_source"`
}

// ExtractTenant accepts the internal identity header only for authenticated, trusted
// gateway keys. Every internal header is removed, including untrusted values.
func ExtractTenant(h http.Header, body []byte, id int64, name string, cfg Config) Tenant {
	raw := strings.TrimSpace(firstHeaderValueFold(h, "X-Sub2API-Tenant-ID"))
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-sub2api-") {
			delete(h, k)
		}
	}
	t := Tenant{APIKeyID: id, APIKeyName: name, Trust: "T3", Source: "unknown", Label: "unknown_subtenant"}
	if id > 0 && cfg.TrustedAPIKeys[id] && raw != "" {
		t.Trust = "T1"
		t.Source = "trusted_header"
		t.Label = "user:" + Redact(truncate(raw, 128))
	} else {
		raw = ""
		var root map[string]any
		_ = json.Unmarshal(body, &root)
		for _, p := range []string{"metadata.user_id", "client_metadata.device_id", "client_metadata.client_id", "client_metadata.session_id", "prompt_cache_key", "session_id", "labels.cascade_id"} {
			if v, ok := at(root, p).(string); ok && strings.TrimSpace(v) != "" {
				raw = nativeIdentity(v)
				t.Source = p
				break
			}
		}
		if raw != "" {
			t.Trust = "T2"
			t.Label = "session:" + digest(cfg.Secret, fmt.Sprintf("%d:label", id), raw)[:12]
		}
	}
	if raw == "" {
		raw = "unknown_subtenant"
	}
	t.Key = digest(cfg.Secret, fmt.Sprintf("%d", id), raw)
	return t
}
func digest(secret []byte, namespace, raw string) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(namespace))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(raw))
	return hex.EncodeToString(mac.Sum(nil))
}
func at(root map[string]any, path string) any {
	var v any = root
	for _, p := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[p]
	}
	return v
}
func text(v any) string { s, _ := v.(string); return s }

// Native user_id may be a JSON envelope; device/client identity survives a
// session rotation and therefore provides a more stable subtenant boundary.
func nativeIdentity(raw string) string {
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) == nil {
		for _, k := range []string{"device_id", "client_id", "session_id"} {
			if s := text(m[k]); s != "" {
				return k + ":" + s
			}
		}
	}
	if strings.HasPrefix(raw, "user_") {
		if i := strings.Index(raw, "_account_"); i > 5 {
			return raw[:i]
		}
	}
	return raw
}

func (r *Runtime) isTrustedAPIKey(ctx context.Context, id int64) bool {
	if id <= 0 {
		return false
	}
	p := Policy{}
	loaded := false
	if c, err := r.currentPolicy(ctx); err == nil {
		p = c.Policy
		loaded = true
	} else if cached := r.policy.cache.Load(); cached != nil {
		p = cached.compiled.Policy
		loaded = true
	}
	if !loaded {
		return r.Config.TrustedAPIKeys[id]
	}
	return p.TrustAllAPIKeys || r.Config.TrustedAPIKeys[id] || slices.Contains(p.TrustedAPIKeyIDs, id)
}

// Snapshot trust policy per admission without mutating the shared Config map.
// The environment allowlist remains an additive trust source in whitelist mode.
func (r *Runtime) extractTenant(ctx context.Context, h http.Header, body []byte, id int64, name string) Tenant {
	cfg := r.Config
	cfg.TrustedAPIKeys = map[int64]bool{id: r.isTrustedAPIKey(ctx, id)}
	return ExtractTenant(h, body, id, name, cfg)
}
