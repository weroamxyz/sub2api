package guard

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
)

func TestTenantPolicyDefaultsAndNamespaces(t *testing.T) {
	r := testRuntime()
	r.Config.TrustedAPIKeys = map[int64]bool{}
	keys := map[string]bool{}
	for _, path := range []string{"/v1/messages", "/v1/responses", "/v1/chat/completions", "/v1beta/models/gemini-test:generateContent"} {
		for _, id := range []int64{11, 22} {
			h := http.Header{}
			h.Set("X-Sub2API-Tenant-ID", "101")
			h.Set("X-Sub2API-Secret", "private")
			s := r.Begin(h, []byte(`{}`), id, "gateway", path)
			if s.Tenant.Trust != "T1" || s.Tenant.Label != "user:101" || len(h) != 0 {
				t.Fatal(s.Tenant, h)
			}
			keys[s.Tenant.Key] = true
		}
	}
	if len(keys) != 2 {
		t.Fatal("API key namespaces collided", keys)
	}
	for _, id := range []int64{0, -1} {
		h := http.Header{}
		h.Set("X-Sub2API-Tenant-ID", "101")
		if s := r.Begin(h, []byte(`{}`), id, "", "/v1/messages"); s.Tenant.Trust != "T3" || len(h) != 0 {
			t.Fatal(s.Tenant, h)
		}
	}
}

func TestTenantPolicyHotAllowlistAndWS(t *testing.T) {
	r, g := policyEngine(t)
	r.Config.TrustedAPIKeys = map[int64]bool{9: true}
	p := PresetPolicy("balanced")
	body := map[string]any{"platforms": p.Platforms, "trust_all_api_keys": false, "trusted_api_key_ids": []int64{5, 2, 5}, "expected_version": 1, "reason": "trusted gateway review"}
	status, out := policyCall(t, g, "PUT", "/policy", body)
	if status != 200 {
		t.Fatal(status, out)
	}
	data := contractValue[map[string]any](t, out["data"])
	ids := contractValue[[]any](t, data["trusted_api_key_ids"])
	if len(ids) != 2 || ids[0] != float64(2) || ids[1] != float64(5) || data["trust_all_api_keys"] != false {
		t.Fatal(data)
	}
	for _, tc := range []struct {
		id          int64
		body, trust string
	}{{2, `{}`, "T1"}, {5, `{}`, "T1"}, {9, `{}`, "T1"}, {7, `{"prompt_cache_key":"native"}`, "T2"}, {8, `{}`, "T3"}} {
		h := http.Header{}
		h.Set("X-Sub2API-Tenant-ID", "101")
		s := r.Begin(h, []byte(tc.body), tc.id, "", "/v1/responses")
		if s.Tenant.Trust != tc.trust || len(h) != 0 {
			t.Fatal(tc, s.Tenant, h)
		}
	}
	s := r.Begin(http.Header{}, []byte(`{}`), 8, "", "/v1/responses")
	ctx := WithScope(context.Background(), s)
	if err := r.CheckWSFrame(ctx, []byte(`{"type":"response.create","response":{"model":"gpt-5","prompt_cache_key":"native","input":"normal coding"}}`)); err != nil || s.Tenant.Trust != "T2" {
		t.Fatal(err, s.Tenant)
	}
	body["trust_all_api_keys"] = true
	body["expected_version"] = 2
	status, out = policyCall(t, g, "PUT", "/policy", body)
	if status != 200 {
		t.Fatal(status, out)
	}
	h := http.Header{}
	h.Set("X-Sub2API-Tenant-ID", "101")
	if s = r.Begin(h, []byte(`{}`), 8, "", "/v1/responses"); s.Tenant.Trust != "T1" {
		t.Fatal("hot trust update not applied", s.Tenant)
	}
}

func TestTenantPolicyLegacyDefaultsAndValidation(t *testing.T) {
	var p Policy
	if err := json.Unmarshal([]byte(`{}`), &p); err != nil || !p.TrustAllAPIKeys || p.TrustedAPIKeyIDs == nil {
		t.Fatal(p, err)
	}
	if err := json.Unmarshal([]byte(`{"trust_all_api_keys":false,"trusted_api_key_ids":null}`), &p); err != nil || p.TrustAllAPIKeys || p.TrustedAPIKeyIDs == nil {
		t.Fatal(p, err)
	}
	p = PresetPolicy("balanced")
	p.TrustedAPIKeyIDs = []int64{9, 2, 9}
	c, errs := compilePolicy(p)
	if len(errs) != 0 || !slices.Equal(c.Policy.TrustedAPIKeyIDs, []int64{2, 9}) || !slices.Equal(p.TrustedAPIKeyIDs, []int64{9, 2, 9}) {
		t.Fatal(c, errs, p)
	}
	for _, id := range []int64{0, -1} {
		p.TrustedAPIKeyIDs = []int64{id}
		p.Enabled = false
		_, errs = compilePolicy(p)
		if len(errs) == 0 {
			t.Fatal("invalid allowlist accepted during shutdown", id)
		}
	}
	_, g := policyEngine(t)
	for _, method := range []string{"PUT", "POST"} {
		path := "/policy"
		if method == "POST" {
			path += "/validate"
		}
		status, out := policyCall(t, g, method, path, map[string]any{"platforms": PresetPolicy("balanced").Platforms, "trusted_api_key_ids": []int64{0}, "reason": "invalid list", "expected_version": 1})
		if method == "PUT" && status != 400 {
			t.Fatal(status, out)
		}
		if method == "POST" && (status != 200 || contractValue[map[string]any](t, out["data"])["valid"] != false) {
			t.Fatal(status, out)
		}
	}
	status, out := policyCall(t, g, "PUT", "/policy", map[string]any{"platforms": PresetPolicy("balanced").Platforms, "reason": "legacy client defaults", "expected_version": 1})
	if status != 200 || contractValue[map[string]any](t, out["data"])["trust_all_api_keys"] != true {
		t.Fatal(status, out)
	}
}

func TestTenantPolicyWSRechecksTrustOnNewTurn(t *testing.T) {
	r, g := policyEngine(t)
	r.Config.TrustedAPIKeys = map[int64]bool{}
	h := http.Header{}
	h.Set("X-Sub2API-Tenant-ID", "101")
	s := r.Begin(h, []byte(`{}`), 7, "", "/v1/responses")
	if s.Tenant.Trust != "T1" {
		t.Fatal(s.Tenant)
	}
	body := map[string]any{"platforms": PresetPolicy("balanced").Platforms, "trust_all_api_keys": false, "trusted_api_key_ids": []int64{}, "reason": "revoke header trust", "expected_version": 1}
	status, out := policyCall(t, g, "PUT", "/policy", body)
	if status != 200 {
		t.Fatal(status, out)
	}
	ctx := WithScope(context.Background(), s)
	if err := r.CheckWSFrame(ctx, []byte(`{"type":"response.create","model":"gpt-5","prompt_cache_key":"native","input":"new turn"}`)); err != nil || s.Tenant.Trust != "T2" {
		t.Fatal(err, s.Tenant)
	}
	if len(h) != 0 {
		t.Fatal("internal header leaked", h)
	}
}
