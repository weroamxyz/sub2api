package guard

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func agyOfficialRuntime(t *testing.T) *Runtime {
	t.Helper()
	r := testRuntime()
	p := PresetPolicy("balanced")
	p.Platforms["antigravity"].OfficialClientOnly = true
	publishPolicy(t, r, p)
	return r
}

func TestOfficialClientOnlyPolicySchemaAndValidation(t *testing.T) {
	p := PresetPolicy("balanced")
	for _, platform := range Platforms {
		require.NotNil(t, p.Platforms[platform])
		assert.False(t, p.Platforms[platform].OfficialClientOnly, "default must be false on %s", platform)
	}

	raw, err := json.Marshal(p)
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"official_client_only":false`)

	// Legacy JSONB without official_client_only must unmarshal cleanly as false.
	var legacy PlatformPolicy
	require.NoError(t, json.Unmarshal([]byte(`{"preset":"balanced"}`), &legacy))
	assert.True(t, legacy.Enabled)
	assert.True(t, legacy.ExclusiveLease)
	assert.False(t, legacy.OfficialClientOnly)

	for _, invalidPlatform := range []string{"anthropic", "openai"} {
		bad := PresetPolicy("balanced")
		bad.Platforms[invalidPlatform].OfficialClientOnly = true
		_, errs := compilePolicy(bad)
		assert.Contains(t, errs, invalidPlatform+": official_client_only is only supported on antigravity")
	}

	_, g := policyEngine(t)
	badReq := PresetPolicy("balanced")
	badReq.Platforms["openai"].OfficialClientOnly = true
	status, out := policyCall(t, g, "POST", "/policy/validate", map[string]any{
		"platforms": badReq.Platforms,
	})
	require.Equal(t, http.StatusOK, status)
	valData := contractValue[map[string]any](t, out["data"])
	assert.Equal(t, false, valData["valid"])
	assert.Contains(t, contractValue[[]any](t, valData["errors"]), "openai: official_client_only is only supported on antigravity")

	status, _ = policyCall(t, g, "PUT", "/policy", map[string]any{
		"platforms":        badReq.Platforms,
		"expected_version": 1,
		"reason":           "invalid non-agy switch",
	})
	assert.Equal(t, http.StatusBadRequest, status)

	goodReq := PresetPolicy("balanced")
	goodReq.Platforms["antigravity"].OfficialClientOnly = true
	status, out = policyCall(t, g, "PUT", "/policy", map[string]any{
		"platforms":        goodReq.Platforms,
		"expected_version": 1,
		"reason":           "enable official AGY client guard",
	})
	require.Equal(t, http.StatusOK, status)
	platforms := contractValue[map[string]any](t, contractValue[map[string]any](t, out["data"])["platforms"])
	assert.Equal(t, true, contractValue[map[string]any](t, platforms["antigravity"])["official_client_only"])
	assert.Equal(t, false, contractValue[map[string]any](t, platforms["openai"])["official_client_only"])
	assert.Equal(t, false, contractValue[map[string]any](t, platforms["anthropic"])["official_client_only"])
}

func TestInferPlatformAntigravityModels(t *testing.T) {
	cases := []struct {
		model, protocol, path, want string
	}{
		{"gemini-2.5-pro", "responses", "/v1/responses", "antigravity"},
		{"gemini-4-hydrogen", "responses", "/v1/responses", "antigravity"},
		{"gemini-4-hydrogen", "anthropic", "/v1/messages", "antigravity"},
		{"hydrogen", "responses", "/v1/responses", "antigravity"},
		{"CARBON", "chat", "/v1/chat/completions", "antigravity"},
		{"neon", "responses", "/v1/responses", "antigravity"},
		{"Orchestrator", "anthropic", "/v1/messages", "antigravity"},
		{"antigravity", "chat", "/v1/chat/completions", "antigravity"},
		{"antigravity-pro", "responses", "/v1/responses", "antigravity"},
		{"agy-hydrogen-preview", "chat", "/v1/chat/completions", "antigravity"},
		{"agy-carbon-2", "anthropic", "/v1/messages", "antigravity"},
		{"agy-neon-fast", "responses", "/v1/responses", "antigravity"},
		{"team-orchestrator-1", "chat", "/v1/chat/completions", "openai"},
		{"gpt-5.2", "responses", "/v1/responses", "openai"},
		{"codex-mini", "responses", "/v1/responses", "openai"},
		{"claude-sonnet-4-5", "anthropic", "/v1/messages", "anthropic"},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, InferPlatform(tc.model, tc.protocol, tc.path), "%+v", tc)
	}
}

func TestOfficialAGYHubSurfaceAndAidevClientBoundaries(t *testing.T) {
	require.Equal(t, "ANTIGRAVITY_HUB", parseOfficialAntigravitySurface("antigravity/hub/2.23.0 (aidev_client; os_type=darwin)"))
	require.Equal(t, "", parseOfficialAntigravitySurface("antigravity/hub/2.23.0 (not-aidev_client; os_type=darwin)"))
	require.Equal(t, "", parseOfficialAntigravitySurface("antigravity/hub/2.23.0 (aidev_clientx; os_type=darwin)"))
	require.Equal(t, "HUB", parseLabelSurface("antigravity-hub"))
	require.True(t, surfaceConflicts("CLI", "ANTIGRAVITY_HUB"))
	require.True(t, surfaceConflicts("HUB", "ANTIGRAVITY_CLI"))
	require.False(t, surfaceConflicts("DESKTOP", "ANTIGRAVITY_HUB"))
}

func TestOfficialAGYClientAdmissionPositive(t *testing.T) {
	const (
		validCascadeID    = "550e8400-e29b-41d4-a716-446655440000"
		validRootID       = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
		validTrajectoryID = "01936d2d-7c61-7b31-8b42-6ef9c8f10a11"
		officialCLIUA     = "antigravity/cli/1.5.23 (aidev_client; os_type=darwin; arch=amd64; cl=1035033525; auth_method=gateway)"
		officialDesktopUA = "antigravity/desktop/2.0.1 (darwin; arm64)"
		officialIDEUA     = "antigravity/ide/1.10.0 (vscode; darwin)"
		officialBareUA    = "Antigravity/1.4.2"
	)

	cases := []struct {
		name         string
		path         string
		headers      map[string]string
		body         string
		expectSource string
		expectFamily string
	}{
		{
			name: "cli_gemini_stream_with_valid_labels",
			path: "/v1beta/models/gemini-2.5-pro:streamGenerateContent",
			headers: map[string]string{
				"User-Agent": officialCLIUA,
			},
			body:         `{"contents":[{"role":"user","parts":[{"text":"explain binary search"}]}],"labels":{"client":"antigravity-cli","cascade_id":"` + validCascadeID + `","root_cascade_id":"` + validRootID + `","trajectory_id":"` + validTrajectoryID + `"}}`,
			expectSource: "direct_header",
			expectFamily: "ANTIGRAVITY_CLI",
		},
		{
			name: "cli_gemini_auxiliary_without_labels",
			path: "/v1beta/models/gemini-2.5-flash:generateContent",
			headers: map[string]string{
				"User-Agent":        "antigravity/cli/1.6.0-beta.1",
				"X-Goog-Api-Client": "google-genai-sdk/1.4.0 gl-go/1.26.0",
			},
			body:         `{"contents":[{"role":"user","parts":[{"text":"search web query"}]}]}`,
			expectSource: "direct_header",
			expectFamily: "ANTIGRAVITY_CLI",
		},
		{
			name: "desktop_gemini_with_desktop_labels",
			path: "/v1beta/models/gemini-4-hydrogen:streamGenerateContent",
			headers: map[string]string{
				"User-Agent":    officialDesktopUA,
				"X-Data-Source": "ANTIGRAVITY",
			},
			body:         `{"contents":[{"role":"user","parts":[{"text":"hello"}]}],"labels":{"client":"antigravity-desktop","cascade_id":"` + validCascadeID + `"}}`,
			expectSource: "direct_header",
			expectFamily: "ANTIGRAVITY_DESKTOP",
		},
		{
			name: "ide_gemini_v1_models_path",
			path: "/v1/models/gemini-2.5-pro:generateContent",
			headers: map[string]string{
				"User-Agent": officialIDEUA,
			},
			body:         `{"contents":[{"role":"user","parts":[{"text":"inline completion"}]}],"labels":{"client":"antigravity-ide"}}`,
			expectSource: "direct_header",
			expectFamily: "ANTIGRAVITY_IDE",
		},
		{
			name: "bare_antigravity_ua_null_labels",
			path: "/v1beta/models/gemini-2.5-pro:generateContent",
			headers: map[string]string{
				"User-Agent": officialBareUA,
			},
			body:         `{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"labels":null}`,
			expectSource: "direct_header",
			expectFamily: "ANTIGRAVITY",
		},
		{
			name: "cli_chat_completions_agy_model",
			path: "/v1/chat/completions",
			headers: map[string]string{
				"User-Agent": officialCLIUA,
			},
			body:         `{"model":"gemini-4-hydrogen","messages":[{"role":"user","content":"write a test"}]}`,
			expectSource: "direct_header",
			expectFamily: "ANTIGRAVITY_CLI",
		},
		{
			name: "desktop_anthropic_messages_for_non_gemini_claude_model",
			path: "/v1/messages",
			headers: map[string]string{
				"User-Agent":        officialDesktopUA,
				"Anthropic-Version": "2023-06-01",
			},
			body:         `{"model":"claude-sonnet-4-5","max_tokens":64,"messages":[{"role":"user","content":"hello"}]}`,
			expectSource: "direct_header",
			expectFamily: "ANTIGRAVITY_DESKTOP",
		},
		{
			name: "bridged_via_trusted_new_api_gateway_headers",
			path: "/v1beta/models/gemini-4-hydrogen:streamGenerateContent",
			headers: map[string]string{
				"User-Agent":                  "Go-http-client/1.1",
				"X-Sub2API-Tenant-ID":         "8310",
				"X-Sub2API-Client-UA":         officialCLIUA,
				"X-Sub2API-Client-Originator": "",
				"X-Data-Source":               "CLIENT",
			},
			body:         `{"contents":[{"role":"user","parts":[{"text":"forwarded by new-api"}]}]}`,
			expectSource: "gateway_header",
			expectFamily: "ANTIGRAVITY_CLI",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gin.SetMode(gin.TestMode)
			r := agyOfficialRuntime(t)
			old := Default()
			SetDefault(r)
			t.Cleanup(func() { SetDefault(old) })

			originalUA := tc.headers["User-Agent"]
			g := gin.New()
			var capturedScope *Scope
			var downstreamHeaders http.Header
			var downstreamBody []byte
			g.POST("/*any", func(c *gin.Context) {
				if !Ingress(c, 1, "trusted-gateway") {
					return
				}
				capturedScope = FromContext(c.Request.Context())
				require.NotNil(t, capturedScope)
				require.NoError(t, r.PrecheckForPlatform(c.Request.Context(), "antigravity"))
				downstreamHeaders = c.Request.Header.Clone()
				var err error
				downstreamBody, err = io.ReadAll(c.Request.Body)
				require.NoError(t, err)
				c.Status(http.StatusNoContent)
			})

			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			g.ServeHTTP(rec, req)

			require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
			require.NotNil(t, capturedScope)
			assert.Equal(t, tc.expectSource, capturedScope.Client.Source)
			assert.Equal(t, tc.expectFamily, capturedScope.Client.DetectedFamily)
			assert.Equal(t, originalUA, downstreamHeaders.Get("User-Agent"), "must never rewrite or spoof User-Agent")
			for k := range downstreamHeaders {
				assert.False(t, strings.HasPrefix(strings.ToLower(k), "x-sub2api-"), "internal header leaked: %s", k)
			}
			assert.Equal(t, tc.body, string(downstreamBody), "must preserve exact request body bytes")
		})
	}
}

func TestOfficialAGYClientAdmissionNegative(t *testing.T) {
	const officialCLIUA = "antigravity/cli/1.5.23 (aidev_client; os_type=darwin; arch=amd64; cl=1035033525; auth_method=gateway)"

	cases := []struct {
		name           string
		apiKeyID       int64
		untrusted      bool
		path           string
		headers        http.Header
		body           string
		wantReason     string
		wantFamily     string
		wantSource     string
		mustNotContain []string
	}{
		{
			name:     "codex_cli_on_v1_responses_hydrogen",
			apiKeyID: 1,
			path:     "/v1/responses",
			headers: http.Header{
				"User-Agent": []string{"codex_exec/0.179.0 (Mac OS 15.3; arm64)"},
				"Originator": []string{"codex_exec"},
			},
			body:       `{"model":"gemini-4-hydrogen","input":"hello"}`,
			wantReason: "unsupported_protocol_responses",
			wantFamily: "CODEX_CLI",
			wantSource: "direct_header",
		},
		{
			name:     "responses_compact_even_with_agy_ua",
			apiKeyID: 1,
			path:     "/v1/responses/compact",
			headers: http.Header{
				"User-Agent": []string{officialCLIUA},
			},
			body:       `{"model":"neon","input":"hello"}`,
			wantReason: "unsupported_protocol_responses",
			wantFamily: "ANTIGRAVITY_CLI",
			wantSource: "direct_header",
		},
		{
			name:     "claude_code_on_v1_messages_for_gemini",
			apiKeyID: 1,
			path:     "/v1/messages",
			headers: http.Header{
				"User-Agent": []string{"claude-cli/1.0.24 (external, cli)"},
				"X-App":      []string{"cli"},
			},
			body:       `{"model":"gemini-2.5-pro","max_tokens":32,"messages":[{"role":"user","content":"hi"}]}`,
			wantReason: "unsupported_protocol_anthropic_for_gemini",
			wantFamily: "CLAUDE_CODE",
			wantSource: "direct_header",
		},
		{
			name:     "agy_ua_on_v1_messages_for_hydrogen",
			apiKeyID: 1,
			path:     "/v1/messages",
			headers: http.Header{
				"User-Agent": []string{officialCLIUA},
			},
			body:       `{"model":"gemini-4-hydrogen","max_tokens":32,"messages":[{"role":"user","content":"hi"}]}`,
			wantReason: "unsupported_protocol_anthropic_for_gemini",
			wantFamily: "ANTIGRAVITY_CLI",
			wantSource: "direct_header",
		},
		{
			name:     "codex_cli_on_chat_completions_without_originator",
			apiKeyID: 1,
			path:     "/v1/chat/completions",
			headers: http.Header{
				"User-Agent": []string{"codex_exec/0.179.0"},
			},
			body:       `{"model":"gemini-4-hydrogen","messages":[{"role":"user","content":"hi"}]}`,
			wantReason: "unofficial_user_agent",
			wantFamily: "CODEX_CLI",
			wantSource: "direct_header",
		},
		{
			name:     "bridged_codex_originator_with_spoofed_agy_ua",
			apiKeyID: 1,
			path:     "/v1/chat/completions",
			headers: http.Header{
				"User-Agent":                  []string{"Go-http-client/1.1"},
				"X-Sub2API-Client-UA":         []string{officialCLIUA},
				"X-Sub2API-Client-Originator": []string{"codex_cli_rs"},
			},
			body:       `{"model":"gemini-4-hydrogen","messages":[{"role":"user","content":"hi"}]}`,
			wantReason: "foreign_client_codex",
			wantFamily: "CODEX_CLI",
			wantSource: "gateway_header",
		},
		{
			name:     "codex_x_codex_header_with_spoofed_agy_ua",
			apiKeyID: 1,
			path:     "/v1beta/models/gemini-2.5-pro:generateContent",
			headers: http.Header{
				"User-Agent":   []string{officialCLIUA},
				"X-Codex-Turn": []string{"1"},
			},
			body:       `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`,
			wantReason: "foreign_client_codex",
			wantFamily: "CODEX",
			wantSource: "direct_header",
		},
		{
			name:     "claude_code_x_app_cli_on_chat_completions",
			apiKeyID: 1,
			path:     "/v1/chat/completions",
			headers: http.Header{
				"User-Agent": []string{officialCLIUA},
				"X-App":      []string{"cli"},
			},
			body:       `{"model":"gemini-2.5-pro","messages":[{"role":"user","content":"hi"}]}`,
			wantReason: "foreign_client_claude_code",
			wantFamily: "CLAUDE_CODE",
			wantSource: "direct_header",
		},
		{
			name:     "claude_code_x_app_on_anthropic_claude_model",
			apiKeyID: 1,
			path:     "/v1/messages",
			headers: http.Header{
				"User-Agent":     []string{officialCLIUA},
				"X-App":          []string{"cli"},
				"X-Stainless-Os": []string{"MacOS"},
			},
			body:       `{"model":"claude-sonnet-4-5","max_tokens":32,"messages":[{"role":"user","content":"hi"}]}`,
			wantReason: "foreign_client_claude_code",
			wantFamily: "CLAUDE_CODE",
			wantSource: "direct_header",
		},
		{
			name:     "anthropic_version_on_non_anthropic_protocol",
			apiKeyID: 1,
			path:     "/v1/chat/completions",
			headers: http.Header{
				"User-Agent":        []string{officialCLIUA},
				"Anthropic-Version": []string{"2023-06-01"},
			},
			body:       `{"model":"gemini-2.5-pro","messages":[{"role":"user","content":"hi"}]}`,
			wantReason: "foreign_client_claude_code",
			wantFamily: "CLAUDE_CODE",
			wantSource: "direct_header",
		},
		{
			name:     "magpie_x_title_header",
			apiKeyID: 1,
			path:     "/v1beta/models/gemini-2.5-pro:generateContent",
			headers: http.Header{
				"User-Agent": []string{officialCLIUA},
				"X-Title":    []string{"Magpie"},
			},
			body:       `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`,
			wantReason: "foreign_client_attribution",
			wantFamily: "MAGPIE",
			wantSource: "direct_header",
		},
		{
			name:     "bridged_http_referer_attribution",
			apiKeyID: 1,
			path:     "/v1/chat/completions",
			headers: http.Header{
				"User-Agent":               []string{"new-api/1.0"},
				"X-Sub2API-Client-UA":      []string{officialCLIUA},
				"X-Sub2API-Client-Referer": []string{"https://openrouter.ai"},
			},
			body:       `{"model":"neon","messages":[{"role":"user","content":"hi"}]}`,
			wantReason: "foreign_client_attribution",
			wantFamily: "ATTRIBUTION_CLIENT",
			wantSource: "gateway_header",
		},
		{
			name:     "gemini_cli_x_goog_api_client",
			apiKeyID: 1,
			path:     "/v1beta/models/gemini-2.5-pro:generateContent",
			headers: http.Header{
				"User-Agent":        []string{officialCLIUA},
				"X-Goog-Api-Client": []string{"gemini-cli/0.3.1 gl-node/22"},
			},
			body:       `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`,
			wantReason: "foreign_client_header",
			wantFamily: "GEMINI_CLI",
			wantSource: "direct_header",
		},
		{
			name:     "opencode_header_with_spoofed_agy_ua",
			apiKeyID: 1,
			path:     "/v1/chat/completions",
			headers: http.Header{
				"User-Agent":         []string{officialCLIUA},
				"X-Opencode-Session": []string{"sess-1"},
			},
			body:       `{"model":"gemini-2.5-pro","messages":[{"role":"user","content":"hi"}]}`,
			wantReason: "foreign_client_header",
			wantFamily: "OPENCODE",
			wantSource: "direct_header",
		},
		{
			name:     "cliproxyapi_unparenthesized_trailing_ua",
			apiKeyID: 1,
			path:     "/v1beta/models/gemini-2.5-pro:streamGenerateContent",
			headers: http.Header{
				"User-Agent": []string{"antigravity/1.11.5 darwin/arm64"},
			},
			body:       `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`,
			wantReason: "unofficial_user_agent",
			wantFamily: "UNOFFICIAL_ANTIGRAVITY",
			wantSource: "direct_header",
		},
		{
			name:     "forbidden_proxy_token_inside_ua_comment",
			apiKeyID: 1,
			path:     "/v1beta/models/gemini-2.5-pro:generateContent",
			headers: http.Header{
				"User-Agent": []string{"antigravity/cli/1.5.23 (CLIProxyAPI; darwin/arm64)"},
			},
			body:       `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`,
			wantReason: "unofficial_user_agent",
			wantFamily: "UNOFFICIAL_ANTIGRAVITY",
			wantSource: "direct_header",
		},
		{
			name:       "missing_user_agent",
			apiKeyID:   1,
			path:       "/v1beta/models/gemini-2.5-pro:generateContent",
			headers:    http.Header{},
			body:       `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`,
			wantReason: "missing_user_agent",
			wantFamily: "MISSING_UA",
			wantSource: "direct_header",
		},
		{
			name:     "duplicate_bridged_client_ua",
			apiKeyID: 1,
			path:     "/v1beta/models/gemini-2.5-pro:generateContent",
			headers: http.Header{
				"User-Agent":          []string{"Go-http-client/1.1"},
				"X-Sub2API-Client-UA": []string{officialCLIUA, officialCLIUA},
			},
			body:       `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`,
			wantReason: "malformed_client_headers",
			wantFamily: "ANTIGRAVITY_CLI",
			wantSource: "gateway_header",
		},
		{
			name:     "split_case_duplicate_direct_user_agent",
			apiKeyID: 1,
			path:     "/v1beta/models/gemini-2.5-pro:generateContent",
			headers: http.Header{
				"User-Agent": []string{officialCLIUA},
				"user-agent": []string{"codex_exec/0.179.0"},
			},
			body:       `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`,
			wantReason: "malformed_client_headers",
			wantFamily: "ANTIGRAVITY_CLI",
			wantSource: "direct_header",
		},
		{
			name:      "untrusted_api_key_spoofing_bridged_client_ua",
			apiKeyID:  77,
			untrusted: true,
			path:      "/v1beta/models/gemini-2.5-pro:generateContent",
			headers: http.Header{
				"User-Agent":          []string{"codex_exec/0.179.0"},
				"X-Sub2API-Client-UA": []string{officialCLIUA},
			},
			body:       `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`,
			wantReason: "unofficial_user_agent",
			wantFamily: "CODEX_CLI",
			wantSource: "direct_header",
		},
		{
			name:     "trusted_key_direct_caller_conflicting_ua_and_bridged_ua",
			apiKeyID: 1,
			path:     "/v1beta/models/gemini-2.5-pro:generateContent",
			headers: http.Header{
				"User-Agent":          []string{"codex_exec/0.179.0"},
				"X-Sub2API-Client-UA": []string{officialCLIUA},
			},
			body:       `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`,
			wantReason: "conflicting_client_headers",
			wantFamily: "ANTIGRAVITY_CLI",
			wantSource: "gateway_header",
		},
		{
			name:     "codex_body_prompt_cache_key",
			apiKeyID: 1,
			path:     "/v1/chat/completions",
			headers: http.Header{
				"User-Agent": []string{officialCLIUA},
			},
			body:       `{"model":"gemini-4-hydrogen","prompt_cache_key":"cache-123","messages":[{"role":"user","content":"hi"}]}`,
			wantReason: "foreign_body_codex",
			wantFamily: "CODEX",
			wantSource: "direct_header",
		},
		{
			name:     "claude_code_body_metadata_user_id_json",
			apiKeyID: 1,
			path:     "/v1/messages",
			headers: http.Header{
				"User-Agent": []string{officialCLIUA},
			},
			body:       `{"model":"claude-sonnet-4-5","metadata":{"user_id":"{\"device_id\":\"dev-1\",\"session_id\":\"550e8400-e29b-41d4-a716-446655440000\"}"},"messages":[{"role":"user","content":"hi"}]}`,
			wantReason: "foreign_body_claude_code",
			wantFamily: "CLAUDE_CODE",
			wantSource: "direct_header",
		},
		{
			name:     "claude_code_body_metadata_legacy_user_account_string",
			apiKeyID: 1,
			path:     "/v1/chat/completions",
			headers: http.Header{
				"User-Agent": []string{officialCLIUA},
			},
			body:       `{"model":"gemini-2.5-pro","metadata":{"user_id":"user_abcdef123456_account_1111_session_2222"},"messages":[{"role":"user","content":"hi"}]}`,
			wantReason: "foreign_body_claude_code",
			wantFamily: "CLAUDE_CODE",
			wantSource: "direct_header",
		},
		{
			name:     "malformed_labels_not_object",
			apiKeyID: 1,
			path:     "/v1beta/models/gemini-2.5-pro:generateContent",
			headers: http.Header{
				"User-Agent": []string{officialCLIUA},
			},
			body:       `{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"labels":["bad"]}`,
			wantReason: "malformed_agy_labels",
			wantFamily: "ANTIGRAVITY_CLI",
			wantSource: "direct_header",
		},
		{
			name:     "malformed_labels_invalid_client_name",
			apiKeyID: 1,
			path:     "/v1beta/models/gemini-2.5-pro:generateContent",
			headers: http.Header{
				"User-Agent": []string{officialCLIUA},
			},
			body:       `{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"labels":{"client":"antigravity2api"}}`,
			wantReason: "malformed_agy_labels",
			wantFamily: "ANTIGRAVITY_CLI",
			wantSource: "direct_header",
		},
		{
			name:     "malformed_labels_nil_uuid",
			apiKeyID: 1,
			path:     "/v1beta/models/gemini-2.5-pro:generateContent",
			headers: http.Header{
				"User-Agent": []string{officialCLIUA},
			},
			body:       `{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"labels":{"client":"antigravity-cli","cascade_id":"00000000-0000-0000-0000-000000000000"}}`,
			wantReason: "malformed_agy_labels",
			wantFamily: "ANTIGRAVITY_CLI",
			wantSource: "direct_header",
		},
		{
			name:     "conflicting_labels_cli_with_desktop_ua",
			apiKeyID: 1,
			path:     "/v1beta/models/gemini-2.5-pro:generateContent",
			headers: http.Header{
				"User-Agent": []string{"antigravity/desktop/2.0.1 (darwin; arm64)"},
			},
			body:       `{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"labels":{"client":"antigravity-cli","cascade_id":"550e8400-e29b-41d4-a716-446655440000"}}`,
			wantReason: "conflicting_agy_surface",
			wantFamily: "ANTIGRAVITY_DESKTOP",
			wantSource: "direct_header",
		},
		{
			name:     "redacts_secrets_uuids_and_control_chars_in_audit_summary_and_evidence",
			apiKeyID: 1,
			path:     "/v1/chat/completions?key=AIzaSySecretKeyValue1234567890",
			headers: http.Header{
				"User-Agent": []string{"custom-agent/1.0 Bearer sk-secretcredential1234567890 ya29.a0AfH6SMBxSecretOAuth 550e8400-e29b-41d4-a716-446655440000"},
				"Originator": []string{"codex_secret_sk-1234567890abcdef"},
			},
			body:           `{"model":"gemini-4-hydrogen","messages":[{"role":"user","content":"hi"}]}`,
			wantReason:     "foreign_client_codex",
			wantFamily:     "CODEX_CLI",
			wantSource:     "direct_header",
			mustNotContain: []string{"sk-secretcredential", "sk-1234567890", "ya29.a0AfH6SMBxSecretOAuth", "AIzaSySecretKeyValue", "550e8400-e29b-41d4-a716-446655440000"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := agyOfficialRuntime(t)
			if tc.untrusted {
				r.Config.TrustedAPIKeys = map[int64]bool{1: true}
				p := PresetPolicy("balanced")
				p.TrustAllAPIKeys = false
				p.TrustedAPIKeyIDs = []int64{1}
				p.Platforms["antigravity"].OfficialClientOnly = true
				publishPolicy(t, r, p)
			}

			hdr := tc.headers.Clone()
			s := r.Begin(hdr, []byte(tc.body), tc.apiKeyID, "test-key", tc.path)
			for k := range hdr {
				assert.False(t, strings.HasPrefix(strings.ToLower(k), "x-sub2api-"), "Begin must strip internal headers: %s", k)
			}

			ctx := WithScope(context.Background(), s)
			err := r.PrecheckForPlatform(ctx, "antigravity")
			var denied *DeniedError
			require.ErrorAs(t, err, &denied)
			assert.Equal(t, "unofficial_client", denied.Category)
			assert.Equal(t, http.StatusForbidden, denied.Status)
			assert.Equal(t, 0, denied.RetryAfter)
			assert.True(t, NoReplay(ctx))

			// Must NOT freeze tenant or quarantine any account.
			for _, controlKind := range []string{"deny", "taint", "quarantine"} {
				cs, cErr := r.Store.Controls(ctx, controlKind)
				require.NoError(t, cErr)
				assert.Empty(t, cs, "must not create %s control", controlKind)
			}

			events, total, eErr := r.Store.Events(ctx, Filter{
				Start: time.Now().Add(-time.Minute),
				End:   time.Now().Add(time.Minute),
			}, true)
			require.NoError(t, eErr)
			require.Equal(t, int64(1), total)
			require.Len(t, events, 1)

			ev := events[0]
			assert.Equal(t, "antigravity", ev.Platform)
			assert.Equal(t, "ingress", ev.Stage)
			assert.Equal(t, "unofficial_client", ev.Category)
			assert.Equal(t, tc.wantReason, ev.ProviderReason)
			assert.Equal(t, []string{"agy_official_client_only"}, ev.RuleIDs)
			assert.Equal(t, "block_request", ev.Decision)
			assert.Equal(t, http.StatusForbidden, ev.HTTPStatusClient)
			assert.Equal(t, 0, ev.HTTPStatusUpstream)
			assert.True(t, ev.NoReplay)
			assert.Contains(t, ev.Summary, tc.wantReason)
			assert.Contains(t, ev.Summary, "detected_family="+tc.wantFamily)
			assert.Contains(t, ev.Summary, "source="+tc.wantSource)
			assert.NotContains(t, ev.Summary, "\r")
			assert.NotContains(t, ev.Summary, "\n")

			fullEv, fErr := r.Store.Event(ctx, ev.ID)
			require.NoError(t, fErr)
			require.Len(t, fullEv.Evidence, 4, "must preserve exact 4 top-level EvidenceSnapshot keys")
			for _, topKey := range []string{"request", "trigger", "upstream", "capture"} {
				assert.Contains(t, fullEv.Evidence, topKey)
			}
			trigger := contractValue[map[string]any](t, fullEv.Evidence["trigger"])
			clientMeta := contractValue[map[string]any](t, trigger["client"])
			assert.Equal(t, tc.wantFamily, clientMeta["detected_family"])
			assert.Equal(t, tc.wantFamily, clientMeta["family"])
			assert.Equal(t, tc.wantSource, clientMeta["source"])

			if len(tc.mustNotContain) > 0 {
				evidenceBytes, mErr := json.Marshal(fullEv.Evidence)
				require.NoError(t, mErr)
				for _, secret := range tc.mustNotContain {
					assert.NotContains(t, ev.Summary, secret)
					assert.NotContains(t, string(evidenceBytes), secret)
				}
			}
		})
	}
}

func TestOfficialAGYClientWSDispatchAndBypass(t *testing.T) {
	t.Run("ws_responses_blocks_agy_models_even_when_openai_guard_disabled", func(t *testing.T) {
		r := testRuntime()
		p := PresetPolicy("balanced")
		p.Platforms["openai"].Enabled = false
		p.Platforms["antigravity"].Enabled = true
		p.Platforms["antigravity"].OfficialClientOnly = true
		publishPolicy(t, r, p)

		for _, modelName := range []string{"gemini-4-hydrogen", "neon"} {
			h := http.Header{
				"User-Agent": []string{"codex_exec/0.179.0"},
				"Originator": []string{"codex_exec"},
			}
			s := r.Begin(h, nil, 1, "ws-key", "/v1/responses")
			ctx := WithScope(context.Background(), s)

			frame := []byte(`{"type":"response.create","response":{"model":"` + modelName + `","input":"hello"}}`)
			err := r.CheckWSFrame(ctx, frame)
			var denied *DeniedError
			require.ErrorAs(t, err, &denied)
			assert.Equal(t, "unofficial_client", denied.Category)
			assert.Equal(t, http.StatusForbidden, denied.Status)
			assert.True(t, NoReplay(ctx))

			// Outbound WS check must remain blocked by NoReplay.
			outErr := r.CheckWSOutbound(ctx, frame)
			require.Error(t, outErr)
		}

		events, _, err := r.Store.Events(context.Background(), Filter{
			Platform: "antigravity",
			Category: "unofficial_client",
			Start:    time.Now().Add(-time.Minute),
			End:      time.Now().Add(time.Minute),
		}, true)
		require.NoError(t, err)
		assert.Len(t, events, 2)
	})

	t.Run("custom_alias_caught_at_tryslot_dispatch_and_before_http", func(t *testing.T) {
		for _, entry := range []string{"tryslot", "dispatch", "before_http"} {
			t.Run(entry, func(t *testing.T) {
				r := agyOfficialRuntime(t)
				agyAccount := Account{ID: 55, Name: "AGY-55", Platform: "antigravity", Concurrency: 2}
				r.ResolveAccount = func(context.Context, int64) (Account, error) {
					return agyAccount, nil
				}

				h := http.Header{"User-Agent": []string{"codex_exec/0.179.0"}}
				body := []byte(`{"model":"custom-enterprise-alias","messages":[{"role":"user","content":"hi"}]}`)
				s := r.Begin(h, body, 1, "gateway", "/v1/chat/completions")
				ctx := WithScope(context.Background(), s)

				// At ingress without group routing, custom-enterprise-alias infers openai and passes.
				require.NoError(t, r.PrecheckForPlatform(ctx, "openai"))

				var err error
				switch entry {
				case "tryslot":
					_, ok, slotErr := r.TrySlot(ctx, agyAccount.ID)
					assert.False(t, ok)
					err = slotErr
				case "dispatch":
					_, err = r.Dispatch(ctx, agyAccount)
				case "before_http":
					_, err = r.BeforeHTTP(ctx, agyAccount, "")
					r.LeaseBlocked(ctx, err, agyAccount)
				}

				var denied *DeniedError
				require.ErrorAs(t, err, &denied)
				assert.Equal(t, "unofficial_client", denied.Category)
				assert.Equal(t, http.StatusForbidden, denied.Status)
				assert.True(t, NoReplay(ctx))

				events, _, eErr := r.Store.Events(ctx, Filter{
					Start: time.Now().Add(-time.Minute),
					End:   time.Now().Add(time.Minute),
				}, true)
				require.NoError(t, eErr)
				require.Len(t, events, 1, "must record exactly one ingress rejection event")
				assert.Equal(t, "unofficial_client", events[0].Category)
				assert.Equal(t, "unofficial_user_agent", events[0].ProviderReason)
			})
		}
	})

	t.Run("bypass_when_official_client_only_false_or_antigravity_disabled", func(t *testing.T) {
		for _, mode := range []string{"switch_off", "platform_disabled", "global_disabled"} {
			t.Run(mode, func(t *testing.T) {
				r := testRuntime()
				p := PresetPolicy("balanced")
				switch mode {
				case "switch_off":
					p.Platforms["antigravity"].OfficialClientOnly = false
				case "platform_disabled":
					p.Platforms["antigravity"].OfficialClientOnly = true
					p.Platforms["antigravity"].Enabled = false
				case "global_disabled":
					p.Platforms["antigravity"].OfficialClientOnly = true
					p.Enabled = false
				}
				publishPolicy(t, r, p)

				h := http.Header{
					"User-Agent": []string{"codex_exec/0.179.0"},
					"Originator": []string{"codex_exec"},
				}
				s := r.Begin(h, []byte(`{"model":"gemini-4-hydrogen","input":"hello"}`), 1, "gateway", "/v1/responses")
				ctx := WithScope(context.Background(), s)
				require.NoError(t, r.PrecheckForPlatform(ctx, "antigravity"))
				assert.False(t, NoReplay(ctx))
			})
		}
	})
}

func TestOfficialAGYClientHubAdmissionAndForbiddenVersions(t *testing.T) {
	const hub = "antigravity/hub/2.42.0 (aidev_client; os_type=darwin; arch=arm64; cl=1047352452; auth_method=gateway)"
	cases := []struct {
		name, ua, label string
		allowed         bool
	}{
		{"hub", hub, "", true},
		{"desktop_label", hub, "antigravity-desktop", true},
		{"ide_label", hub, "antigravity-ide", true},
		{"cli_conflict", hub, "antigravity-cli", false},
		{"no_parentheses", "antigravity/hub/2.23.0 windows/amd64", "", false},
		{"bare_hub", "antigravity/hub/2.23.0", "", false},
		{"missing_marker", "antigravity/hub/2.23.0 (os_type=darwin)", "", false},
		{"negated_marker", "antigravity/hub/2.23.0 (not-aidev_client; os_type=darwin)", "", false},
		{"codex_version", "antigravity/1.0-codex", "", false},
		{"proxy_version", "antigravity/cli/1.0-cliproxy", "", false},
		{"codex_label", hub, "antigravity-codex", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := agyOfficialRuntime(t)
			body, err := json.Marshal(map[string]any{"contents": []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": "hello"}}}}, "labels": map[string]any{"client": tc.label}})
			require.NoError(t, err)
			if tc.label == "" {
				body = []byte(`{"contents":[{"role":"user","parts":[{"text":"hello"}]}]}`)
			}
			s := r.Begin(http.Header{"User-Agent": []string{tc.ua}}, body, 1, "key", "/v1beta/models/gemini-2.5-pro:generateContent")
			err = r.PrecheckForPlatform(WithScope(context.Background(), s), "antigravity")
			if tc.allowed {
				require.NoError(t, err)
				assert.Equal(t, "ANTIGRAVITY_HUB", s.Client.DetectedFamily)
			} else {
				var denied *DeniedError
				require.ErrorAs(t, err, &denied)
				assert.Equal(t, 403, denied.Status)
			}
		})
	}
	for _, model := range []string{"antigravityfoo", "gpt-4-carbon", "foo-neon-bar"} {
		assert.Equal(t, "openai", InferPlatform(model, "responses", "/v1/responses"), model)
	}
}

func TestOfficialAGYClientUntrustedBridgeOnPolicyStoreFailure(t *testing.T) {
	r := testRuntime()
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	mock.ExpectClose()
	require.NoError(t, db.Close())
	r.Store.DB = db
	r.Config.TrustedAPIKeys = map[int64]bool{1: true}
	require.False(t, r.isTrustedAPIKey(context.Background(), 99))
	s := r.Begin(http.Header{"User-Agent": []string{"gateway/1.0"}, "X-Sub2api-Client-Ua": []string{"antigravity/1.0"}}, []byte(`{"model":"gemini-4-hydrogen","messages":[{"role":"user","content":"hello"}]}`), 99, "untrusted", "/v1/chat/completions")
	// Recovery cannot retroactively trust the headers captured during the outage.
	r.Store.DB = nil
	p := PresetPolicy("balanced")
	p.TrustAllAPIKeys = false
	p.TrustedAPIKeyIDs = []int64{1}
	p.Platforms["antigravity"].OfficialClientOnly = true
	publishPolicy(t, r, p)
	var denied *DeniedError
	require.ErrorAs(t, r.PrecheckForPlatform(WithScope(context.Background(), s), "antigravity"), &denied)
	assert.Equal(t, 403, denied.Status)
}

func TestOfficialAGYClientEvidenceRedactsBodyOAuth(t *testing.T) {
	r := agyOfficialRuntime(t)
	s := r.Begin(http.Header{"User-Agent": []string{"codex_cli_rs/0.125.0"}}, []byte(`{"model":"gemini-4-hydrogen","messages":[{"role":"user","content":"hello ya29.testOAuthToken123456789 goodbye"}]}`), 1, "key", "/v1/chat/completions")
	ctx := WithScope(context.Background(), s)
	require.Error(t, r.PrecheckForPlatform(ctx, "antigravity"))
	events, _, err := r.Store.Events(ctx, Filter{Start: time.Now().Add(-time.Minute), End: time.Now().Add(time.Minute)}, true)
	require.NoError(t, err)
	require.Len(t, events, 1)
	event, err := r.Store.Event(ctx, events[0].ID)
	require.NoError(t, err)
	request := contractValue[map[string]any](t, event.Evidence["request"])
	turn := contractValue[map[string]any](t, request["last_user_turn"])
	assert.Equal(t, "hello [REDACTED] goodbye", turn["text_preview"])
}

func TestOfficialAGYClientWSResolvedOpenAIAliasRefreshesScope(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		t.Run(map[bool]string{true: "active_openai", false: "inactive_openai"}[enabled], func(t *testing.T) {
			r := agyOfficialRuntime(t)
			p := PresetPolicy("balanced")
			p.Platforms["openai"].Enabled = enabled
			p.Platforms["antigravity"].OfficialClientOnly = true
			publishPolicy(t, r, p)
			r.ResolvePlatform = func(context.Context, *int64, string, string, string) string { return "openai" }
			s := r.Begin(http.Header{"User-Agent": []string{"codex_cli_rs/0.125.0"}}, nil, 1, "key", "/v1/responses")
			ctx := WithScope(context.Background(), s)
			require.NoError(t, r.CheckWSFrame(ctx, []byte(`{"type":"response.create","response":{"model":"gemini-2.5-pro","input":"fresh turn"}}`)))
			assert.Equal(t, "gemini-2.5-pro", s.Model)
			assert.Equal(t, "responses", s.Protocol)
			assert.Contains(t, string(s.rawBody), "fresh turn")
			assert.False(t, NoReplay(ctx))
			events, _, err := r.Store.Events(ctx, Filter{Category: "unofficial_client", Start: time.Now().Add(-time.Minute), End: time.Now().Add(time.Minute)}, true)
			require.NoError(t, err)
			assert.Empty(t, events)
		})
	}
}
