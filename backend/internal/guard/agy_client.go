package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/google/uuid"
)

const agyOfficialClientRuleID = "agy_official_client_only"

var (
	officialAntigravityUARegex = regexp.MustCompile(`(?i)^antigravity/(?:(cli|ide|desktop|hub)/)?([0-9][0-9A-Za-z.+-]{0,31})(?:\s+\(([^()\r\n]{1,512})\))?$`)
	aidevClientTokenRegex      = regexp.MustCompile(`(?i)(?:^|[\s,;])aidev_client(?:$|[\s,;])`)
	googleOAuthTokenRedaction  = regexp.MustCompile(`(?i)\bya29\.[A-Za-z0-9._~+/=-]+`)
	rawUUIDRedaction           = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
)

var forbiddenAGYCommentSubstrings = []string{
	"codex",
	"claude-cli",
	"claude-code",
	"magpie",
	"opencode",
	"openclaw",
	"cline",
	"cursor",
	"cherrystudio",
	"cliproxy",
	"antigravity2api",
	"sub2api",
	"one-api",
	"new-api",
	"litellm",
}

// ClientSignal holds a non-secret, read-only snapshot of inbound client
// attribution and disqualifying foreign headers captured before internal
// x-sub2api-* headers are stripped.
type ClientSignal struct {
	UA                     string
	Originator             string
	Source                 string
	UASurface              string
	DetectedFamily         string
	MalformedHeaders       bool
	ConflictingHeaders     bool
	ForeignCodex           bool
	ForeignClaudeCode      bool
	ForeignClaudeProtoOnly bool
	ForeignAttribution     bool
	ForeignOtherHeader     bool
}

func isAntigravityModel(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	return hasModelTokenPrefix(m, "antigravity") || isGeminiOrAGYGeminiModel(m)
}

func isGeminiOrAGYGeminiModel(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "gemini" || strings.HasPrefix(m, "gemini-") {
		return true
	}
	// Custom aliases are resolved by routing; embedded color/codename words
	// alone do not identify the upstream platform.
	m = strings.TrimPrefix(m, "agy-")
	for _, codename := range []string{"hydrogen", "carbon", "neon", "orchestrator"} {
		if hasModelTokenPrefix(m, codename) {
			return true
		}
	}
	return false
}

func hasModelTokenPrefix(model, token string) bool {
	return model == token || (strings.HasPrefix(model, token) && len(model) > len(token) && isModelSeparator(model[len(token)]))
}

func isModelSeparator(b byte) bool {
	return b == '-' || b == '_' || b == '/' || b == '.' || b == ':'
}

func headerValuesFold(h http.Header, name string) []string {
	if len(h) == 0 {
		return nil
	}
	canon := http.CanonicalHeaderKey(name)
	var out []string
	if vals := h[canon]; len(vals) > 0 {
		out = append(out, vals...)
	}
	var extraKeys []string
	for k := range h {
		if k != canon && strings.EqualFold(strings.TrimSpace(k), canon) {
			extraKeys = append(extraKeys, k)
		}
	}
	slices.Sort(extraKeys)
	for _, k := range extraKeys {
		out = append(out, h[k]...)
	}
	return out
}

func firstHeaderValueFold(h http.Header, name string) string {
	vals := headerValuesFold(h, name)
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

func cloneClientHeaders(h http.Header) http.Header {
	out := http.Header{}
	if len(h) == 0 {
		return out
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		trimmed := strings.TrimSpace(k)
		lower := strings.ToLower(trimmed)
		switch lower {
		case "", "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-goog-api-key", "x-sub2api-tenant-id":
			continue
		}
		canon := http.CanonicalHeaderKey(trimmed)
		out[canon] = append(out[canon], h[k]...)
	}
	return out
}

func snapshotClientSignal(h http.Header, trusted bool) ClientSignal {
	sig := ClientSignal{Source: "direct_header"}
	bridgedUAs := headerValuesFold(h, "X-Sub2API-Client-UA")
	directUAs := headerValuesFold(h, "User-Agent")

	if trusted && len(bridgedUAs) > 0 {
		sig.Source = "gateway_header"
		sig.UA = strings.TrimSpace(bridgedUAs[0])
		if len(bridgedUAs) != 1 || hasInvalidHeaderValue(bridgedUAs) || hasInvalidHeaderValue(directUAs) {
			sig.MalformedHeaders = true
		} else {
			for _, rawDirect := range directUAs {
				direct := strings.TrimSpace(rawDirect)
				if direct != "" && !isGatewayTransportUA(direct) && !strings.EqualFold(direct, sig.UA) {
					sig.ConflictingHeaders = true
					break
				}
			}
			if len(directUAs) > 1 {
				sig.MalformedHeaders = true
			}
		}
	} else {
		sig.Source = "direct_header"
		if len(directUAs) > 0 {
			sig.UA = strings.TrimSpace(directUAs[0])
		}
		if len(directUAs) > 1 || hasInvalidHeaderValue(directUAs) {
			sig.MalformedHeaders = true
		}
	}

	var magpieHint, geminiCLIHint, gcloudHint, opencodeHint, zcodeHint bool
	classifyHeader := func(lower string, vals []string, bridged bool) {
		if hasInvalidHeaderValue(vals) {
			sig.MalformedHeaders = true
		}
		if bridged && !hasNonEmptyHeaderValue(vals) {
			return
		}
		switch {
		case lower == "originator":
			for _, v := range vals {
				if trimmed := strings.TrimSpace(v); trimmed != "" {
					if sig.Originator == "" {
						sig.Originator = trimmed
					}
					sig.ForeignCodex = true
				}
			}
		case lower == "session-id" || lower == "session_id" ||
			lower == "thread-id" || lower == "thread_id" ||
			lower == "openai-beta" ||
			lower == "x-openai-subagent" || lower == "x-openai-memgen-request" ||
			lower == "x-responsesapi-include-timing-metrics" ||
			strings.HasPrefix(lower, "x-codex-") ||
			strings.HasPrefix(lower, "x-openai-") ||
			strings.HasPrefix(lower, "x-responsesapi-"):
			sig.ForeignCodex = true
		case lower == "x-app" || lower == "x-claude-code-session-id" ||
			lower == "anthropic-dangerous-direct-browser-access" ||
			strings.HasPrefix(lower, "x-stainless-"):
			sig.ForeignClaudeCode = true
		case lower == "anthropic-version" || lower == "anthropic-beta":
			sig.ForeignClaudeProtoOnly = true
		case lower == "x-title" || lower == "http-referer" || lower == "referer" || lower == "origin":
			sig.ForeignAttribution = true
			if lower == "x-title" && hasHeaderSubstringFold(vals, "magpie") {
				magpieHint = true
			}
		case strings.HasPrefix(lower, "x-opencode-"):
			sig.ForeignOtherHeader = true
			opencodeHint = true
		case strings.HasPrefix(lower, "x-zcode-"):
			sig.ForeignOtherHeader = true
			zcodeHint = true
		case lower == "x-data-source":
			for _, v := range vals {
				trimmed := strings.TrimSpace(v)
				if trimmed != "" && !strings.EqualFold(trimmed, "ANTIGRAVITY") && !strings.EqualFold(trimmed, "CLIENT") {
					sig.ForeignOtherHeader = true
				}
			}
		case lower == "x-goog-api-client":
			if hasHeaderSubstringFold(vals, "gemini-cli") {
				sig.ForeignOtherHeader = true
				geminiCLIHint = true
			}
			if hasHeaderSubstringFold(vals, "gcloud") {
				sig.ForeignOtherHeader = true
				gcloudHint = true
			}
		}
	}

	if trusted {
		for k, vals := range h {
			lower := strings.ToLower(strings.TrimSpace(k))
			rest, ok := strings.CutPrefix(lower, "x-sub2api-client-")
			if !ok || rest == "" || rest == "ua" {
				continue
			}
			switch rest {
			case "originator":
				classifyHeader("originator", vals, true)
			case "app":
				classifyHeader("x-app", vals, true)
			case "title":
				classifyHeader("x-title", vals, true)
			case "referer":
				classifyHeader("http-referer", vals, true)
			case "goog":
				classifyHeader("x-goog-api-client", vals, true)
			default:
				classifyHeader(rest, vals, true)
				if !strings.HasPrefix(rest, "x-") {
					classifyHeader("x-"+rest, vals, true)
				}
			}
		}
	}
	for k, vals := range h {
		lower := strings.ToLower(strings.TrimSpace(k))
		if strings.HasPrefix(lower, "x-sub2api-") {
			continue
		}
		classifyHeader(lower, vals, false)
	}

	sig.UASurface = parseOfficialAntigravitySurface(sig.UA)
	sig.DetectedFamily = classifyDetectedFamily(sig, magpieHint, geminiCLIHint, gcloudHint, opencodeHint, zcodeHint)
	return sig
}

func isGatewayTransportUA(ua string) bool {
	lower := strings.ToLower(strings.TrimSpace(ua))
	return strings.HasPrefix(lower, "go-http-client/") || strings.HasPrefix(lower, "new-api")
}

func hasInvalidHeaderValue(vals []string) bool {
	for _, v := range vals {
		if len(v) > 1024 {
			return true
		}
		for _, r := range v {
			if r != '\t' && (r < 0x20 || r == 0x7f || unicode.IsControl(r)) {
				return true
			}
		}
	}
	return false
}

func hasNonEmptyHeaderValue(vals []string) bool {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

func hasHeaderSubstringFold(vals []string, sub string) bool {
	for _, v := range vals {
		if strings.Contains(strings.ToLower(v), sub) {
			return true
		}
	}
	return false
}

func parseOfficialAntigravitySurface(ua string) string {
	if ua == "" || len(ua) > 1024 {
		return ""
	}
	match := officialAntigravityUARegex.FindStringSubmatch(ua)
	if len(match) != 4 {
		return ""
	}
	version := strings.ToLower(match[2])
	comment := strings.ToLower(match[3])
	for _, forbidden := range forbiddenAGYCommentSubstrings {
		if strings.Contains(version, forbidden) || strings.Contains(comment, forbidden) {
			return ""
		}
	}
	if strings.EqualFold(match[1], "hub") && !aidevClientTokenRegex.MatchString(comment) {
		return ""
	}
	switch strings.ToLower(match[1]) {
	case "cli":
		return "ANTIGRAVITY_CLI"
	case "desktop":
		return "ANTIGRAVITY_DESKTOP"
	case "ide":
		return "ANTIGRAVITY_IDE"
	case "hub":
		return "ANTIGRAVITY_HUB"
	default:
		return "ANTIGRAVITY"
	}
}

func classifyDetectedFamily(sig ClientSignal, magpieHint, geminiCLIHint, gcloudHint, opencodeHint, zcodeHint bool) string {
	lowerUA := strings.ToLower(sig.UA)
	switch {
	case strings.HasPrefix(lowerUA, "codex desktop/"):
		return "CODEX_DESKTOP"
	case strings.HasPrefix(lowerUA, "codex_vscode/"):
		return "CODEX_VSCODE"
	case strings.HasPrefix(lowerUA, "codex/") || strings.HasPrefix(lowerUA, "codex_cli_rs/") ||
		strings.HasPrefix(lowerUA, "codex_exec/") || strings.HasPrefix(lowerUA, "codex-tui/"):
		return "CODEX_CLI"
	case sig.ForeignCodex:
		if strings.HasPrefix(strings.ToLower(sig.Originator), "codex") {
			return "CODEX_CLI"
		}
		return "CODEX"
	case strings.HasPrefix(lowerUA, "claude-cli/") || strings.HasPrefix(lowerUA, "claude-code/") ||
		strings.HasPrefix(lowerUA, "claude_cli/") || sig.ForeignClaudeCode:
		return "CLAUDE_CODE"
	case magpieHint || strings.Contains(lowerUA, "magpie"):
		return "MAGPIE"
	case geminiCLIHint:
		return "GEMINI_CLI"
	case gcloudHint:
		return "GCLOUD"
	case opencodeHint || strings.HasPrefix(lowerUA, "opencode/"):
		return "OPENCODE"
	case zcodeHint || strings.HasPrefix(lowerUA, "zcode/"):
		return "ZCODE"
	case strings.HasPrefix(lowerUA, "openclaw/"):
		return "OPENCLAW"
	case strings.HasPrefix(lowerUA, "cline/"):
		return "CLINE"
	case strings.HasPrefix(lowerUA, "cursor/"):
		return "CURSOR"
	case sig.ForeignAttribution:
		return "ATTRIBUTION_CLIENT"
	case sig.UASurface != "":
		return sig.UASurface
	case strings.HasPrefix(lowerUA, "antigravity/"):
		return "UNOFFICIAL_ANTIGRAVITY"
	case sig.UA == "":
		return "MISSING_UA"
	default:
		return "UNKNOWN"
	}
}

func (r *Runtime) enforceOfficialAGYClient(ctx context.Context, s *Scope) error {
	reasonCode, assurance, detectedFamily := evaluateOfficialAGYClient(s)
	if reasonCode == "" {
		return nil
	}
	return r.denyUnofficialClient(ctx, s, reasonCode, assurance, detectedFamily)
}

func evaluateOfficialAGYClient(s *Scope) (reasonCode, assurance, detectedFamily string) {
	s.mu.Lock()
	sig := s.Client
	protocol := s.Protocol
	model := s.Model
	rawBody := append([]byte(nil), s.rawBody...)
	s.mu.Unlock()
	if sig.Source == "" {
		sig.Source = "direct_header"
	}
	assurance = "direct_header_only"
	if sig.Source == "gateway_header" {
		assurance = "gateway_bridged_header"
	}
	detectedFamily = sig.DetectedFamily
	if detectedFamily == "" {
		detectedFamily = "UNKNOWN"
	}

	// Layer 1: Protocol Gate
	switch protocol {
	case "responses":
		return "unsupported_protocol_responses", assurance, detectedFamily
	case "anthropic":
		m := strings.ToLower(strings.TrimSpace(model))
		if isGeminiOrAGYGeminiModel(m) || !strings.HasPrefix(m, "claude") {
			return "unsupported_protocol_anthropic_for_gemini", assurance, detectedFamily
		}
	case "gemini", "chat":
	default:
		return "unsupported_protocol", assurance, detectedFamily
	}

	// Layer 2: Strict Official AGY UA & Zero Foreign Headers
	if sig.ConflictingHeaders {
		return "conflicting_client_headers", assurance, detectedFamily
	}
	if sig.MalformedHeaders {
		return "malformed_client_headers", assurance, detectedFamily
	}
	if sig.ForeignCodex {
		return "foreign_client_codex", assurance, detectedFamily
	}
	if sig.ForeignClaudeCode || (sig.ForeignClaudeProtoOnly && protocol != "anthropic") {
		if detectedFamily == "" || strings.HasPrefix(detectedFamily, "ANTIGRAVITY") {
			detectedFamily = "CLAUDE_CODE"
		}
		return "foreign_client_claude_code", assurance, detectedFamily
	}
	if sig.ForeignAttribution {
		return "foreign_client_attribution", assurance, detectedFamily
	}
	if sig.ForeignOtherHeader {
		return "foreign_client_header", assurance, detectedFamily
	}
	if sig.UA == "" {
		return "missing_user_agent", assurance, "MISSING_UA"
	}
	if sig.UASurface == "" {
		return "unofficial_user_agent", assurance, detectedFamily
	}

	// Layer 3: Zero-Mutation Body & labels Consistency
	trimmedBody := bytes.TrimSpace(rawBody)
	if len(trimmedBody) == 0 {
		return "", assurance, detectedFamily
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(trimmedBody, &root); err != nil {
		if bytes.Contains(trimmedBody, []byte(`"labels"`)) {
			return "malformed_agy_labels", "malformed_labels", detectedFamily
		}
		return "", assurance, detectedFamily
	}
	if root == nil {
		return "", assurance, detectedFamily
	}
	for _, codexField := range []string{"previous_response_id", "prompt_cache_key"} {
		if raw, ok := root[codexField]; ok && isNonNullJSON(raw) {
			if strings.HasPrefix(detectedFamily, "ANTIGRAVITY") {
				detectedFamily = "CODEX"
			}
			return "foreign_body_codex", assurance, detectedFamily
		}
	}
	if rawMeta, ok := root["metadata"]; ok && hasClaudeCodeMetadataUserID(rawMeta) {
		if strings.HasPrefix(detectedFamily, "ANTIGRAVITY") {
			detectedFamily = "CLAUDE_CODE"
		}
		return "foreign_body_claude_code", assurance, detectedFamily
	}
	if rawLabels, ok := root["labels"]; ok && isNonNullJSON(rawLabels) {
		labelReason, labelAssurance := validateAntigravityBodyLabels(rawLabels, sig.UASurface)
		if labelReason != "" {
			return labelReason, labelAssurance, detectedFamily
		}
		assurance = labelAssurance
	}
	return "", assurance, detectedFamily
}

func isNonNullJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func hasClaudeCodeMetadataUserID(rawMeta json.RawMessage) bool {
	trimmed := bytes.TrimSpace(rawMeta)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var meta map[string]json.RawMessage
	if json.Unmarshal(trimmed, &meta) != nil {
		return false
	}
	rawUserID, ok := meta["user_id"]
	if !ok || !isNonNullJSON(rawUserID) {
		return false
	}
	trimmedUserID := bytes.TrimSpace(rawUserID)
	if trimmedUserID[0] == '{' {
		var obj map[string]any
		if json.Unmarshal(trimmedUserID, &obj) == nil {
			_, hasSession := obj["session_id"]
			_, hasDevice := obj["device_id"]
			return hasSession || hasDevice
		}
		return false
	}
	var userID string
	if json.Unmarshal(trimmedUserID, &userID) != nil {
		return false
	}
	userID = strings.TrimSpace(userID)
	lower := strings.ToLower(userID)
	if strings.HasPrefix(lower, "user_") && strings.Contains(lower, "_account_") {
		return true
	}
	if strings.HasPrefix(userID, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(userID), &obj) == nil {
			_, hasSession := obj["session_id"]
			_, hasDevice := obj["device_id"]
			return hasSession || hasDevice
		}
	}
	return false
}

func validateAntigravityBodyLabels(rawLabels json.RawMessage, uaSurface string) (reasonCode, assurance string) {
	trimmed := bytes.TrimSpace(rawLabels)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return "malformed_agy_labels", "malformed_labels"
	}
	var labels map[string]json.RawMessage
	if json.Unmarshal(trimmed, &labels) != nil || labels == nil {
		return "malformed_agy_labels", "malformed_labels"
	}
	if rawClient, ok := labels["client"]; ok && isNonNullJSON(rawClient) {
		trimmedClient := bytes.TrimSpace(rawClient)
		var clientStr string
		if json.Unmarshal(trimmedClient, &clientStr) != nil || len(clientStr) > 256 || containsControlRune(clientStr) {
			return "malformed_agy_labels", "malformed_labels"
		}
		norm := strings.ToLower(strings.TrimSpace(clientStr))
		if norm != "" {
			if !isValidAntigravityLabelClient(norm) {
				return "malformed_agy_labels", "malformed_labels"
			}
			if surfaceConflicts(parseLabelSurface(norm), uaSurface) {
				return "conflicting_agy_surface", "conflicting_labels"
			}
		}
	}
	for _, field := range []string{"cascade_id", "root_cascade_id", "trajectory_id"} {
		rawID, ok := labels[field]
		if !ok || !isNonNullJSON(rawID) {
			continue
		}
		trimmedID := bytes.TrimSpace(rawID)
		if len(trimmedID) > 128 {
			return "malformed_agy_labels", "malformed_labels"
		}
		var idStr string
		if json.Unmarshal(trimmedID, &idStr) != nil || len(idStr) > 128 {
			return "malformed_agy_labels", "malformed_labels"
		}
		idStr = strings.TrimSpace(idStr)
		if idStr != "" && !isValidRFC4122UUID(idStr) {
			return "malformed_agy_labels", "malformed_labels"
		}
	}
	return "", "native_labels_observed"
}

func containsControlRune(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func isValidAntigravityLabelClient(norm string) bool {
	for _, forbidden := range forbiddenAGYCommentSubstrings {
		if strings.Contains(norm, forbidden) {
			return false
		}
	}
	if norm == "antigravity" {
		return true
	}
	for _, prefix := range []string{"antigravity-", "antigravity_", "antigravity/"} {
		if rest, ok := strings.CutPrefix(norm, prefix); ok && rest != "" {
			return true
		}
	}
	return false
}

func parseLabelSurface(norm string) string {
	for _, sep := range []string{"-", "_", "/"} {
		rest, ok := strings.CutPrefix(norm, "antigravity"+sep)
		if !ok {
			continue
		}
		for _, candidate := range []struct {
			token, surface string
		}{{"cli", "CLI"}, {"desktop", "DESKTOP"}, {"ide", "IDE"}, {"hub", "HUB"}} {
			if rest == candidate.token ||
				strings.HasPrefix(rest, candidate.token+"-") ||
				strings.HasPrefix(rest, candidate.token+"_") ||
				strings.HasPrefix(rest, candidate.token+"/") {
				return candidate.surface
			}
		}
	}
	return ""
}

func surfaceConflicts(labelSurface, uaSurface string) bool {
	switch labelSurface {
	case "CLI":
		return uaSurface == "ANTIGRAVITY_DESKTOP" || uaSurface == "ANTIGRAVITY_IDE" || uaSurface == "ANTIGRAVITY_HUB"
	case "DESKTOP":
		return uaSurface == "ANTIGRAVITY_CLI" || uaSurface == "ANTIGRAVITY_IDE"
	case "IDE":
		return uaSurface == "ANTIGRAVITY_CLI" || uaSurface == "ANTIGRAVITY_DESKTOP"
	case "HUB":
		return uaSurface == "ANTIGRAVITY_CLI"
	default:
		return false
	}
}

func isValidRFC4122UUID(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if len(lower) != 36 {
		return false
	}
	parsed, err := uuid.Parse(lower)
	if err != nil || parsed == uuid.Nil || parsed.String() != lower {
		return false
	}
	return parsed.Version() >= 1 && parsed.Version() <= 8 && parsed.Variant() == uuid.RFC4122
}

func (r *Runtime) denyUnofficialClient(ctx context.Context, s *Scope, reasonCode, assurance, detectedFamily string) error {
	s.noReplay.Store(true)
	s.mu.Lock()
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	s.seen["dispatch:unofficial_client"] = true
	s.mu.Unlock()

	s.mu.Lock()
	client := s.Client
	path := s.Path
	s.mu.Unlock()
	source := client.Source
	if source == "" {
		source = "direct_header"
	}
	rawPath, _, _ := strings.Cut(path, "?")
	cleanUA := sanitizeClientAttr(client.UA, 160)
	cleanOriginator := sanitizeClientAttr(client.Originator, 96)
	cleanFamily := sanitizeClientAttr(detectedFamily, 64)
	if cleanFamily == "" {
		cleanFamily = "UNKNOWN"
	}
	cleanSource := sanitizeClientAttr(source, 32)
	cleanPath := sanitizeClientAttr(rawPath, 128)
	cleanAssurance := sanitizeClientAttr(assurance, 64)

	e, _ := r.record(ctx, s, Account{}, Signal{Category: "unofficial_client", Reason: reasonCode}, "ingress", agyOfficialClientRuleID, "block_request", http.StatusForbidden, nil)
	e.RuleIDs = []string{agyOfficialClientRuleID}
	e.HTTPStatusClient = http.StatusForbidden
	e.HTTPStatusUpstream = 0

	summary := fmt.Sprintf(
		"%s: ua=%s originator=%s detected_family=%s source=%s path=%s",
		reasonCode,
		dashIfEmpty(truncate(cleanUA, 64)),
		dashIfEmpty(truncate(cleanOriginator, 24)),
		cleanFamily,
		dashIfEmpty(cleanSource),
		dashIfEmpty(truncate(cleanPath, 48)),
	)
	e.Summary = truncate(Redact(summary), 256)

	if reqMap := object(e.Evidence["request"]); reqMap != nil {
		reqMap["matched_spans"] = []any{}
	}
	if trigger := object(e.Evidence["trigger"]); trigger != nil {
		trigger["client"] = map[string]any{
			"ua":              cleanUA,
			"originator":      cleanOriginator,
			"family":          cleanFamily,
			"detected_family": cleanFamily,
			"source":          cleanSource,
			"assurance":       cleanAssurance,
		}
	}

	if err := r.Store.SaveEvent(ctx, e); err != nil {
		return &DeniedError{"guard_unavailable", http.StatusServiceUnavailable, 5}
	}
	return &DeniedError{Category: "unofficial_client", Status: http.StatusForbidden, RetryAfter: 0}
}

func sanitizeClientAttr(raw string, maxRunes int) string {
	if raw == "" {
		return ""
	}
	bounded := truncate(raw, 2048)
	var b strings.Builder
	b.Grow(len(bounded))
	prevSpace := false
	for _, r := range bounded {
		if unicode.IsControl(r) || r == ' ' {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteRune(r)
		prevSpace = false
	}
	cleaned := strings.TrimSpace(b.String())
	cleaned = googleOAuthTokenRedaction.ReplaceAllString(cleaned, "[REDACTED]")
	cleaned = rawUUIDRedaction.ReplaceAllString(cleaned, "[UUID]")
	cleaned = Redact(cleaned)
	return truncate(cleaned, maxRunes)
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
