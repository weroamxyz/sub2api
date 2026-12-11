package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

type RequestView struct {
	PreviousResponseID                 string
	LastText                           string
	LastIndex, MessageCount, UserTurns int
	System                             string
	Tools                              []string
	Lineage                            []string
}

func ViewRequest(body []byte) RequestView {
	v := RequestView{LastIndex: -1, Tools: []string{}, Lineage: []string{}}
	var root map[string]any
	_ = json.Unmarshal(body, &root)
	v.PreviousResponseID = text(root["previous_response_id"])
	v.System = contentText(root["system"])
	arr, _ := root["messages"].([]any)
	if arr == nil {
		arr, _ = root["input"].([]any)
	}
	if arr == nil {
		if contents, ok := root["contents"].([]any); ok {
			arr = []any{}
			for _, item := range contents {
				if m, ok := item.(map[string]any); ok {
					parts, _ := m["parts"].([]any)
					textParts := []string{}
					for _, part := range parts {
						if p, ok := part.(map[string]any); ok {
							if t, ok := p["text"].(string); ok {
								textParts = append(textParts, t)
							}
						}
					}
					role := text(m["role"])
					if role == "" {
						role = "user"
					}
					arr = append(arr, map[string]any{"role": role, "content": strings.Join(textParts, "\n")})
				}
			}
		}
	}
	if s, ok := root["input"].(string); ok {
		arr = []any{map[string]any{"role": "user", "content": s}}
	}
	for i, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		v.MessageCount++
		s := contentText(m["content"])
		role := text(m["role"])
		if role == "system" || role == "developer" {
			v.System += s
			continue
		}
		if role == "user" {
			v.UserTurns++
			v.LastText = s
			v.LastIndex = i
		}
		if s != "" {
			v.Lineage = append(v.Lineage, lineageHash(role, s))
		}
	}
	if a, ok := root["tools"].([]any); ok {
		for _, x := range a {
			if m, ok := x.(map[string]any); ok {
				n := text(m["name"])
				if n == "" {
					n = text(at(m, "function.name"))
				}
				if n != "" {
					v.Tools = append(v.Tools, truncate(Redact(n), 100))
				}
			}
		}
	}
	return v
}
func lineageHash(role, s string) string {
	b := sha256.Sum256([]byte(role + "\x00" + strings.TrimSpace(s)))
	return hex.EncodeToString(b[:])
}
func Evidence(v RequestView, s Signal, rule string, status int, parent *string) map[string]any {
	spans := []any{}
	if rule != "" {
		spans = append(spans, map[string]any{"rule_id": rule, "source": "user_message", "message_index": v.LastIndex, "excerpt_redacted": truncate(Redact(v.LastText), 512)})
	}
	rules := []string{}
	if rule != "" {
		rules = append(rules, rule)
	}
	return map[string]any{
		"request":  map[string]any{"last_user_turn": map[string]any{"message_index": v.LastIndex, "role": "user", "text_preview": truncate(Redact(v.LastText), 2048), "truncated": len([]rune(v.LastText)) > 2048}, "context": map[string]any{"message_count": v.MessageCount, "user_turn_count": v.UserTurns, "system_summary": truncate(Redact(v.System), 256), "tool_names": v.Tools, "tool_count": len(v.Tools)}, "matched_spans": spans},
		"trigger":  map[string]any{"rule_ids": rules, "reason_code": s.Reason, "similarity": map[string]any{"near_template_count": 0, "comparable_samples": 0, "window_seconds": 600, "rpm": 0}, "taint": map[string]any{"parent_event_id": parent, "matched_lineage": parent != nil}},
		"upstream": map[string]any{"http_status": status, "stop_reason": s.StopReason, "finish_reason": nullable(s.FinishReason), "stop_details_redacted": safeJSON(s.Details), "error_redacted": safeJSON(s.Error), "refusal_preview": truncate(Redact(s.Explanation), 1024)},
		"capture":  map[string]any{"redacted": true, "truncated": len([]rune(v.LastText)) > 2048, "omitted_paths": []string{"images", "audio", "base64"}},
	}
}
func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}
