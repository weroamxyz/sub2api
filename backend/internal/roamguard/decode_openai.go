package roamguard

import (
	"encoding/json"
	"strings"
)

func Decode(body []byte, status int) []Signal {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil
	}
	if status == 400 || status == 401 || status == 403 {
		if s := terminalSignal(v); s != nil {
			s.Error = v
			return []Signal{*s}
		}
	}
	roots := []any{v}
	if a, ok := v.([]any); ok {
		roots = a
	}
	for _, r := range roots {
		m := object(r)
		if m == nil {
			continue
		}
		if s := decodeClaude(m); s != nil {
			return []Signal{*s}
		}
		if s := decodeGoogle(m); s != nil {
			return []Signal{*s}
		}
		if s := decodeOpenAI(m); s != nil {
			return []Signal{*s}
		}
	}
	return nil
}
func terminalSignal(v any) *Signal {
	var found string
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, v := range x {
				if k == "reason" || k == "code" || k == "type" || k == "message" {
					s := strings.ToLower(text(v))
					for _, code := range []string{"tos_violation", "account_on_hold", "organization_disabled", "organization disabled", "account_deactivated"} {
						if s == code || (k == "message" && strings.Contains(s, code)) {
							found = strings.ReplaceAll(code, " ", "_")
						}
					}
				}
				walk(v)
			}
		case []any:
			for _, v := range x {
				walk(v)
			}
		}
	}
	walk(v)
	if found == "" {
		return nil
	}
	return &Signal{Category: found, Reason: strings.ToUpper(found), Terminal: true}
}
func decodeOpenAI(m map[string]any) *Signal {
	var signal *Signal
	var walk func(any)
	walk = func(v any) {
		if signal != nil {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			typ := text(x["type"])
			if typ == "refusal" || typ == "response.refusal.delta" || typ == "response.refusal.done" || text(x["finish_reason"]) == "content_filter" || text(at(x, "incomplete_details.reason")) == "content_filter" || text(x["refusal"]) != "" {
				reason := "refusal"
				finish := ""
				if text(x["finish_reason"]) == "content_filter" || text(at(x, "incomplete_details.reason")) == "content_filter" {
					reason = "content_filter"
					finish = reason
				}
				signal = &Signal{Category: "content_filter", Reason: reason, FinishReason: finish, Explanation: text(x["refusal"])}
				return
			}
			for _, v := range x {
				walk(v)
			}
		case []any:
			for _, v := range x {
				walk(v)
			}
		}
	}
	walk(m)
	return signal
}
