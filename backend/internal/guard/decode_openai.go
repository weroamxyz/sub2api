package guard

import (
	"encoding/json"
	"slices"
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
	// Structured codes are authoritative across the entire tree. Traversal and
	// field precedence are stable even when providers include conflicting prose.
	for _, messages := range []bool{false, true} {
		var walk func(any) string
		walk = func(v any) string {
			switch x := v.(type) {
			case map[string]any:
				fields := []string{"reason", "code", "type"}
				if messages {
					fields = []string{"message"}
				}
				for _, field := range fields {
					value := strings.ToLower(text(x[field]))
					for _, code := range []string{"tos_violation", "account_on_hold", "organization_disabled", "organization disabled", "account_deactivated", "validation_required", "verify_account", "account_suspended", "user_disabled"} {
						if !messages && value == code {
							return strings.ReplaceAll(code, " ", "_")
						}
					}
					if messages {
						for _, phrase := range []struct{ text, category string }{
							{"tos_violation", "tos_violation"}, {"account_on_hold", "account_on_hold"}, {"organization_disabled", "organization_disabled"}, {"organization disabled", "organization_disabled"}, {"account_deactivated", "account_deactivated"},
							{"validation_required", "validation_required"}, {"verify your account", "verify_account"}, {"account has been suspended", "account_suspended"}, {"account_suspended", "account_suspended"}, {"user_disabled", "user_disabled"},
						} {
							if strings.Contains(value, phrase.text) {
								return phrase.category
							}
						}
					}
				}
				keys := make([]string, 0, len(x))
				for key := range x {
					keys = append(keys, key)
				}
				slices.Sort(keys)
				for _, key := range keys {
					if found := walk(x[key]); found != "" {
						return found
					}
				}
			case []any:
				for _, value := range x {
					if found := walk(value); found != "" {
						return found
					}
				}
			}
			return ""
		}
		if found := walk(v); found != "" {
			return &Signal{Category: found, Reason: strings.ToUpper(found), Terminal: true}
		}
	}
	return nil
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
