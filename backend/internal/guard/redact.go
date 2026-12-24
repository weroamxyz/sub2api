package guard

import (
	"encoding/json"
	"regexp"
	"strings"
)

var redactions = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(?:bearer\s+|sk-[a-z0-9_-]*|sk-ant-[a-z0-9_-]*|AIza)[a-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`(?i)\bya29\.[A-Za-z0-9._~+/=-]+`),
	regexp.MustCompile(`eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+`),
	regexp.MustCompile(`(?i)(?:api[_-]?key|access[_-]?token|refresh[_-]?token|authorization|cookie|password|secret)["']?\s*[:=]\s*["']?[^\s,"'}]+`),
	regexp.MustCompile(`(?i)(?:/Users/|/home/|[A-Z]:\\Users\\)[^/\\\s"']+`),
	regexp.MustCompile(`[A-Za-z0-9+/=_-]{256,}`),
}

func Redact(s string) string {
	for _, r := range redactions {
		s = r.ReplaceAllString(s, "[REDACTED]")
	}
	return s
}
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
func safeJSON(v any) any { return redactValue(v, 0) }
func redactValue(v any, depth int) any {
	if depth > 8 {
		return "[OMITTED]"
	}
	switch x := v.(type) {
	case string:
		return truncate(Redact(x), 1024)
	case map[string]any:
		out := map[string]any{}
		n := 0
		for key, value := range x {
			if n >= 32 {
				out["_truncated"] = true
				break
			}
			n++
			lower := strings.ToLower(key)
			if strings.Contains(lower, "token") || strings.Contains(lower, "secret") || strings.Contains(lower, "password") || strings.Contains(lower, "cookie") || lower == "authorization" || lower == "api_key" {
				out[key] = "[REDACTED]"
			} else {
				out[truncate(Redact(key), 100)] = redactValue(value, depth+1)
			}
		}
		return out
	case []any:
		out := []any{}
		for i, value := range x {
			if i >= 20 {
				out = append(out, "[OMITTED]")
				break
			}
			out = append(out, redactValue(value, depth+1))
		}
		return out
	case nil, bool, float64, int, int64:
		return x
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return nil
		}
		var parsed any
		if json.Unmarshal(b, &parsed) != nil {
			return nil
		}
		return redactValue(parsed, depth+1)
	}
}

func contentText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var b strings.Builder
		for _, v := range x {
			if m, ok := v.(map[string]any); ok {
				if s := text(m["text"]); s != "" {
					_, _ = b.WriteString(s)
					_ = b.WriteByte('\n')
				}
			}
		}
		return b.String()
	}
	return ""
}
