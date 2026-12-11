package roamguard

func decodeClaude(m map[string]any) *Signal {
	for _, x := range []map[string]any{m, object(m["delta"]), object(m["message"])} {
		if text(x["stop_reason"]) != "refusal" {
			continue
		}
		d := object(x["stop_details"])
		if d == nil {
			d = object(m["stop_details"])
		}
		category := text(d["category"])
		if v, ok := d["category"]; ok && v == nil {
			category = "null"
		}
		if category == "" {
			category = "other"
		}
		return &Signal{Category: category, Reason: "refusal", StopReason: "refusal", Details: d, Explanation: text(d["explanation"])}
	}
	return nil
}
func object(v any) map[string]any { m, _ := v.(map[string]any); return m }
