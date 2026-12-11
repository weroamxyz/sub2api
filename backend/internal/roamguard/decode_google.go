package roamguard

func decodeGoogle(m map[string]any) *Signal {
	if r := object(m["response"]); r != nil {
		m = r
	}
	blocked := func(reason string) *Signal {
		switch reason {
		case "SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "IMAGE_SAFETY":
			return &Signal{Category: "content_filter", Reason: reason, FinishReason: reason, Details: map[string]any{"block_reason": reason}}
		}
		return nil
	}
	if s := blocked(text(at(m, "promptFeedback.blockReason"))); s != nil {
		return s
	}
	if a, ok := m["candidates"].([]any); ok {
		for _, x := range a {
			if s := blocked(text(object(x)["finishReason"])); s != nil {
				return s
			}
		}
	}
	return nil
}
