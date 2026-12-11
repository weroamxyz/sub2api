package antigravity

// Policy and prompt-injection instructions must reach the upstream unchanged.
// A policy refusal is an observable event, never a reason to rewrite the prompt.
func neutralizeUpstreamBlockedPolicy(text string) string { return text }
