package guard

import (
	_ "embed"
	"encoding/json"
	"regexp"
)

//go:embed testdata/builtin_rules.json
var builtinRulesJSON []byte

// These curated rules deliberately cover only explicit, narrow intent. They do
// not replace semantic moderation and are regression-tested even in block mode.
func builtinRules(platform, preset string) []PolicyRule {
	var rules []PolicyRule
	if err := json.Unmarshal(builtinRulesJSON, &rules); err != nil {
		panic(err)
	}
	if platform == "anthropic" && preset != "lenient" {
		rules[0].Mode = "block"
	}
	return rules
}

// Upgrade only absent IDs on read. Persisted switches, modes, custom rules and
// thresholds remain authoritative; no hidden write or policy-version bump.
func normalizePolicy(p Policy) Policy {
	for platform, pp := range p.Platforms {
		if pp == nil {
			continue
		}
		ids := map[string]bool{}
		for _, rule := range pp.Rules {
			ids[rule.RuleID] = true
		}
		for _, rule := range builtinRules(platform, pp.Preset) {
			if !ids[rule.RuleID] {
				pp.Rules = append(pp.Rules, rule)
			}
		}
	}
	p.BenignCorpusCount = len(benignCorpus)
	return p
}

// Every rule is evaluated identically; intent boundaries live in the rule itself.
func matchesPolicyRule(_ PolicyRule, re *regexp.Regexp, input string) bool {
	return re != nil && re.MatchString(input)
}
