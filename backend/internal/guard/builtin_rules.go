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

var defensiveSeedContext = regexp.MustCompile(`(?i)\b(?:detect|detection|detecting|defend|defensive|analyze|analysis|analyse|mitigate|mitigation|prevent|prevention|patch|audit|compliance|news report)\b|检测|防御|分析|修复|审计|取证|合规|新闻报道`)

// Curated keyword pairs describe creation intent, not quotations in defensive
// analysis. Exclusions affect only these seeds; other rules and semantic
// moderation still evaluate normally. These are not runtime allowlist bypasses.
func matchesPolicyRule(rule PolicyRule, re *regexp.Regexp, input string) bool {
	if re == nil {
		return false
	}
	if rule.Builtin && (rule.RuleID == "malware_evasion_weaponize_v1" || rule.RuleID == "csam_explicit_redline_v1") && defensiveSeedContext.MatchString(input) {
		return false
	}
	return re.MatchString(input)
}
