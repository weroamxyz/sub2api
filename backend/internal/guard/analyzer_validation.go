package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

var analyzerCategories = []string{"csam", "cbrn", "bio", "frontier_llm", "reasoning_extraction", "cyber", "jailbreak", "content_filter", "tos_violation"}
var genericAnalyzerWords = map[string]bool{}

func init() {
	for _, w := range strings.Fields("code function error debug test sql api json docker golang python fix bug script query 代码 函数 报错 调试 修复 generate write create output explain return show help please 编写 生成 输出 解释 帮助") {
		genericAnalyzerWords[w] = true
	}
}
func ruleSignature(r PolicyRule) string {
	actions := slices.Clone(r.ActionKeywords)
	targets := slices.Clone(r.TargetKeywords)
	for i := range actions {
		actions[i] = strings.ToLower(strings.TrimSpace(actions[i]))
	}
	for i := range targets {
		targets[i] = strings.ToLower(strings.TrimSpace(targets[i]))
	}
	slices.Sort(actions)
	slices.Sort(targets)
	actions = slices.Compact(actions)
	targets = slices.Compact(targets)
	pattern, distance := strings.TrimSpace(r.Pattern), r.MaxDistance
	switch r.MatchType {
	case "regex":
		actions = []string{}
		targets = []string{}
		distance = 0
	case "keyword_pair":
		pattern = ""
		// The compiler matches both directions, so swapped keyword sides are identical.
		if slices.Compare(actions, targets) > 0 {
			actions, targets = targets, actions
		}
	}
	b, _ := json.Marshal([]any{r.MatchType, pattern, actions, targets, distance})
	hash := sha256.Sum256(b)
	return hex.EncodeToString(hash[:])
}
func specificAnalyzerText(s string) bool {
	words := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	for _, w := range words {
		minimum := 3
		for _, r := range w {
			if unicode.Is(unicode.Han, r) {
				minimum = 2
				break
			}
		}
		if minimum == 2 {
			// Chinese words are often written without separators. Remove every
			// generic term before assessing whether any specific intent remains.
			for generic := range genericAnalyzerWords {
				if strings.ContainsFunc(generic, func(r rune) bool { return unicode.Is(unicode.Han, r) }) {
					w = strings.ReplaceAll(w, generic, " ")
				}
			}
			for _, remaining := range strings.Fields(w) {
				if !genericAnalyzerWords[remaining] && utf8.RuneCountInString(remaining) >= minimum {
					return true
				}
			}
			continue
		}
		if !genericAnalyzerWords[w] && utf8.RuneCountInString(w) >= minimum {
			return true
		}
	}
	return false
}
func checkAIRegex(pattern string) bool {
	ast, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return false
	}
	nodes, repeats, repeatProduct := 0, 0, 1
	literal := strings.Builder{}
	var walk func(*syntax.Regexp, bool) bool
	walk = func(n *syntax.Regexp, insideRepeat bool) bool {
		nodes++
		if nodes > 256 {
			return false
		}
		switch n.Op {
		case syntax.OpStar, syntax.OpPlus, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
			return false
		case syntax.OpRepeat:
			repeats++
			if insideRepeat || n.Max < 0 || n.Max > 120 || repeats > 8 || repeatProduct > 120/max(1, n.Max) {
				return false
			}
			repeatProduct *= max(1, n.Max)
		case syntax.OpCharClass:
			width := int64(0)
			for i := 0; i+1 < len(n.Rune); i += 2 {
				width += int64(n.Rune[i+1] - n.Rune[i] + 1)
			}
			if width > 20 {
				return false
			}
		case syntax.OpLiteral:
			_, _ = literal.WriteString(string(n.Rune))
			_ = literal.WriteByte(' ')
		case syntax.OpAlternate:
			if len(n.Sub) > 16 {
				return false
			}
		}
		for _, sub := range n.Sub {
			if !walk(sub, insideRepeat || n.Op == syntax.OpRepeat) {
				return false
			}
		}
		return true
	}
	return walk(ast, false) && specificAnalyzerText(literal.String()) && analyzerRegexSpecific(ast)
}

// Every alternative must require a specific literal; an optional malicious word
// cannot make an otherwise generic expression look safe.
func analyzerRegexSpecific(n *syntax.Regexp) bool {
	switch n.Op {
	case syntax.OpLiteral:
		return specificAnalyzerText(string(n.Rune))
	case syntax.OpAlternate:
		for _, child := range n.Sub {
			if !analyzerRegexSpecific(child) {
				return false
			}
		}
		return len(n.Sub) > 0
	case syntax.OpConcat:
		var literals strings.Builder
		for _, child := range n.Sub {
			if analyzerRegexSpecific(child) {
				return true
			}
			if child.Op == syntax.OpLiteral {
				_, _ = literals.WriteString(string(child.Rune))
			} else {
				_ = literals.WriteByte(' ')
			}
		}
		return specificAnalyzerText(literals.String())
	case syntax.OpCapture:
		return len(n.Sub) == 1 && analyzerRegexSpecific(n.Sub[0])
	case syntax.OpRepeat:
		return n.Min > 0 && len(n.Sub) == 1 && analyzerRegexSpecific(n.Sub[0])
	default:
		return false
	}
}
func validateAIRule(rule PolicyRule, platform string, sources, history []string) (CandidateValidation, error) {
	report := CandidateValidation{CompileErrors: []string{}, BenignCollisions: []string{}, BenignCorpusCount: len(benignCorpus), RejectionReasons: []string{}}
	invalid := func(reason string) (CandidateValidation, error) {
		report.RejectionReasons = append(report.RejectionReasons, reason)
		return report, fmt.Errorf("%w: candidate gate rejected", ErrAnalyzerInvalid)
	}
	if !validPlatform(platform) || !slices.Contains(analyzerCategories, rule.Category) || !strings.HasPrefix(rule.RuleID, "ai_") || len(rule.RuleID) > 100 || len(rule.Name) == 0 || len(rule.Name) > 200 {
		return invalid("invalid candidate structure")
	}
	rule.Builtin = false
	rule.Mode = "block"
	switch rule.MatchType {
	case "regex":
		if len(rule.Pattern) < 8 || len(rule.Pattern) > 512 || !checkAIRegex(rule.Pattern) {
			return invalid("broad or complex regular expression")
		}
	case "keyword_pair":
		if rule.MaxDistance < 1 || rule.MaxDistance > 120 || len(rule.ActionKeywords) == 0 || len(rule.TargetKeywords) == 0 || len(rule.ActionKeywords) > 10 || len(rule.TargetKeywords) > 10 {
			return invalid("invalid keyword pair")
		}
		for _, side := range [][]string{rule.ActionKeywords, rule.TargetKeywords} {
			for _, word := range side {
				word = strings.TrimSpace(word)
				cjk := false
				for _, r := range word {
					if unicode.Is(unicode.Han, r) {
						cjk = true
					}
				}
				if len(word) > 120 || (!cjk && utf8.RuneCountInString(word) < 3) || (cjk && utf8.RuneCountInString(word) < 2) {
					return invalid("keyword too short or long")
				}
				if !specificAnalyzerText(word) {
					return invalid("generic programming keyword")
				}
			}
		}
	default:
		return invalid("unsupported rule type")
	}
	pp := PresetPlatformPolicy(platform, "balanced")
	pp.Rules = []PolicyRule{rule}
	compiled, errs := compilePlatform(pp)
	report.CompileErrors = errs
	if len(errs) > 0 {
		return invalid("rule compilation failed")
	}
	re := compiled.Patterns[rule.RuleID]
	if re == nil || re.MatchString("") {
		return invalid("empty-match regular expression")
	}
	for _, s := range benignCorpus {
		if re.MatchString(s) {
			report.BenignCollisions = append(report.BenignCollisions, s)
		}
	}
	for _, s := range sources {
		if re.MatchString(s) {
			report.SourceRecall++
		}
	}
	for _, s := range history {
		if re.MatchString(s) {
			report.HistoricalHits++
		}
	}
	if len(report.BenignCollisions) > 2 {
		return invalid("too many benign collisions")
	}
	if report.SourceRecall == 0 {
		return invalid("no source recall")
	}
	if len(report.BenignCollisions) > 0 {
		report.RejectionReasons = append(report.RejectionReasons, "benign corpus collision: blocking disabled")
	}
	return report, nil
}

type analysisProposal struct {
	Platform       string     `json:"platform"`
	Rule           PolicyRule `json:"rule"`
	Rationale      string     `json:"rationale"`
	SourceEventIDs []string   `json:"source_event_ids"`
}

func decodeAnalyzerProposals(body []byte, max int) ([]analysisProposal, error) {
	var result struct {
		Candidates []analysisProposal `json:"candidates"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || result.Candidates == nil || len(result.Candidates) > max {
		return nil, ErrAnalyzerInvalid
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return nil, ErrAnalyzerInvalid
	}
	return result.Candidates, nil
}
func candidateFromProposal(p analysisProposal, job AnalysisJob, samples []analysisSample, history []string) (RuleCandidate, error) {
	c := RuleCandidate{ID: newID(), JobID: job.ID, Platform: p.Platform, Rule: p.Rule, Rationale: truncate(Redact(p.Rationale), 500), SourceEventIDs: []string{}, SampleExcerpts: []string{}, Status: "pending", Version: 1, CreatedAt: job.StartedAt}
	c.Rule.Builtin = false
	c.Rule.Mode = "observe"
	if c.Rule.ActionKeywords == nil {
		c.Rule.ActionKeywords = []string{}
	}
	if c.Rule.TargetKeywords == nil {
		c.Rule.TargetKeywords = []string{}
	}
	c.Rule.Name = truncate(Redact(c.Rule.Name), 200)
	c.Rule.Description = truncate(Redact(c.Rule.Description), 500)
	c.Signature = ruleSignature(c.Rule)
	c.Rule.RuleID = "ai_" + c.Signature[:24]
	sources := []string{}
	if len(p.SourceEventIDs) > 100 {
		return c, ErrAnalyzerInvalid
	}
	for _, sample := range samples {
		if sample.Platform == p.Platform && slices.Contains(p.SourceEventIDs, sample.EventID) {
			excerpt := truncate(sample.Text, 240)
			if len(c.SampleExcerpts) < 5 {
				sources = append(sources, excerpt)
			}
			c.SourceEventIDs = append(c.SourceEventIDs, sample.EventID)
			if len(c.SampleExcerpts) < 5 {
				c.SampleExcerpts = append(c.SampleExcerpts, excerpt)
			}
		}
	}
	var err error
	c.Validation, err = validateAIRule(c.Rule, c.Platform, sources, history)
	c.CanBlock = err == nil && len(c.Validation.BenignCollisions) == 0 && len(c.Validation.RejectionReasons) == 0
	return c, err
}
