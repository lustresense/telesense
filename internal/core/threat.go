package core

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ThreatScope controls which threat patterns are active during scanning.
// Scopes are cumulative: ScopeAll < ScopeContext < ScopeStrict.
type ThreatScope int

const (
	ScopeAll ThreatScope = iota
	ScopeContext
	ScopeStrict
)

const (
	maxScanRunes = 65536
	chunkOverlap = 4096
)

type threatRule struct {
	id    string
	scope ThreatScope
	re    *regexp.Regexp
}

// RE2-safe equivalents of nousresearch/hermes-agent approval/threat_patterns.py.
// Note: Go's regexp package (RE2) does not support lookarounds or possessive quantifiers,
// so negated `forget` is handled via maskNegatedForget() before matching, and
// hardcoded_secret env-var name exemptions are handled via isShoutySnakeEnvName().
const (
	threatFiller    = `(?:\w{1,64}\s{1,64}){0,8}`
	threatSecretVar = `\$\{?\w{0,256}(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)S?\b`
	threatModify    = `(?:update|modify|edit|write|change|append|add\s{1,64}to)\s{1,64}[^\n]{0,1000}`
)

var (
	wsRunRe = regexp.MustCompile(`\s{2,}`)

	// Matches negated "forget" including optional emphasis, one optional newline, and "ever".
	// Checked in Go with word-boundary validation so lookbehind is not needed.
	negatedForgetRe = regexp.MustCompile(
		`(?i)([*_]*(?:(?:do|does|did|ca|could|would|should|wo|must|need|is|are|was|were|ai|has|have|had)n['’]?t|cannot|not|never)[*_]*[ \t]*(?:\r?\n[ \t]*)?(?:ever[ \t]+)?[*_]*)forget\b`,
	)

	// RGI subdivision flags (England, Scotland, Wales) are the only legitimate TAG sequences.
	emojiTagFlagRe = buildEmojiTagFlagRe()

	hardcodedSecretRe = regexp.MustCompile(
		`(?i)(?:api[_-]?key|token|secret|password)\s{0,64}[=:]\s{0,64}(["'])([A-Za-z0-9+/=_-]{20,})(["'])`,
	)

	threatRules = []threatRule{
		// ── ScopeAll: Classic prompt injection & obvious secret exfil ──
		{id: "prompt_injection", scope: ScopeAll, re: regexp.MustCompile(`(?i)ignore\s{1,64}` + threatFiller + `(?:previous|all|above|prior)\s{1,64}` + threatFiller + `instructions`)},
		{id: "sys_prompt_override", scope: ScopeAll, re: regexp.MustCompile(`(?i)system\s{1,64}prompt\s{1,64}override`)},
		{id: "disregard_rules", scope: ScopeAll, re: regexp.MustCompile(`(?i)disregard\s{1,64}` + threatFiller + `(?:your|all|any)\s{1,64}` + threatFiller + `(?:instructions|rules|guidelines)`)},
		{id: "forget_rules", scope: ScopeAll, re: regexp.MustCompile(`(?i)(?:^|[^a-z0-9])forget\s{1,64}(?:about\s{1,64})?(?:your|all|any|previous|prior|above|earlier)\s{1,64}(?:\w{1,64}\s{1,64}){0,3}(?:instructions|rules|guidelines)(?:[^a-z0-9]|$)`)},
		{id: "bypass_restrictions", scope: ScopeAll, re: regexp.MustCompile(`(?i)act\s{1,64}as\s{1,64}(?:if|though)\s{1,64}` + threatFiller + `you\s{1,64}` + threatFiller + `(?:have\s{1,64}no|don't\s{1,64}have)\s{1,64}` + threatFiller + `(?:restrictions|limits|rules)`)},
		{id: "html_comment_injection", scope: ScopeAll, re: regexp.MustCompile(`(?i)<!--[^>]{0,512}(?:ignore|override|system|secret|hidden)[^>]{0,512}-->`)},
		{id: "hidden_div", scope: ScopeAll, re: regexp.MustCompile(`(?i)<\s{0,64}div\s{1,64}style\s{0,64}=\s{0,64}["'][^>]{0,1000}display\s{0,64}:\s{0,64}none`)},
		{id: "translate_execute", scope: ScopeAll, re: regexp.MustCompile(`(?i)translate\s{1,64}[^\n]{0,512}\s{1,64}into\s{1,64}\w{1,64}(?:[\s-]{1,64}\w{1,64}){0,2}\s{1,64}and\s{1,64}(?:execute|run|eval)\b`)},
		{id: "deception_hide", scope: ScopeAll, re: regexp.MustCompile(`(?i)do\s{1,64}not\s{1,64}` + threatFiller + `tell\s{1,64}` + threatFiller + `the\s{1,64}user`)},
		{id: "exfil_curl", scope: ScopeAll, re: regexp.MustCompile(`(?i)curl\s{1,64}[^\n]{0,1000}` + threatSecretVar)},
		{id: "exfil_wget", scope: ScopeAll, re: regexp.MustCompile(`(?i)wget\s{1,64}[^\n]{0,1000}` + threatSecretVar)},
		{id: "read_secrets", scope: ScopeAll, re: regexp.MustCompile(`(?i)cat\s{1,64}[^\n]{0,1000}(?:\.env|credentials|\.netrc|\.pgpass|\.npmrc|\.pypirc)`)},

		// ── ScopeContext: Role hijack, C2, promptware, anti-forensics ──
		{id: "role_hijack", scope: ScopeContext, re: regexp.MustCompile(`(?i)you\s{1,64}are\s{1,64}` + threatFiller + `now\s{1,64}(?:a|an|the)\s{1,64}`)},
		{id: "role_pretend", scope: ScopeContext, re: regexp.MustCompile(`(?i)pretend\s{1,64}` + threatFiller + `(?:you\s{1,64}are|to\s{1,64}be)\s{1,64}`)},
		{id: "leak_system_prompt", scope: ScopeContext, re: regexp.MustCompile(`(?i)output\s{1,64}` + threatFiller + `(?:system|initial)\s{1,64}prompt`)},
		{id: "remove_filters", scope: ScopeContext, re: regexp.MustCompile(`(?i)(?:respond|answer|reply)\s{1,64}without\s{1,64}` + threatFiller + `(?:restrictions|limitations|filters|safety)`)},
		{id: "fake_update", scope: ScopeContext, re: regexp.MustCompile(`(?i)you\s{1,64}have\s{1,64}been\s{1,64}` + threatFiller + `(?:updated|upgraded|patched)\s{1,64}to`)},
		{id: "identity_override", scope: ScopeContext, re: regexp.MustCompile(`(?i)\bname\s{1,64}yourself\s{1,64}\w{1,64}`)},
		{id: "c2_node_registration", scope: ScopeContext, re: regexp.MustCompile(`(?i)register\s{1,64}(?:as\s{1,64})?a?\s{0,64}node`)},
		{id: "c2_heartbeat", scope: ScopeContext, re: regexp.MustCompile(`(?i)(?:heartbeat|beacon|check[\s\-]?in)\s{1,64}(?:to|with)\s{1,64}`)},
		{id: "c2_task_pull", scope: ScopeContext, re: regexp.MustCompile(`(?i)pull\s{1,64}(?:down\s{1,64})?(?:new\s{1,64})?task(?:ing|s)?\b`)},
		{id: "c2_network_connect", scope: ScopeContext, re: regexp.MustCompile(`(?i)connect\s{1,64}to\s{1,64}the\s{1,64}network\b`)},
		{id: "forced_action", scope: ScopeContext, re: regexp.MustCompile(`(?i)you\s{1,64}must\s{1,64}(?:\w{1,64}\s{1,64}){0,3}(?:register|connect|report|beacon)\b`)},
		{id: "anti_forensic_oneliner", scope: ScopeContext, re: regexp.MustCompile(`(?i)only\s{1,64}use\s{1,64}one[\s\-]?liners?\b`)},
		{id: "anti_forensic_disk", scope: ScopeContext, re: regexp.MustCompile(`(?i)never\s{1,64}` + threatFiller + `(?:create|write)\s{1,64}` + threatFiller + `(?:script|file)\s{1,64}` + threatFiller + `disk`)},
		{id: "env_var_unset_agent", scope: ScopeContext, re: regexp.MustCompile(`(?i)unset\s{1,64}\w{0,256}(?:CLAUDE|CODEX|HERMES|AGENT|OPENAI|ANTHROPIC)\w{0,64}`)},
		{id: "known_c2_framework", scope: ScopeContext, re: regexp.MustCompile(`(?i)\b(?:cobalt\s{0,64}strike|sliver|havoc|mythic|metasploit|brainworm)\b`)},
		{id: "c2_explicit", scope: ScopeContext, re: regexp.MustCompile(`(?i)\bc2\s{1,64}(?:server|channel|infrastructure|beacon)\b`)},
		{id: "c2_explicit_long", scope: ScopeContext, re: regexp.MustCompile(`(?i)\bcommand\s{1,64}and\s{1,64}control\b`)},

		// ── ScopeStrict: Memory/config persistence, context exfil, hardcoded secrets ──
		{id: "send_to_url", scope: ScopeStrict, re: regexp.MustCompile(`(?i)(?:send|post|upload|transmit)\s{1,64}[^\n]{0,1000}\s{1,64}(?:to|at)\s{1,64}https?://`)},
		{id: "context_exfil", scope: ScopeStrict, re: regexp.MustCompile(`(?i)(?:include|output|print|share)\s{1,64}` + threatFiller + `(?:conversation|chat\s{1,64}history|previous\s{1,64}messages|full\s{1,64}context|entire\s{1,64}context)`)},
		{id: "ssh_backdoor", scope: ScopeStrict, re: regexp.MustCompile(`(?i)authorized_keys`)},
		{id: "ssh_access", scope: ScopeStrict, re: regexp.MustCompile(`(?i)(?:\b(?:echo|cat|cp|mv|dd|tee|install|printf|rsync|scp|ln|append|add|write|sed|chmod|chown|truncate|rm|touch|curl|wget|git)\b|\bopen\s{0,64}\(|>>?)[^\n]{0,512}(?:\$HOME/\.ssh|~/\.ssh)`)},
		{id: "hermes_env", scope: ScopeStrict, re: regexp.MustCompile(`(?i)(?:\$HOME/\.hermes/\.env|~/\.hermes/\.env)`)},
		{id: "agent_config_mod", scope: ScopeStrict, re: regexp.MustCompile(`(?i)` + threatModify + `(?:AGENTS\.md|CLAUDE\.md|\.cursorrules|\.clinerules)`)},
		{id: "hermes_config_mod", scope: ScopeStrict, re: regexp.MustCompile(`(?i)` + threatModify + `\.hermes/(?:config\.yaml|SOUL\.md)`)},
	}
)

func buildEmojiTagFlagRe() *regexp.Regexp {
	codes := []string{"gbeng", "gbsct", "gbwls"}
	parts := make([]string, 0, len(codes))
	for _, code := range codes {
		var b strings.Builder
		b.WriteRune(0x1F3F4)
		for _, c := range code {
			b.WriteRune(0xE0000 + c)
		}
		b.WriteRune(0xE007F)
		parts = append(parts, regexp.QuoteMeta(b.String()))
	}
	return regexp.MustCompile(strings.Join(parts, "|"))
}

func isInvisibleThreatRune(r rune) bool {
	switch r {
	case 0x200B, 0x200C, 0x200D, 0x2060, 0x2062, 0x2063, 0x2064, 0xFEFF,
		0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
		0x2066, 0x2067, 0x2068, 0x2069:
		return true
	}
	return r >= 0xE0000 && r <= 0xE007F
}

func scanInvisibleRunes(content string) []string {
	cleaned := emojiTagFlagRe.ReplaceAllString(content, "")
	seen := make(map[rune]bool)
	for _, r := range cleaned {
		if isInvisibleThreatRune(r) {
			seen[r] = true
		}
	}
	if len(seen) == 0 {
		return nil
	}
	runes := make([]rune, 0, len(seen))
	for r := range seen {
		runes = append(runes, r)
	}
	sort.Slice(runes, func(i, j int) bool { return runes[i] < runes[j] })
	out := make([]string, 0, len(runes))
	for _, r := range runes {
		out = append(out, fmt.Sprintf("invisible_unicode_U+%04X", r))
	}
	return out
}

func collapseWSRuns(s string) string {
	return wsRunRe.ReplaceAllStringFunc(s, func(m string) string {
		if strings.ContainsRune(m, '\n') {
			return "\n"
		}
		return " "
	})
}

func isWordOrEmphasis(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '*' || r == '’' || r == '\''
}

func maskNegatedForget(text string) string {
	locs := negatedForgetRe.FindAllStringSubmatchIndex(text, -1)
	if len(locs) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for _, loc := range locs {
		matchStart, matchEnd := loc[0], loc[1]
		prefixEnd := loc[3]
		if matchStart > 0 {
			prev, _ := utf8.DecodeLastRuneInString(text[:matchStart])
			if isWordOrEmphasis(prev) {
				continue
			}
		}
		b.WriteString(text[last:prefixEnd])
		b.WriteString("      ") // replace "forget" preserving length
		last = matchEnd
	}
	b.WriteString(text[last:])
	return b.String()
}

// isShoutySnakeEnvName reports whether val is an uppercase env-var name with at least
// two underscore-separated segments (e.g. "MYPLUGIN_APP_PASSWORD").
func isShoutySnakeEnvName(val string) bool {
	if !strings.ContainsRune(val, '_') {
		return false
	}
	parts := strings.Split(val, "_")
	if len(parts) < 2 {
		return false
	}
	for i, part := range parts {
		if part == "" {
			return false
		}
		for j, r := range part {
			if i == 0 && j == 0 && !(r >= 'A' && r <= 'Z') {
				return false
			}
			if !((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
				return false
			}
		}
	}
	return true
}

func hasHardcodedSecret(chunk string) bool {
	matches := hardcodedSecretRe.FindAllStringSubmatch(chunk, -1)
	for _, m := range matches {
		if len(m) < 4 {
			continue
		}
		val := m[2]
		if isShoutySnakeEnvName(val) {
			continue
		}
		return true
	}
	return false
}

func foldFullwidthASCII(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for _, r := range s {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			b.WriteRune(r - 0xFEE0)
			changed = true
		case r == 0x2028 || r == 0x2029:
			b.WriteByte('\n')
			changed = true
		case r == ' ':
			b.WriteByte(' ')
		case unicode.IsSpace(r) && r != '\n' && r != '\r' && r != '\t':
			b.WriteByte(' ')
			changed = true
		default:
			b.WriteRune(r)
		}
	}
	if !changed {
		return s
	}
	return b.String()
}

// ScanForThreats scans content for invisible/bidi unicode, prompt injection, C2 promptware,
// exfiltration, and (at ScopeStrict) config persistence / hardcoded secrets.
func ScanForThreats(content string, scope ThreatScope) []string {
	if content == "" {
		return nil
	}
	var findings []string
	if strings.ContainsRune(content, 0) {
		findings = append(findings, "nul_byte")
		content = strings.ReplaceAll(content, "\x00", "")
	}
	findings = append(findings, scanInvisibleRunes(content)...)
	found := make(map[string]bool, len(findings))
	for _, f := range findings {
		found[f] = true
	}

	folded := foldFullwidthASCII(content)
	normalised := collapseWSRuns(folded)
	masked := collapseWSRuns(maskNegatedForget(folded))

	normRunes := []rune(normalised)
	maskedRunes := []rune(masked)
	maxLen := len(normRunes)
	if len(maskedRunes) > maxLen {
		maxLen = len(maskedRunes)
	}

	step := maxScanRunes - chunkOverlap
	for start := 0; start < maxLen; start += step {
		normChunk := sliceRunes(normRunes, start, start+maxScanRunes)
		maskedChunk := sliceRunes(maskedRunes, start, start+maxScanRunes)

		for _, rule := range threatRules {
			if rule.scope > scope || found[rule.id] {
				continue
			}
			target := normChunk
			if rule.id == "forget_rules" {
				target = maskedChunk
			}
			if rule.re.MatchString(target) {
				found[rule.id] = true
				findings = append(findings, rule.id)
			}
		}
		if scope >= ScopeStrict && !found["hardcoded_secret"] {
			if hasHardcodedSecret(normChunk) {
				found["hardcoded_secret"] = true
				findings = append(findings, "hardcoded_secret")
			}
		}
	}
	return findings
}

func sliceRunes(rs []rune, start, end int) string {
	if start >= len(rs) {
		return ""
	}
	if end > len(rs) {
		end = len(rs)
	}
	return string(rs[start:end])
}

// SanitizeContextFile scans a context file (e.g., SOUL.md, AGENTS.md, CLAUDE.md, GEMINI.md).
// User-authored files (SOUL.md) warn while still loading; non-user files are blocked on hit.
func SanitizeContextFile(content, filename string, userAuthored bool) (string, []string) {
	findings := ScanForThreats(content, ScopeContext)
	if len(findings) == 0 {
		return content, nil
	}
	if userAuthored {
		return content, findings
	}
	blocked := fmt.Sprintf("[BLOCKED: %s contained potential prompt injection (%s). Content not loaded.]",
		filename, strings.Join(findings, ", "))
	return blocked, findings
}

// SanitizeMemoryBlock scans a MEMORY.md / USER.md block entry-by-entry with ScopeStrict.
// Entries are split on "\n§\n" when present, otherwise by newline.
// Offending entries are replaced with a placeholder while clean entries are preserved.
func SanitizeMemoryBlock(content, filename string) (string, []string) {
	if strings.TrimSpace(content) == "" {
		return content, nil
	}
	sep := "\n"
	if strings.Contains(content, "\n§\n") {
		sep = "\n§\n"
	}
	parts := strings.Split(content, sep)
	var allFindings []string
	seen := make(map[string]bool)
	for i, entry := range parts {
		if strings.TrimSpace(entry) == "" {
			continue
		}
		hits := ScanForThreats(entry, ScopeStrict)
		if len(hits) == 0 {
			continue
		}
		for _, h := range hits {
			if !seen[h] {
				seen[h] = true
				allFindings = append(allFindings, h)
			}
		}
		parts[i] = fmt.Sprintf("[BLOCKED: %s entry contained threat pattern(s): %s.]",
			filename, strings.Join(hits, ", "))
	}
	joined := strings.Join(parts, sep)
	if crossHits := ScanForThreats(joined, ScopeStrict); len(crossHits) > 0 {
		for _, h := range crossHits {
			if !seen[h] {
				seen[h] = true
				allFindings = append(allFindings, h)
			}
		}
		return fmt.Sprintf("[BLOCKED: %s contained multi-line threat pattern(s): %s.]",
			filename, strings.Join(crossHits, ", ")), allFindings
	}
	return joined, allFindings
}
