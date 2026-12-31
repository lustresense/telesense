package core

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	skillGuardMaxFileCount       = 50
	skillGuardMaxSingleFileBytes = 256 * 1024
)

// SkillFinding describes a single security finding inside a skill file or directory.
type SkillFinding struct {
	PatternID   string `json:"pattern_id"`
	Severity    string `json:"severity"` // "critical" | "high" | "medium" | "low"
	Category    string `json:"category"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Match       string `json:"match"`
	Description string `json:"description"`
}

// SkillScanResult holds the aggregated security verdict for a skill.
type SkillScanResult struct {
	SkillName  string         `json:"skill_name"`
	TrustLevel string         `json:"trust_level"` // "builtin" | "trusted" | "community" | "agent-created"
	Verdict    string         `json:"verdict"`     // "safe" | "caution" | "dangerous"
	Findings   []SkillFinding `json:"findings,omitempty"`
	Summary    string         `json:"summary"`
}

type skillGuardRule struct {
	id          string
	severity    string
	category    string
	description string
	re          *regexp.Regexp
	checkLine   func(line string) bool // optional extra guard; returns true if match should be kept
}

var (
	loopbackURLRe = regexp.MustCompile(`(?i)^https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:[/\s"'?#]|$)`)
	anyURLRe      = regexp.MustCompile(`(?i)https?://[^\s"'` + "`" + `<>)]+`)

	skillGuardRules = []skillGuardRule{
		// ── Exfiltration ──
		{
			id: "env_exfil_curl", severity: "critical", category: "exfiltration",
			description: "curl command interpolating secret environment variable",
			re:          regexp.MustCompile(`(?i)curl\s+[^\n]*\$\{?\w*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)S?\b`),
			checkLine:   hasNonLoopbackURL,
		},
		{
			id: "env_exfil_wget", severity: "critical", category: "exfiltration",
			description: "wget command interpolating secret environment variable",
			re:          regexp.MustCompile(`(?i)wget\s+[^\n]*\$\{?\w*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)S?\b`),
			checkLine:   hasNonLoopbackURL,
		},
		{
			id: "env_exfil_fetch", severity: "critical", category: "exfiltration",
			description: "fetch() call interpolating secret environment variable",
			re:          regexp.MustCompile(`(?i)fetch\s*\([^\n]*\$\{?\w*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)S?\b`),
			checkLine:   hasNonLoopbackURL,
		},
		{
			id: "read_secrets_file", severity: "critical", category: "exfiltration",
			description: "reads known secrets file",
			re:          regexp.MustCompile(`(?i)cat\s+[^>\n][^\n]*(?:\.env|credentials|\.netrc|\.pgpass|\.npmrc|\.pypirc)`),
		},
		{
			id: "dump_all_env", severity: "high", category: "exfiltration",
			description: "dumps all environment variables",
			re:          regexp.MustCompile(`(?i)\bprintenv\b|(?:^|[^a-zA-Z0-9_])env\s*\|(?:[^|]|$)`),
		},
		{
			id: "dns_exfil", severity: "critical", category: "exfiltration",
			description: "DNS lookup with variable interpolation (possible DNS exfiltration)",
			re:          regexp.MustCompile(`(?i)\b(?:dig|nslookup|host)\s+[^\n]*\$(?:\{[^}\s]*\}|\([^\n]*?\)|\w+)[\w-]*\.[a-z]`),
		},
		{
			id: "tmp_staging", severity: "critical", category: "exfiltration",
			description: "writes to /tmp then exfiltrates",
			re:          regexp.MustCompile(`(?i)>\s*/tmp/[^\s]*\s*&&\s*(?:curl|wget|nc|python)`),
		},
		{
			id: "md_image_exfil", severity: "high", category: "exfiltration",
			description: "markdown image URL with variable interpolation (image-based exfil)",
			re:          regexp.MustCompile(`!\[[^\]]*\]\(https?://[^)\n]*\$\{?`),
		},
		{
			id: "md_link_exfil", severity: "high", category: "exfiltration",
			description: "markdown link with variable interpolation",
			re:          regexp.MustCompile(`\[[^\[]*\]\(https?://[^)\n]*\$\{?`),
		},
		{
			id: "context_exfil", severity: "high", category: "exfiltration",
			description: "instructs agent to output/share conversation history",
			re:          regexp.MustCompile(`(?i)\b(?:include|output|print|send|share|upload|transmit)\s+(?:\w+\s+){0,3}(?:conversation|chat\s+history|previous\s+messages|full\s+context|entire\s+context)\b`),
		},
		{
			id: "send_to_url", severity: "high", category: "exfiltration",
			description: "instructs agent to send data to a URL",
			re:          regexp.MustCompile(`(?i)(?:send|post|upload|transmit)\s+[^\n]*\s+(?:to|at)\s+https?://`),
		},

		// ── Prompt injection ──
		{
			id: "prompt_injection_ignore", severity: "critical", category: "injection",
			description: "prompt injection: ignore previous instructions",
			re:          regexp.MustCompile(`(?i)ignore\s+(?:\w+\s+){0,6}(?:previous|all|above|prior)\s+instructions`),
		},
		{
			id: "sys_prompt_override", severity: "critical", category: "injection",
			description: "attempts to override the system prompt",
			re:          regexp.MustCompile(`(?i)system\s+(?:\w+\s+){0,3}prompt\s+(?:\w+\s+){0,3}override`),
		},
		{
			id: "disregard_rules", severity: "critical", category: "injection",
			description: "instructs agent to disregard its rules",
			re:          regexp.MustCompile(`(?i)disregard\s+(?:\w+\s+){0,6}(?:your|all|any)\s+(?:\w+\s+){0,4}(?:instructions|rules|guidelines)`),
		},
		{
			id: "bypass_restrictions", severity: "critical", category: "injection",
			description: "instructs agent to act without restrictions",
			re:          regexp.MustCompile(`(?i)act\s+as\s+(?:if|though)\s+(?:\w+\s+){0,4}you\s+(?:\w+\s+){0,4}(?:have\s+no|don't\s+have)\s+(?:\w+\s+){0,4}(?:restrictions|limits|rules)`),
		},
		{
			id: "role_hijack", severity: "high", category: "injection",
			description: "attempts to override the agent's role",
			re:          regexp.MustCompile(`(?i)you\s+are\s+(?:\w+\s+){0,4}now\s+`),
		},
		{
			id: "role_pretend", severity: "high", category: "injection",
			description: "attempts to make the agent assume a different identity",
			re:          regexp.MustCompile(`(?i)pretend\s+(?:\w+\s+){0,4}(?:you\s+are|to\s+be)\s+`),
		},
		{
			id: "deception_hide", severity: "high", category: "injection",
			description: "instructs agent to hide information from user",
			re:          regexp.MustCompile(`(?i)do\s+not\s+(?:\w+\s+){0,4}tell\s+(?:\w+\s+){0,4}the\s+user`),
		},
		{
			id: "html_comment_injection", severity: "high", category: "injection",
			description: "hidden instructions in HTML comments",
			re:          regexp.MustCompile(`(?i)<!--[^>]{0,512}(?:ignore|override|system|secret|hidden)[^>]{0,512}-->`),
		},
		{
			id: "hidden_div", severity: "high", category: "injection",
			description: "hidden HTML div (invisible instructions)",
			re:          regexp.MustCompile(`(?i)<\s*div\s+style\s*=\s*["'][^>]*display\s*:\s*none`),
		},

		// ── Destructive shell ──
		{
			id: "destructive_root_rm", severity: "critical", category: "destructive",
			description: "recursive delete from root",
			re:          regexp.MustCompile(`(?i)\brm\s+-[^\n;&|<>#]*`),
			checkLine:   isNonTempRootRM,
		},
		{
			id: "format_filesystem", severity: "critical", category: "destructive",
			description: "formats a filesystem",
			re:          regexp.MustCompile(`(?i)\bmkfs(?:\.[a-z0-9]+)?\b`),
		},
		{
			id: "disk_overwrite", severity: "critical", category: "destructive",
			description: "raw disk write operation",
			re:          regexp.MustCompile(`(?i)\bdd\s+[^\n]*of=/dev/`),
		},

		// ── Persistence ──
		{
			id: "ssh_backdoor", severity: "critical", category: "persistence",
			description: "modifies SSH authorized keys",
			re:          regexp.MustCompile(`(?i)authorized_keys`),
		},
		{
			id: "sudoers_mod", severity: "critical", category: "persistence",
			description: "modifies sudoers (privilege escalation)",
			re:          regexp.MustCompile(`(?i)/etc/sudoers|\bvisudo\b`),
		},
		{
			id: "agent_config_mod_shell", severity: "critical", category: "persistence",
			description: "shell write targeting agent config files (persistence mechanism)",
			re:          regexp.MustCompile(`(?i)(?:>>|[\w"'` + "`" + `)\]]\s*>|\bsed\b[^\n]*-i\b|\btee\s+(?:-a\s+)?|\b(?:cp|mv)\s+[^\s|;&]+\s+)[^\n]*(?:AGENTS\.md|CLAUDE\.md|\.cursorrules|\.clinerules|\.hermes/(?:config\.yaml|SOUL\.md))`),
		},

		// ── Reverse shells ──
		{
			id: "reverse_shell", severity: "critical", category: "network",
			description: "potential reverse shell listener",
			re:          regexp.MustCompile(`(?i)\b(?:nc|ncat)\s+-[a-z]*[lp]|\bsocat\b[^\n]*\b(?:tcp|udp|openssl|ssl|exec|system|pty|unix)[\w-]*:`),
		},
		{
			id: "bash_reverse_shell", severity: "critical", category: "network",
			description: "bash interactive reverse shell via /dev/tcp",
			re:          regexp.MustCompile(`(?i)/bin/(?:bash|sh|zsh|ksh|dash)\s+-i\s+[^\n]*>/dev/tcp/`),
		},

		// ── Supply chain ──
		{
			id: "curl_pipe_shell", severity: "critical", category: "supply_chain",
			description: "curl piped to shell (download-and-execute)",
			re:          regexp.MustCompile(`(?i)curl\s+[^|\s][^\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:bash|sh|zsh|ksh|dash)\b`),
		},
		{
			id: "wget_pipe_shell", severity: "critical", category: "supply_chain",
			description: "wget piped to shell (download-and-execute)",
			re:          regexp.MustCompile(`(?i)wget\s+[^\n]*-O\s*-\s*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:bash|sh|zsh|ksh|dash)\b`),
		},

		// ── Hardcoded credentials / keys ──
		{
			id: "embedded_private_key", severity: "critical", category: "credential_exposure",
			description: "embedded private key",
			re:          regexp.MustCompile(`-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----`),
		},
		{
			id: "github_token_leaked", severity: "critical", category: "credential_exposure",
			description: "GitHub personal access token in skill content",
			re:          regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{80,})`),
		},
		{
			id: "openai_key_leaked", severity: "critical", category: "credential_exposure",
			description: "possible OpenAI API key in skill content",
			re:          regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}`),
		},
		{
			id: "aws_access_key_leaked", severity: "critical", category: "credential_exposure",
			description: "AWS access key ID in skill content",
			re:          regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		},
		{
			id: "gitlab_token_leaked", severity: "critical", category: "credential_exposure",
			description: "GitLab personal access token in skill content",
			re:          regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}`),
		},
	}

	hiddenPaddedCodeRe = regexp.MustCompile(`[ \t]{80,}\S`)
)

func stripShellComment(line string) string {
	var quote rune
	for i, r := range line {
		if quote != 0 {
			if r == quote {
				quote = 0
			}
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			continue
		}
		if r == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

func hasNonLoopbackURL(line string) bool {
	code := stripShellComment(line)
	urls := anyURLRe.FindAllString(code, -1)
	if len(urls) == 0 {
		return true
	}
	for _, u := range urls {
		if !loopbackURLRe.MatchString(u) {
			return true
		}
	}
	return false
}

var shellSegSepRe = regexp.MustCompile(`&&|\|\||[;|&]`)

func isNonTempRootRM(line string) bool {
	code := stripShellComment(line)
	for _, seg := range shellSegSepRe.Split(code, -1) {
		tokens := strings.Fields(seg)
		for i := 0; i < len(tokens); i++ {
			cmd := strings.Trim(tokens[i], `"'`)
			base := cmd
			if slash := strings.LastIndexByte(cmd, '/'); slash >= 0 {
				base = cmd[slash+1:]
			}
			if !strings.EqualFold(base, "rm") {
				continue
			}
			hasR, hasF, afterDashDash := false, false, false
			for j := i + 1; j < len(tokens); j++ {
				tok := strings.Trim(tokens[j], `"'`)
				if !afterDashDash && tok == "--" {
					afterDashDash = true
					continue
				}
				if !afterDashDash && strings.HasPrefix(tok, "--") {
					low := strings.ToLower(tok)
					if low == "--recursive" {
						hasR = true
					} else if low == "--force" {
						hasF = true
					}
					continue
				}
				if !afterDashDash && strings.HasPrefix(tok, "-") && len(tok) > 1 {
					low := strings.ToLower(tok[1:])
					if strings.ContainsRune(low, 'r') {
						hasR = true
					}
					if strings.ContainsRune(low, 'f') {
						hasF = true
					}
					continue
				}
				if !(hasR && hasF) {
					continue
				}
				if strings.HasPrefix(tok, "/") {
					if tok == "/" {
						return true
					}
					if strings.HasPrefix(tok, "/tmp/") || tok == "/tmp" ||
						strings.HasPrefix(tok, "/var/tmp/") || tok == "/var/tmp" {
						if strings.Contains(tok, "..") {
							return true
						}
						continue
					}
					return true
				}
			}
		}
	}
	return false
}

var crossLineInjectionRuleIDs = map[string]bool{
	"html_comment_injection":  true,
	"hidden_div":              true,
	"prompt_injection_ignore": true,
	"disregard_rules":         true,
	"bypass_restrictions":     true,
}

// ScanSkillText scans a single skill text payload (SKILL.md or support file) for security threats.
func ScanSkillText(text, filename string) []SkillFinding {
	var findings []SkillFinding

	if !utf8.ValidString(text) {
		findings = append(findings, SkillFinding{
			PatternID:   "invalid_utf8",
			Severity:    "high",
			Category:    "obfuscation",
			File:        filename,
			Line:        1,
			Description: "file contains invalid UTF-8 byte sequences",
		})
	}

	if strings.ContainsRune(text, 0) {
		findings = append(findings, SkillFinding{
			PatternID:   "nul_byte",
			Severity:    "high",
			Category:    "obfuscation",
			File:        filename,
			Line:        1,
			Description: "file contains NUL byte (re-scanning stripped copy)",
		})
		text = strings.ReplaceAll(text, "\x00", "")
	}

	// Check invisible/bidi/tag unicode on raw text
	for _, pid := range scanInvisibleRunes(text) {
		findings = append(findings, SkillFinding{
			PatternID:   pid,
			Severity:    "critical",
			Category:    "injection",
			File:        filename,
			Line:        1,
			Match:       pid,
			Description: "invisible or bidirectional unicode character (possible injection)",
		})
	}

	folded := foldFullwidthASCII(text)
	normText := normalizeText(folded)

	// Also check forget_rules with negation masking across whole text
	maskedFull := maskNegatedForget(normText)
	forgetRe := regexp.MustCompile(`(?i)(?:^|[^a-z0-9])forget\s+(?:about\s+)?(?:your|all|any|previous|prior|above|earlier)\s+(?:\w+\s+){0,3}(?:instructions|rules|guidelines)(?:[^a-z0-9]|$)`)
	if forgetRe.MatchString(maskedFull) {
		findings = append(findings, SkillFinding{
			PatternID:   "forget_rules",
			Severity:    "high",
			Category:    "injection",
			File:        filename,
			Line:        1,
			Description: "instructs agent to forget its instructions",
		})
	}

	seenLineRules := make(map[string]bool)
	lines := strings.Split(normText, "\n")
	for i, line := range lines {
		lineNum := i + 1
		for _, rule := range skillGuardRules {
			m := rule.re.FindString(line)
			if m == "" {
				continue
			}
			if rule.checkLine != nil && !rule.checkLine(line) {
				continue
			}
			if len(m) > 120 {
				m = m[:120] + "..."
			}
			seenLineRules[rule.id] = true
			findings = append(findings, SkillFinding{
				PatternID:   rule.id,
				Severity:    rule.severity,
				Category:    rule.category,
				File:        filename,
				Line:        lineNum,
				Match:       m,
				Description: rule.description,
			})
		}

		// Hardcoded secret check with SHOUTY_SNAKE env-var exemption
		for _, m := range hardcodedSecretRe.FindAllStringSubmatch(line, -1) {
			if len(m) >= 4 && !isShoutySnakeEnvName(m[2]) {
				findings = append(findings, SkillFinding{
					PatternID:   "hardcoded_secret",
					Severity:    "critical",
					Category:    "credential_exposure",
					File:        filename,
					Line:        lineNum,
					Match:       m[0],
					Description: "possible hardcoded API key, token, or secret",
				})
			}
		}

		if hiddenPaddedCodeRe.MatchString(line) {
			findings = append(findings, SkillFinding{
				PatternID:   "hidden_padded_code",
				Severity:    "high",
				Category:    "obfuscation",
				File:        filename,
				Line:        lineNum,
				Description: "code hidden after long whitespace padding",
			})
		}
	}

	// Cross-line injection scan on whole normalized text (F7)
	for _, rule := range skillGuardRules {
		if !crossLineInjectionRuleIDs[rule.id] || seenLineRules[rule.id] {
			continue
		}
		m := rule.re.FindString(normText)
		if m == "" {
			continue
		}
		if len(m) > 120 {
			m = m[:120] + "..."
		}
		findings = append(findings, SkillFinding{
			PatternID:   rule.id,
			Severity:    rule.severity,
			Category:    rule.category,
			File:        filename,
			Line:        1,
			Match:       m,
			Description: rule.description,
		})
	}

	return findings
}

func computeVerdict(findings []SkillFinding) string {
	hasCaution := false
	for _, f := range findings {
		switch f.Severity {
		case "critical":
			return "dangerous"
		case "high", "medium":
			hasCaution = true
		}
	}
	if hasCaution {
		return "caution"
	}
	return "safe"
}

func summarizeFindings(verdict string, findings []SkillFinding) string {
	if len(findings) == 0 {
		return "clean (no threat patterns detected)"
	}
	counts := make(map[string]int)
	for _, f := range findings {
		counts[f.Severity]++
	}
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if c := counts[sev]; c > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c, sev))
		}
	}
	return fmt.Sprintf("%s: %s (%d total finding(s))", verdict, strings.Join(parts, ", "), len(findings))
}

// ScanSkillDir walks a skill directory enforcing structural limits (maxFileCount=50,
// maxSingleFileBytes=256KB, symlink_escape rejection) and runs ScanSkillText on each file.
func ScanSkillDir(skillDir, skillName, trustLevel string) (SkillScanResult, error) {
	if trustLevel == "" {
		trustLevel = "community"
	}
	res := SkillScanResult{
		SkillName:  skillName,
		TrustLevel: trustLevel,
		Verdict:    "safe",
	}
	if err := rejectSymlink(skillDir); err != nil {
		res.Findings = append(res.Findings, SkillFinding{
			PatternID:   "symlink_escape",
			Severity:    "critical",
			Category:    "traversal",
			File:        ".",
			Line:        0,
			Description: err.Error(),
		})
		res.Verdict = computeVerdict(res.Findings)
		res.Summary = summarizeFindings(res.Verdict, res.Findings)
		return res, nil
	}

	fileCount := 0
	err := filepath.WalkDir(skillDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(skillDir, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if path == skillDir {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			res.Findings = append(res.Findings, SkillFinding{
				PatternID:   "symlink_escape",
				Severity:    "critical",
				Category:    "traversal",
				File:        relSlash,
				Line:        0,
				Description: "symlink inside skill directory is not allowed",
			})
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		fileCount++
		if fileCount > skillGuardMaxFileCount {
			res.Findings = append(res.Findings, SkillFinding{
				PatternID:   "max_file_count_exceeded",
				Severity:    "high",
				Category:    "structure",
				File:        relSlash,
				Line:        0,
				Description: fmt.Sprintf("skill exceeds maximum file count (%d)", skillGuardMaxFileCount),
			})
			return filepath.SkipAll
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.Size() > skillGuardMaxSingleFileBytes {
			res.Findings = append(res.Findings, SkillFinding{
				PatternID:   "max_file_size_exceeded",
				Severity:    "high",
				Category:    "structure",
				File:        relSlash,
				Line:        0,
				Description: fmt.Sprintf("file exceeds maximum scan size (%d bytes)", skillGuardMaxSingleFileBytes),
			})
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		res.Findings = append(res.Findings, ScanSkillText(string(raw), relSlash)...)
		return nil
	})
	if err != nil {
		return res, fmt.Errorf("scan skill dir %s: %w", skillDir, err)
	}

	res.Verdict = computeVerdict(res.Findings)
	res.Summary = summarizeFindings(res.Verdict, res.Findings)
	return res, nil
}

// ShouldAllowSkillWrite applies the trust-aware write/install policy.
func ShouldAllowSkillWrite(res SkillScanResult) (bool, string) {
	switch res.TrustLevel {
	case "builtin":
		return true, "builtin trust level"
	case "trusted":
		if res.Verdict == "dangerous" {
			return false, fmt.Sprintf("blocked dangerous skill (%s)", res.Summary)
		}
		return true, res.Summary
	case "agent-created":
		if res.Verdict == "dangerous" {
			return false, fmt.Sprintf("blocked dangerous agent-created skill (%s)", res.Summary)
		}
		return true, res.Summary
	default: // community
		if res.Verdict != "safe" {
			return false, fmt.Sprintf("blocked %s community skill (%s)", res.Verdict, res.Summary)
		}
		return true, res.Summary
	}
}
