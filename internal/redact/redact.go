package redact

import (
	"regexp"
	"sort"
	"strings"
	"sync"
)

type patternRule struct {
	name        string
	re          *regexp.Regexp
	replacement string
	replaceFunc func(string) string
}

var (
	reURLCreds          = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@`)
	reTelegramBotURL    = regexp.MustCompile(`/bot\d{6,}:[A-Za-z0-9_-]{20,}`)
	reTelegramBotURLEnc = regexp.MustCompile(`(?i)/bot\d{6,}%3A[A-Za-z0-9_-]{20,}`)
	rePEMBlock          = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

var nonSecretBearerWords = map[string]struct{}{
	"of": {}, "the": {}, "a": {}, "an": {}, "to": {}, "in": {}, "is": {},
	"was": {}, "for": {}, "and": {}, "or": {}, "with": {}, "this": {},
	"that": {}, "bond": {}, "bonds": {}, "share": {}, "shares": {},
	"note": {}, "notes": {},
}

var defaultRules = []patternRule{
	{
		name:        "pem_private_key",
		re:          rePEMBlock,
		replacement: "[REDACTED_PEM_KEY]",
	},
	{
		name: "telegram_bot_url",
		re:   regexp.MustCompile(`(/bot)(\d{6,}:[A-Za-z0-9_-]{20,})(/)`),
		replaceFunc: func(_ string) string {
			return "/bot[REDACTED_TOKEN]/"
		},
	},
	{
		name: "telegram_bot_url_encoded",
		re:   regexp.MustCompile(`(?i)(/bot)(\d{6,}%3A[A-Za-z0-9_-]{20,})(/)`),
		replaceFunc: func(_ string) string {
			return "/bot[REDACTED_TOKEN]/"
		},
	},
	{
		name:        "telegram_bot_url_bare",
		re:          reTelegramBotURL,
		replacement: "/bot[REDACTED_TOKEN]",
	},
	{
		name:        "telegram_bot_url_encoded_bare",
		re:          reTelegramBotURLEnc,
		replacement: "/bot[REDACTED_TOKEN]",
	},
	{
		name:        "telegram_bot_token",
		re:          regexp.MustCompile(`\b\d{6,}:[A-Za-z0-9_-]{20,}\b`),
		replacement: "[REDACTED_TELEGRAM_TOKEN]",
	},
	{
		name: "auth_bearer",
		re:   regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+)[^\s"',;&\r\n]+`),
		replaceFunc: func(m string) string {
			idx := strings.LastIndexAny(m, " \t")
			if idx >= 0 {
				return m[:idx+1] + "[REDACTED_BEARER]"
			}
			return "Authorization: Bearer [REDACTED_BEARER]"
		},
	},
	{
		name: "quoted_bearer",
		re:   regexp.MustCompile(`(?i)\b(bearer\s+)([^\s"',;&\r\n]+)`),
		replaceFunc: func(m string) string {
			idx := strings.LastIndexAny(m, " \t")
			if idx >= 0 {
				val := m[idx+1:]
				if strings.HasPrefix(val, "[REDACTED") {
					return m
				}
				if _, skip := nonSecretBearerWords[strings.ToLower(val)]; skip {
					return m
				}
				return m[:idx+1] + "[REDACTED]"
			}
			return "Bearer [REDACTED]"
		},
	},
	{
		name: "url_creds",
		re:   reURLCreds,
		replaceFunc: func(m string) string {
			return reURLCreds.ReplaceAllString(m, "${1}[REDACTED]@")
		},
	},
	{
		name:        "jwt_token",
		re:          regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b`),
		replacement: "[REDACTED_JWT]",
	},
	{
		name:        "notion_token",
		re:          regexp.MustCompile(`\b(?:ntn_|secret_)[A-Za-z0-9_-]{12,}\b`),
		replacement: "[REDACTED_NOTION_TOKEN]",
	},
	{
		name:        "sk_api_key",
		re:          regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`),
		replacement: "[REDACTED_API_KEY]",
	},
	{
		name:        "stripe_key",
		re:          regexp.MustCompile(`\b(?:rk_live_|whsec_)[A-Za-z0-9_]{16,}\b`),
		replacement: "[REDACTED_STRIPE_KEY]",
	},
	{
		name:        "google_api_key",
		re:          regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{30,}\b`),
		replacement: "[REDACTED_API_KEY]",
	},
	{
		name:        "google_oauth_token",
		re:          regexp.MustCompile(`\bya29\.[0-9A-Za-z_.-]{10,}\b`),
		replacement: "[REDACTED_OAUTH_TOKEN]",
	},
	{
		name:        "aws_access_key",
		re:          regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{12,}\b`),
		replacement: "[REDACTED_AWS_KEY]",
	},
	{
		name:        "github_token",
		re:          regexp.MustCompile(`\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{16,}\b`),
		replacement: "[REDACTED_GITHUB_TOKEN]",
	},
	{
		name:        "gitlab_token",
		re:          regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{16,}\b`),
		replacement: "[REDACTED_GITLAB_TOKEN]",
	},
	{
		name:        "slack_token",
		re:          regexp.MustCompile(`\b(?:xox[bpars]-|xapp-)[0-9A-Za-z-]{16,}\b`),
		replacement: "[REDACTED_SLACK_TOKEN]",
	},
	{
		name:        "npm_token",
		re:          regexp.MustCompile(`\bnpm_[A-Za-z0-9]{16,}\b`),
		replacement: "[REDACTED_NPM_TOKEN]",
	},
	{
		name:        "pypi_token",
		re:          regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{16,}\b`),
		replacement: "[REDACTED_PYPI_TOKEN]",
	},
	{
		name:        "hf_token",
		re:          regexp.MustCompile(`\bhf_[A-Za-z0-9]{16,}\b`),
		replacement: "[REDACTED_HF_TOKEN]",
	},
	{
		name: "generic_kv_secret",
		re:   regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:token|secret|password|api_key|apikey|authorization)["']?\s*[=:]\s*["']?)([^\s"',;&}\r\n]+)`),
		replaceFunc: func(m string) string {
			sepIdx := strings.IndexAny(m, "=:")
			if sepIdx < 0 {
				return m
			}
			keyPart := strings.ToLower(strings.Trim(m[:sepIdx], " \t\"'"))
			if strings.HasSuffix(keyPart, "_tokens") || keyPart == "tokens" {
				return m
			}
			prefix := m[:sepIdx+1]
			rest := m[sepIdx+1:]
			leadLen := 0
			for leadLen < len(rest) && (rest[leadLen] == ' ' || rest[leadLen] == '\t' || rest[leadLen] == '"' || rest[leadLen] == '\'') {
				leadLen++
			}
			val := rest[leadLen:]
			if strings.HasPrefix(val, "[REDACTED") {
				return m
			}
			if strings.EqualFold(val, "bearer") {
				return m
			}
			return prefix + rest[:leadLen] + "[REDACTED]"
		},
	},
}

// Redactor scrubs registered exact secrets and common credential patterns from text.
// It is safe for concurrent use.
type Redactor struct {
	mu      sync.RWMutex
	secrets []string
	seen    map[string]struct{}
}

// NewRedactor returns an empty Redactor ready for secret registration.
func NewRedactor() *Redactor {
	return &Redactor{
		seen: make(map[string]struct{}),
	}
}

// RegisterSecret adds an exact secret value to be redacted before regex scanning.
// Empty or whitespace-only values are ignored.
func (r *Redactor) RegisterSecret(s string) {
	if r == nil {
		return
	}
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.seen[s]; ok {
		return
	}
	r.seen[s] = struct{}{}
	r.secrets = append(r.secrets, s)
	// Sort longest-first so shorter secrets cannot partially mask longer ones.
	sort.Slice(r.secrets, func(i, j int) bool {
		return len(r.secrets[i]) > len(r.secrets[j])
	})
}

// Redact replaces exact registered secrets first, then matches known token/key regexes.
// It returns the scrubbed string and the total number of replacements performed.
func (r *Redactor) Redact(in string) (string, int) {
	if in == "" {
		return "", 0
	}
	out := in
	total := 0

	if r != nil {
		r.mu.RLock()
		secrets := make([]string, len(r.secrets))
		copy(secrets, r.secrets)
		r.mu.RUnlock()

		for _, sec := range secrets {
			n := strings.Count(out, sec)
			if n > 0 {
				out = strings.ReplaceAll(out, sec, "[REDACTED]")
				total += n
			}
		}
	}

	for _, rule := range defaultRules {
		var count int
		out = rule.re.ReplaceAllStringFunc(out, func(match string) string {
			replaced := rule.replacement
			if rule.replaceFunc != nil {
				replaced = rule.replaceFunc(match)
			}
			if replaced != match {
				count++
			}
			return replaced
		})
		total += count
	}

	return out, total
}

// RedactString returns only the scrubbed string from Redact.
func (r *Redactor) RedactString(in string) string {
	out, _ := r.Redact(in)
	return out
}

func trimWrapQuotes(s string) string {
	return strings.Trim(s, `"'`+"`"+`,;)]`)
}

func looksLikeSecretToken(s string) bool {
	trimmed := trimWrapQuotes(s)
	prefixes := []string{
		"sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
		"ntn_", "secret_", "AKIA", "ya29.",
		"AIza", "xoxb-", "xoxp-",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(trimmed, p) {
			return len(trimmed) >= 16
		}
	}
	if strings.HasPrefix(trimmed, "eyJ") && len(trimmed) >= 30 && strings.Count(trimmed, ".") == 2 {
		return isJWTLike(trimmed)
	}
	if left, right, ok := strings.Cut(trimmed, ":"); ok {
		if len(left) >= 6 && allASCIIDigits(left) && len(right) >= 20 && isTelegramTokenRight(right) {
			return true
		}
	}
	return false
}

func isJWTLike(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '=') {
			return false
		}
	}
	return true
}

func allASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isTelegramTokenRight(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func redactURLCreds(s string) string {
	s = reURLCreds.ReplaceAllString(s, "${1}[REDACTED]@")
	s = reTelegramBotURL.ReplaceAllString(s, "/bot[REDACTED]")
	s = reTelegramBotURLEnc.ReplaceAllString(s, "/bot[REDACTED]")
	return s
}

// RedactSensitive scrubs Bearer tokens (including quoted headers), JWTs,
// Notion/GitHub/GitLab/AWS/Google/Slack/Stripe/npm/PyPI/HF/OpenAI API keys,
// Telegram bot tokens (including URL-encoded), URL basic-auth credentials,
// PEM blocks, compact JSON secrets, and key=value / key:value secret pairs.
func RedactSensitive(input string) string {
	if input == "" {
		return ""
	}
	out := rePEMBlock.ReplaceAllString(input, "[REDACTED_PEM_KEY]")
	out = redactURLCreds(out)
	for _, rule := range defaultRules {
		out = rule.re.ReplaceAllStringFunc(out, func(match string) string {
			if rule.replaceFunc != nil {
				return rule.replaceFunc(match)
			}
			return rule.replacement
		})
	}
	return out
}

// CleanSingleLine collapses whitespace, scrubs secrets, and truncates to maxRunes runes.
func CleanSingleLine(s string, maxRunes int) string {
	collapsed := strings.Join(strings.Fields(s), " ")
	redacted := RedactSensitive(collapsed)
	runes := []rune(redacted)
	if maxRunes <= 0 || len(runes) <= maxRunes {
		return redacted
	}
	if maxRunes == 1 {
		return "…"
	}
	return string(runes[:maxRunes-1]) + "…"
}

// CleanTailSingleLine collapses whitespace, scrubs secrets, and keeps the last maxRunes runes.
func CleanTailSingleLine(s string, maxRunes int) string {
	collapsed := strings.Join(strings.Fields(s), " ")
	if collapsed == "" {
		return ""
	}
	redacted := RedactSensitive(collapsed)
	runes := []rune(redacted)
	if maxRunes > 0 && len(runes) > maxRunes {
		return string(runes[len(runes)-maxRunes:])
	}
	return redacted
}
