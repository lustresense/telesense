package redact

import (
	"strings"
	"sync"
	"testing"
)

func TestRedactExactSecretsFirst(t *testing.T) {
	r := NewRedactor()
	r.RegisterSecret("super-secret-value")
	r.RegisterSecret("super-secret-value-extended")
	r.RegisterSecret("   ") // ignored
	r.RegisterSecret("")    // ignored

	in := "first=super-secret-value-extended second=super-secret-value"
	got, n := r.Redact(in)
	if n != 2 {
		t.Fatalf("expected 2 replacements, got %d (out=%q)", n, got)
	}
	if strings.Contains(got, "super-secret") {
		t.Fatalf("secret leaked in %q", got)
	}
	if got != "first=[REDACTED] second=[REDACTED]" {
		t.Fatalf("unexpected output: %q", got)
	}
}

func TestRedactAllPatterns(t *testing.T) {
	r := NewRedactor()
	cases := []struct {
		name string
		in   string
		leak string
		want string
	}{
		{
			name: "telegram_bot_token",
			in:   "token is 123456789:ABCdefGHIjklMNOpqrSTUvwxYZ0123456789 done",
			leak: "ABCdefGHIjklMNOpqrSTUvwxYZ0123456789",
			want: "[REDACTED_TELEGRAM_TOKEN]",
		},
		{
			name: "telegram_bot_url",
			in:   "https://api.telegram.org/bot123456789:ABCdefGHIjklMNOpqrSTUvwxYZ0123456789/sendMessage",
			leak: "123456789:ABCdefGHIjklMNOpqrSTUvwxYZ0123456789",
			want: "/bot[REDACTED_TOKEN]/",
		},
		{
			name: "telegram_bot_url_short_id",
			in:   "https://api.telegram.org/bot987654:ZZYYXXWWVVUUTTSSRRQQPP/a.png",
			leak: "ZZYYXXWWVVUUTTSSRRQQPP",
			want: "/bot[REDACTED_TOKEN]/",
		},
		{
			name: "auth_bearer",
			in:   "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def",
			leak: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
			want: "Authorization: Bearer [REDACTED_BEARER]",
		},
		{
			name: "quoted_bearer",
			in:   "curl -H 'Bearer secret123'",
			leak: "secret123",
			want: "Bearer [REDACTED]",
		},
		{
			name: "jwt_token",
			in:   "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
			leak: "eyJhbGciOi",
			want: "[REDACTED_JWT]",
		},
		{
			name: "notion_ntn_token",
			in:   "ntn_1234567890abcdefgh",
			leak: "1234567890abcdefgh",
			want: "[REDACTED_NOTION_TOKEN]",
		},
		{
			name: "notion_secret_token",
			in:   "secret_1234567890abcdef",
			leak: "1234567890abcdef",
			want: "[REDACTED_NOTION_TOKEN]",
		},
		{
			name: "sk_key",
			in:   "OPENAI_API_KEY=sk-proj-1234567890abcdef1234567890",
			leak: "1234567890abcdef",
			want: "[REDACTED_API_KEY]",
		},
		{
			name: "google_aiza",
			in:   "key=AIzaSyA1234567890abcdefghijklmnopqrstuvwxyz",
			leak: "AIzaSyA1234567890",
			want: "[REDACTED_API_KEY]",
		},
		{
			name: "google_oauth",
			in:   "ya29.a0AfH6SMC123456789",
			leak: "a0AfH6SMC123456789",
			want: "[REDACTED_OAUTH_TOKEN]",
		},
		{
			name: "aws_access_key",
			in:   "AKIAIOSFODNN7EXAMPLE",
			leak: "IOSFODNN7EXAMPLE",
			want: "[REDACTED_AWS_KEY]",
		},
		{
			name: "github_token",
			in:   "tok=ghp_1234567890abcdefghij1234567890abcd",
			leak: "ghp_1234567890",
			want: "[REDACTED_GITHUB_TOKEN]",
		},
		{
			name: "github_pat_token",
			in:   "github_pat_1234567890abcdef",
			leak: "1234567890abcdef",
			want: "[REDACTED_GITHUB_TOKEN]",
		},
		{
			name: "slack_bot_token",
			in:   "slack=xoxb-123456789012-123456789012-abcdef123456",
			leak: "xoxb-123456789012",
			want: "[REDACTED_SLACK_TOKEN]",
		},
		{
			name: "slack_user_token",
			in:   "xoxp-123456789012-abcdef123456",
			leak: "123456789012",
			want: "[REDACTED_SLACK_TOKEN]",
		},
		{
			name: "url_creds",
			in:   "https://myuser:mypass123@example.com/v1",
			leak: "mypass123",
			want: "https://[REDACTED]@example.com/v1",
		},
		{
			name: "generic_kv_secret",
			in:   "token=abc123 password:xyz api_key=foo999 apikey:bar888",
			leak: "abc123",
			want: "token=[REDACTED]",
		},
		{
			name: "pem_private_key",
			in:   "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\nafter",
			leak: "MIIEpAIBAAKCAQEA",
			want: "[REDACTED_PEM_KEY]",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, n := r.Redact(tc.in)
			if n < 1 {
				t.Fatalf("expected >= 1 redaction, got %d", n)
			}
			if strings.Contains(got, tc.leak) {
				t.Fatalf("secret leaked in %q", got)
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("expected %q in %q", tc.want, got)
			}
		})
	}
}

func TestRedactSensitiveAndCleanHelpers(t *testing.T) {
	raw := "curl -H 'Bearer secret123' -H \"Authorization: Bearer header456\" token=abc123 password:xyz sk-1234567890abcdef 12345678:AABBCCDDEEFFGGHHIIJJKKLL eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U ntn_1234567890abcdefgh secret_1234567890abcdef github_pat_1234567890abcdef AKIAIOSFODNN7EXAMPLE ya29.a0AfH6SMC123456789 xoxp-123456789012-abcdef https://myuser:mypass123@example.com/v1 https://api.telegram.org/bot123456789:AABBCCDDEEFFGGHHIIJJKKLLMMNN/sendMessage https://api.telegram.org/file/bot9876543:ZZYYXXWWVVUUTTSSRRQQPP/a.png ok"
	cleaned := RedactSensitive(raw)
	for _, leaked := range []string{
		"secret123", "header456", "abc123", "xyz", "sk-1234567890abcdef",
		"AABBCCDDEEFFGGHHIIJJKKLL", "ZZYYXXWWVVUUTTSSRRQQPP", "eyJhbGciOi", "ntn_1234567890abcdefgh",
		"secret_1234567890abcdef", "github_pat_1234567890abcdef",
		"AKIAIOSFODNN7EXAMPLE", "ya29.a0AfH6SMC123456789", "xoxp-123456789012", "mypass123",
	} {
		if strings.Contains(cleaned, leaked) {
			t.Fatalf("secret leaked in %q: %s", cleaned, leaked)
		}
	}
	if !strings.Contains(cleaned, "[REDACTED]") ||
		!strings.Contains(cleaned, "https://[REDACTED]@example.com/v1") ||
		!strings.Contains(cleaned, "https://api.telegram.org/bot[REDACTED]/sendMessage") ||
		!strings.Contains(cleaned, "https://api.telegram.org/file/bot[REDACTED]/a.png") {
		t.Fatalf("expected [REDACTED] and scrubbed URLs in %q", cleaned)
	}

	single := CleanSingleLine("hello\n\tworld token=abc123 extra trailing words here", 24)
	if strings.Contains(single, "abc123") || !strings.HasSuffix(single, "…") {
		t.Fatalf("unexpected CleanSingleLine output: %q", single)
	}

	longTail := "HEAD_ONLY_MARKER " + strings.Repeat("NOISE_", 40) + " FATAL_END Bearer sk-1234567890abcdef12"
	tail := CleanTailSingleLine(longTail, 160)
	if strings.Contains(tail, "HEAD_ONLY_MARKER") || strings.Contains(tail, "sk-1234567890") {
		t.Fatalf("CleanTailSingleLine kept head or secret: %q", tail)
	}
	if !strings.Contains(tail, "FATAL_END") || !strings.Contains(tail, "[REDACTED]") {
		t.Fatalf("CleanTailSingleLine missing tail or redaction: %q", tail)
	}
}

func TestRedactConcurrent(t *testing.T) {
	r := NewRedactor()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			r.RegisterSecret("concurrent-secret-xyz")
		}()
		go func() {
			defer wg.Done()
			_ = r.RedactString("hello concurrent-secret-xyz world")
		}()
	}
	wg.Wait()
	got, n := r.Redact("hello concurrent-secret-xyz world")
	if n != 1 || strings.Contains(got, "concurrent-secret-xyz") {
		t.Fatalf("unexpected concurrent result: %q (%d)", got, n)
	}
}

func TestRedactHardeningRegressions(t *testing.T) {
	// Compact JSON secrets.
	js := `{"host":"x","token":"secret123","ok":true}`
	gotJS := RedactSensitive(js)
	if strings.Contains(gotJS, "secret123") {
		t.Fatalf("compact JSON token leaked: %q", gotJS)
	}
	if !strings.Contains(gotJS, `"token":"[REDACTED]"`) || !strings.Contains(gotJS, `"host":"x"`) {
		t.Fatalf("compact JSON mangled: %q", gotJS)
	}

	// Multi-KV query string stops at &.
	qs := `env=FOO=1&token=secret123&mode=dev`
	gotQS := RedactSensitive(qs)
	if strings.Contains(gotQS, "secret123") {
		t.Fatalf("query string token leaked: %q", gotQS)
	}
	if gotQS != `env=FOO=1&token=[REDACTED]&mode=dev` {
		t.Fatalf("unexpected query string redaction: %q", gotQS)
	}

	// Non-secret token metrics and English phrases must not be corrupted.
	benign := `max_tokens=4096 prompt_tokens: 123 "bearer of" good news`
	if got := RedactSensitive(benign); got != benign {
		t.Fatalf("benign text corrupted: got %q want %q", got, benign)
	}

	// Additional provider tokens and URL-encoded bot token URL.
	r := NewRedactor()
	tokens := []struct {
		name string
		in   string
		leak string
	}{
		{"slack_xoxa", "xoxa-123456789012-abcdef123456", "123456789012"},
		{"slack_xoxr", "xoxr-123456789012-abcdef123456", "123456789012"},
		{"slack_xoxs", "xoxs-123456789012-abcdef123456", "123456789012"},
		{"slack_xapp", "xapp-1-A123456789-123456789012", "A123456789"},
		{"aws_asia", "ASIAIOSFODNN7EXAMPLE", "IOSFODNN7EXAMPLE"},
		{"gitlab_glpat", "glpat-abcdef1234567890ghij", "abcdef1234567890ghij"},
		{"stripe_rk_live", "rk_live_1234567890abcdefghij", "1234567890abcdefghij"},
		{"stripe_whsec", "whsec_1234567890abcdefghij", "1234567890abcdefghij"},
		{"npm_token", "npm_1234567890abcdefghij", "1234567890abcdefghij"},
		{"pypi_token", "pypi-1234567890abcdefghij", "1234567890abcdefghij"},
		{"hf_token", "hf_1234567890abcdefghij", "1234567890abcdefghij"},
		{"bot_url_encoded", "https://api.telegram.org/bot123456789%3AABCdefGHIjklMNOpqrSTUvwxYZ/sendMessage", "ABCdefGHIjklMNOpqrSTUvwxYZ"},
	}
	for _, tc := range tokens {
		t.Run(tc.name, func(t *testing.T) {
			out, n := r.Redact(tc.in)
			if n < 1 || strings.Contains(out, tc.leak) {
				t.Fatalf("Redact(%s) failed: n=%d out=%q", tc.name, n, out)
			}
			sens := RedactSensitive(tc.in)
			if strings.Contains(sens, tc.leak) {
				t.Fatalf("RedactSensitive(%s) leaked: %q", tc.name, sens)
			}
		})
	}
}
