package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExpandTilde(t *testing.T) {
	home := filepath.Join("tmp", "testhome")
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"/abs/path", "/abs/path"},
		{"~", home},
		{"~/foo/bar", filepath.Join(home, "foo/bar")},
		{`~\foo\bar`, filepath.Join(home, `foo\bar`)},
		{"~other/foo", "~other/foo"},
	}
	for _, tc := range cases {
		if got := ExpandTilde(tc.in, home); got != tc.want {
			t.Errorf("ExpandTilde(%q, %q) = %q, want %q", tc.in, home, got, tc.want)
		}
	}
}

func TestLoadDotEnvFile(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	content := "\ufeff# comment\n" +
		"\n" +
		"export TS_DOTENV_EXPORTED=\"hello world\"\n" +
		"export\tTS_DOTENV_TAB=tabval\n" +
		"TS_DOTENV_SINGLE='single value'\n" +
		"TS_DOTENV_PLAIN=plain123\n" +
		"LD_PRELOAD=/tmp/evil.so\n" +
		"DYLD_INSERT_LIBRARIES=/tmp/evil.dylib\n" +
		"BASH_ENV=/tmp/evil.sh\n" +
		"BAD-KEY=ignored\n" +
		"TS_DOTENV_EXISTING=from-file\n" +
		"TS_DOTENV_EMPTY_EXISTING=from-file\n" +
		"INVALID_LINE_NO_EQUALS\n"
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TS_DOTENV_EXISTING", "already-set")
	t.Setenv("TS_DOTENV_EMPTY_EXISTING", "")
	// Ensure other keys are unset for this test.
	for _, k := range []string{"TS_DOTENV_EXPORTED", "TS_DOTENV_TAB", "TS_DOTENV_SINGLE", "TS_DOTENV_PLAIN", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "BASH_ENV"} {
		_ = os.Unsetenv(k)
		t.Cleanup(func() { _ = os.Unsetenv(k) })
	}

	if !LoadDotEnvFile(envPath) {
		t.Fatalf("expected LoadDotEnvFile to return true")
	}

	if got := os.Getenv("TS_DOTENV_EXPORTED"); got != "hello world" {
		t.Errorf("TS_DOTENV_EXPORTED = %q, want %q", got, "hello world")
	}
	if got := os.Getenv("TS_DOTENV_TAB"); got != "tabval" {
		t.Errorf("TS_DOTENV_TAB = %q, want %q", got, "tabval")
	}
	for _, banned := range []string{"LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "BASH_ENV"} {
		if _, ok := os.LookupEnv(banned); ok {
			t.Errorf("forbidden key %s should not have been loaded", banned)
		}
	}
	if got := os.Getenv("TS_DOTENV_SINGLE"); got != "single value" {
		t.Errorf("TS_DOTENV_SINGLE = %q, want %q", got, "single value")
	}
	if got := os.Getenv("TS_DOTENV_PLAIN"); got != "plain123" {
		t.Errorf("TS_DOTENV_PLAIN = %q, want %q", got, "plain123")
	}
	if got := os.Getenv("TS_DOTENV_EXISTING"); got != "already-set" {
		t.Errorf("TS_DOTENV_EXISTING overwritten: got %q, want %q", got, "already-set")
	}
	if got, ok := os.LookupEnv("TS_DOTENV_EMPTY_EXISTING"); !ok || got != "" {
		t.Errorf("TS_DOTENV_EMPTY_EXISTING overwritten: ok=%v got=%q", ok, got)
	}
}

func TestLoadDotEnvFileMissing(t *testing.T) {
	if LoadDotEnvFile(filepath.Join(t.TempDir(), "does-not-exist.env")) {
		t.Fatalf("expected false for missing file")
	}
}
