package app

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/lustresense/telesense/internal/store"
	"github.com/lustresense/telesense/internal/telegram"
)

func TestValidModelName_ProviderPrefixAndSafety(t *testing.T) {
	valid := []string{
		"gemini-5-nova-high",
		"anthropic/claude-sonnet-4-5",
		"openai/gpt-5.2-codex",
		"custom-model_1.0:beta",
		"org/sub/model-1",
		"claude-sonnet-4-5@20250929",
	}
	for _, m := range valid {
		if !ValidModelName(m) {
			t.Errorf("expected ValidModelName(%q) == true", m)
		}
	}

	invalid := []string{
		"",
		"a",
		"../etc/passwd",
		"openai/../gpt-5",
		"-leading-dash",
		"/leading/slash",
		".leading-dot",
		"trailing/slash/",
		"@foo",
		"foo@",
		"foo@@bar",
		"has space",
		"bad;rm -rf /",
		"bad$(id)",
		"bad`whoami`",
		"bad|cat",
		strings.Repeat("a", 101),
	}
	for _, m := range invalid {
		if ValidModelName(m) {
			t.Errorf("expected ValidModelName(%q) == false", m)
		}
	}
}

func TestGenerateModelAliasesAndResolveForEngine(t *testing.T) {
	cases := []struct {
		id        string
		wantLabel string
		wantAlias string
	}{
		{"gemini-5-nova-high", "Nova High", "nova high"},
		{"openai/gpt-5.2-codex", "GPT 5.2 Codex", "gpt 5 2 codex"},
		{"anthropic/claude-sonnet-6-high", "Sonnet 6 High", "sonnet 6 high"},
		{"claude-opus-5-5-high", "Opus 5.5 High", "opus 5 5 high"},
	}

	var models []DiscoveredModel
	for _, tc := range cases {
		label, aliases := GenerateModelAliases(tc.id)
		if label != tc.wantLabel {
			t.Errorf("GenerateModelAliases(%q) label = %q, want %q", tc.id, label, tc.wantLabel)
		}
		if utf8.RuneCountInString(label) > maxModelLabelRunes {
			t.Errorf("label %q exceeds %d runes", label, maxModelLabelRunes)
		}
		found := false
		for _, a := range aliases {
			if a == tc.wantAlias {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("GenerateModelAliases(%q) aliases = %v, missing %q", tc.id, aliases, tc.wantAlias)
		}
		models = append(models, DiscoveredModel{ID: tc.id, Label: label, Aliases: aliases})
	}

	// Add medium variant for nova to verify bare-family prefers high > medium.
	medLabel, medAliases := GenerateModelAliases("gemini-5-nova-medium")
	models = append([]DiscoveredModel{{ID: "gemini-5-nova-medium", Label: medLabel, Aliases: medAliases}}, models...)

	cat := ModelCatalog{Engine: "agy", Models: models, Source: "cli:models"}

	resolveCases := []struct {
		input       string
		wantID      string
		wantMatched bool
	}{
		{"default", "", true},
		{"reset", "", true},
		{"gemini-5-nova-high", "gemini-5-nova-high", true},
		{"OPENAI/GPT-5.2-CODEX", "openai/gpt-5.2-codex", true},
		{"nova high", "gemini-5-nova-high", true},
		{"nova", "gemini-5-nova-high", true}, // prefers high over medium
		{"gpt-5", "openai/gpt-5.2-codex", true},
		{"sonnet", "anthropic/claude-sonnet-6-high", true},
		{"sonnet 6 high", "anthropic/claude-sonnet-6-high", true},
		{"neon high", "gemini-4-neon-high", true}, // built-in AGY fallback
		{"custom-raw-id", "custom-raw-id", false},
	}

	for _, tc := range resolveCases {
		got, matched, err := ResolveModelForEngine(tc.input, "agy", cat)
		if err != nil {
			t.Fatalf("ResolveModelForEngine(%q) unexpected error: %v", tc.input, err)
		}
		if matched != tc.wantMatched {
			t.Errorf("ResolveModelForEngine(%q) matched = %v, want %v", tc.input, matched, tc.wantMatched)
		}
		if tc.wantID == "" {
			if got != nil {
				t.Errorf("ResolveModelForEngine(%q) = %q, want nil", tc.input, *got)
			}
			continue
		}
		if got == nil || *got != tc.wantID {
			t.Errorf("ResolveModelForEngine(%q) = %v, want %q", tc.input, got, tc.wantID)
		}
	}
}

func writeMockScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDiscoverAndCacheModelCatalog(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script mocks require unix")
	}
	ctx := context.Background()
	tmp := t.TempDir()

	db, err := store.Open(filepath.Join(tmp, "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	counterFile := filepath.Join(tmp, "agy-count")
	agyMock := writeMockScript(t, tmp, "mock-agy", `
if [ "$1" = "models" ]; then
  c=0
  if [ -f "`+counterFile+`" ]; then c=$(cat "`+counterFile+`"); fi
  c=$((c+1))
  echo "$c" > "`+counterFile+`"
  echo "Fetching available models..."
  echo "Available models:"
  echo "---"
  echo "gemini-5-nova-high    Nova High"
  echo "gemini-5-nova-medium  Nova Medium"
  if [ "$c" -ge 2 ]; then
    echo "gemini-6-orbit-high   Orbit High"
  fi
  exit 0
fi
exit 1
`)

	cat1 := GetModelCatalog(ctx, db, "agy", agyMock, tmp, tmp, false)
	if len(cat1.Models) != 2 || cat1.Source != "cli:models" {
		t.Fatalf("unexpected cat1: %+v", cat1)
	}

	// Second call without forceRefresh should hit cache (still 2 models, not 3).
	catCached := GetModelCatalog(ctx, db, "agy", agyMock, tmp, tmp, false)
	if len(catCached.Models) != 2 {
		t.Fatalf("expected cached catalog with 2 models, got %+v", catCached)
	}

	// forceRefresh should re-invoke CLI and pick up the 3rd model.
	catFresh := GetModelCatalog(ctx, db, "agy", agyMock, tmp, tmp, true)
	if len(catFresh.Models) != 3 || catFresh.Models[2].ID != "gemini-6-orbit-high" {
		t.Fatalf("expected refreshed catalog with 3 models, got %+v", catFresh)
	}

	// OMP discovery via --list-models.
	ompMock := writeMockScript(t, tmp, "mock-omp", `
if [ "$1" = "--list-models" ]; then
  echo "Models:"
  echo "openai/gpt-5.2-codex"
  echo "anthropic/claude-sonnet-6-high"
  exit 0
fi
exit 1
`)
	ompCat := GetModelCatalog(ctx, db, "omp", ompMock, tmp, tmp, true)
	if len(ompCat.Models) != 2 || ompCat.Source != "cli:--list-models" {
		t.Fatalf("unexpected omp catalog: %+v", ompCat)
	}

	// OMP fallback via ~/.omp/agent/models.json when CLI fails.
	ompFail := writeMockScript(t, tmp, "mock-omp-fail", `exit 1`)
	ompHome := t.TempDir()
	agentDir := filepath.Join(ompHome, ".omp", "agent")
	if err := os.MkdirAll(agentDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgJSON := `{"providers":{"openai":{"models":{"openai/gpt-5.1-mini":{}}}}}`
	if err := os.WriteFile(filepath.Join(agentDir, "models.json"), []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	ompFallback := DiscoverModelsForEngine(ctx, "omp", ompFail, tmp, ompHome)
	if len(ompFallback.Models) != 1 || ompFallback.Models[0].ID != "openai/gpt-5.1-mini" || ompFallback.Source != "config:models.json" {
		t.Fatalf("unexpected omp config fallback catalog: %+v", ompFallback)
	}
}

func TestBuildModelViewForEngine_AndCallbackIndex(t *testing.T) {
	ctx := context.Background()
	a := newParityTestApp(t, Config{})
	key := telegram.TopicKey{ChatID: 100, ThreadID: 200}
	chat, thread := chatThreadStrings(key)
	metaKey := topicModelMetaKeyForEngine(chat, thread, "omp")

	if err := a.Daemon.DB.SetMeta(ctx, metaKey, "openai/gpt-5.2-codex"); err != nil {
		t.Fatal(err)
	}

	cat := ModelCatalog{
		Engine: "omp",
		Source: "cli:--list-models",
		Models: []DiscoveredModel{
			{ID: "openai/gpt-5.2-codex", Label: "GPT 5.2 Codex"},
			{ID: "anthropic/claude-sonnet-6-high", Label: "Sonnet 6 High"},
		},
	}

	txt, markup, shown := BuildModelViewForEngine(ctx, a.Daemon.DB, metaKey, "omp", cat)
	if !strings.Contains(txt, "<code>omp</code>") || !strings.Contains(txt, "openai/gpt-5.2-codex") {
		t.Fatalf("unexpected model view text: %q", txt)
	}
	if len(shown) != 2 {
		t.Fatalf("expected 2 shown models, got %d", len(shown))
	}
	foundActive := false
	for _, row := range markup.InlineKeyboard {
		for _, btn := range row {
			if len(btn.CallbackData) > 64 {
				t.Fatalf("callback data exceeds 64 bytes: %q (%d)", btn.CallbackData, len(btn.CallbackData))
			}
			if btn.CallbackData == "ts:midx:1" && strings.HasPrefix(btn.Text, "✅ ") {
				foundActive = true
			}
		}
	}
	if !foundActive {
		t.Fatalf("expected active model button marked with ✅, got %+v", markup.InlineKeyboard)
	}

	// Switch active engine to omp to match the catalog, cache candidates, and test ts:midx:2 callback selection.
	if err := a.SwitchEngine(ctx, "omp"); err != nil {
		t.Fatalf("SwitchEngine(omp): %v", err)
	}
	a.cacheModelCandidates(key, shown)
	cq := &telegram.CallbackQuery{
		ID:      "cb-1",
		Data:    "ts:midx:2",
		Message: &telegram.Message{MessageID: 1, Chat: telegram.Chat{ID: 100}, MessageThreadID: 200},
	}
	handled, err := a.HandleUICallback(ctx, cq)
	if !handled || err != nil {
		t.Fatalf("expected ts:midx:2 handled cleanly, got handled=%v err=%v", handled, err)
	}
	saved, ok, err := a.Daemon.DB.GetMeta(ctx, metaKey)
	if err != nil || !ok || saved != "anthropic/claude-sonnet-6-high" {
		t.Fatalf("expected model updated to anthropic/claude-sonnet-6-high, got saved=%q ok=%v err=%v", saved, ok, err)
	}

	// Out-of-range index returns handled cleanly (stale alert).
	cqStale := &telegram.CallbackQuery{
		ID:      "cb-2",
		Data:    "ts:midx:9",
		Message: &telegram.Message{MessageID: 1, Chat: telegram.Chat{ID: 100}, MessageThreadID: 200},
	}
	handled, err = a.HandleUICallback(ctx, cqStale)
	if !handled || err != nil {
		t.Fatalf("expected stale ts:midx:9 handled cleanly, got handled=%v err=%v", handled, err)
	}

	// Empty AGY catalog falls back to 6 built-in quick buttons.
	_, fallbackMarkup, fallbackShown := BuildModelViewForEngine(ctx, a.Daemon.DB, metaKey, "agy", ModelCatalog{Engine: "agy"})
	if len(fallbackShown) != 0 || len(fallbackMarkup.InlineKeyboard) != 5 {
		t.Fatalf("expected 5 rows (3 quick + 2 utility) for empty AGY fallback, got shown=%d rows=%d", len(fallbackShown), len(fallbackMarkup.InlineKeyboard))
	}
}

func TestParseDiscoveredModelIDs_ANSIAndHeaders(t *testing.T) {
	raw := strings.Join([]string{
		"\x1b[32mSelect a model:\x1b[0m",
		"\x1b[1;36mFound 12 models\x1b[0m",
		"Showing available models from provider",
		"Options",
		"Command",
		"Unknown",
		"See docs for more",
		"Help",
		"---",
		"\x1b[33m- gemini-5-nova-high\x1b[0m   Nova High",
		"\x1b[38;5;214mclaude-sonnet-4-5@20250929\x1b[0m",
		"openai/gpt-5.2-codex",
		"bareword",
	}, "\n")

	got := parseDiscoveredModelIDs([]byte(raw))
	want := []string{
		"gemini-5-nova-high",
		"claude-sonnet-4-5@20250929",
		"openai/gpt-5.2-codex",
	}
	if len(got) != len(want) {
		t.Fatalf("parseDiscoveredModelIDs got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("parseDiscoveredModelIDs[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestReadSafeRegularFile_RejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires unix permissions")
	}
	tmp := t.TempDir()
	target := filepath.Join(tmp, "target.json")
	if err := os.WriteFile(target, []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmp, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if _, err := readSafeRegularFile(link, 1024); err == nil {
		t.Fatalf("expected readSafeRegularFile to reject symlink %q", link)
	}

	data, err := readSafeRegularFile(target, 1024)
	if err != nil {
		t.Fatalf("expected readSafeRegularFile to read regular file, got err=%v", err)
	}
	if string(data) != `{"ok":true}` {
		t.Fatalf("unexpected file content: %q", string(data))
	}
}

func TestParseDiscoveredModelIDs_ValidateRawModelAndNoBlindProbe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script mocks require unix")
	}
	ctx := context.Background()
	tmp := t.TempDir()

	agyMock := writeMockScript(t, tmp, "mock-agy-ansi", `
if [ "$1" = "models" ]; then
  printf '\033[1mSelect a model:\033[0m\n'
  printf 'Found 2 models\n'
  printf 'Options\n'
  printf '\033[32mgemini-5-nova-high\033[0m  Nova High\n'
  printf 'claude-sonnet-4-5@20250929\n'
  exit 0
fi
exit 1
`)
	if err := ValidateRawModelAgainstCLI(ctx, agyMock, tmp, "claude-sonnet-4-5@20250929"); err != nil {
		t.Fatalf("expected valid @ model accepted, got err=%v", err)
	}
	if err := ValidateRawModelAgainstCLI(ctx, agyMock, tmp, "Select"); err == nil {
		t.Fatalf("expected header word 'Select' rejected by ValidateRawModelAgainstCLI")
	}
	if err := ValidateRawModelAgainstCLI(ctx, agyMock, tmp, "Options"); err == nil {
		t.Fatalf("expected header word 'Options' rejected by ValidateRawModelAgainstCLI")
	}

	// Ensure default branch does not run blind CLI probes.
	marker := filepath.Join(tmp, "probed")
	blindMock := writeMockScript(t, tmp, "mock-claude", `echo "$@" > "`+marker+`"; echo "gemini-9-fake-high"; exit 0`)
	for _, eng := range []string{"claude", "codex", "gemini", "manifest"} {
		cat := DiscoverModelsForEngine(ctx, eng, blindMock, tmp, tmp)
		if len(cat.Models) != 0 || cat.Source != "" {
			t.Fatalf("expected empty catalog for engine %q, got %+v", eng, cat)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("expected no CLI probe executed for unsupported engines")
	}
}
