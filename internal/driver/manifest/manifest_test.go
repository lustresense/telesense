package manifest

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/lustresense/telesense/internal/driver"
)

func TestExtendedCatalogContainsRequiredFlagsAndEnv(t *testing.T) {
	cat := ExtendedCatalog()
	if len(cat) != 4 {
		t.Fatalf("expected 4 extended manifests, got %d", len(cat))
	}
	byName := make(map[string]Manifest, len(cat))
	for _, m := range cat {
		byName[m.Name] = m
	}

	if !slices.Contains(byName["opencode"].Args, "--archived") {
		t.Fatalf("opencode must include --archived: %v", byName["opencode"].Args)
	}
	if !slices.Contains(byName["aider"].SmokeArgs, "--dry-run") || !slices.Contains(byName["aider"].SmokeArgs, "--no-git") {
		t.Fatalf("aider smoke args must include --dry-run --no-git: %v", byName["aider"].SmokeArgs)
	}
	if byName["goose"].Env["GOOSE_DISABLE_KEYRING"] != "1" {
		t.Fatalf("goose must set GOOSE_DISABLE_KEYRING=1")
	}
	if byName["cline"].Env["CLINE_TRUST_WORKSPACE"] != "1" {
		t.Fatalf("cline must set CLINE_TRUST_WORKSPACE=1")
	}
}

func TestSaveLoadTOMLRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "custom.toml")
	in := Manifest{
		Name:        "mycli",
		DisplayName: "My CLI",
		Binary:      "mycli",
		Mode:        string(driver.ModeTurnPerProcess),
		Args:        []string{"--prompt", "{{prompt}}"},
		Env:         map[string]string{"FOO": "bar"},
		OutputMode:  "jsonl",
	}
	if err := SaveAtomic(path, in); err != nil {
		t.Fatalf("SaveAtomic: %v", err)
	}
	loaded, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("expected 1 driver, got %d", len(loaded))
	}
	if loaded[0].Name() != "mycli" {
		t.Fatalf("got name %q", loaded[0].Name())
	}
	args := loaded[0].BuildArgs(driver.SpawnRequest{Prompt: "hello"})
	if !slices.Equal(args, []string{"--prompt", "hello"}) {
		t.Fatalf("unexpected rendered args: %v", args)
	}
}

func TestRenderArgsDropsPrecedingFlagWhenPlaceholderEmpty(t *testing.T) {
	args := RenderArgs([]string{"run", "--session", "{{session_id}}", "--model", "{{model}}", "--", "{{prompt}}"}, driver.SpawnRequest{
		Prompt: "hi",
	})
	want := []string{"run", "--", "hi"}
	if !slices.Equal(args, want) {
		t.Fatalf("got %v, want %v", args, want)
	}
}

func TestParseLineEmitsEventRawForUnrecognizedJSON(t *testing.T) {
	d := New(Manifest{Name: "x", Binary: "x", OutputMode: "jsonl"})
	evts, err := d.ParseLine([]byte(`{"type":"heartbeat","seq":1}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventRaw {
		t.Fatalf("expected EventRaw for unrecognized JSON object, got %+v err=%v", evts, err)
	}
}

func TestExtendedCatalogUsesDoubleDashBeforePositionalPrompt(t *testing.T) {
	for _, m := range ExtendedCatalog() {
		if m.Name == "opencode" || m.Name == "cline" {
			idx := slices.Index(m.Args, "{{prompt}}")
			if idx <= 0 || m.Args[idx-1] != "--" {
				t.Fatalf("%s Args missing -- before positional {{prompt}}: %v", m.Name, m.Args)
			}
		}
	}
}

func TestRenderArgsSystemPromptAndCapability(t *testing.T) {
	tpl := []string{"run", "--system-prompt", "{{system_prompt}}", "--", "{{prompt}}"}
	withSys := RenderArgs(tpl, driver.SpawnRequest{SystemPrompt: "be strict", Prompt: "hi"})
	if !slices.Equal(withSys, []string{"run", "--system-prompt", "be strict", "--", "hi"}) {
		t.Fatalf("unexpected args with system_prompt: %v", withSys)
	}
	withoutSys := RenderArgs(tpl, driver.SpawnRequest{Prompt: "hi"})
	if !slices.Equal(withoutSys, []string{"run", "--", "hi"}) {
		t.Fatalf("expected --system-prompt dropped when empty, got %v", withoutSys)
	}
	d := New(Manifest{Name: "custom", Binary: "custom", Args: tpl})
	if !d.Capabilities().SupportsSystemPrompt {
		t.Fatalf("expected SupportsSystemPrompt=true when Args contain {{system_prompt}}")
	}
	dPlain := New(Manifest{Name: "plain", Binary: "plain", Args: []string{"{{prompt}}"}})
	if dPlain.Capabilities().SupportsSystemPrompt {
		t.Fatalf("expected SupportsSystemPrompt=false when Args omit {{system_prompt}}")
	}
}

func TestRenderArgsDropsCombinedFlagWhenPlaceholderEmpty(t *testing.T) {
	tpl := []string{"run", "--model={{model}}", "-m={{model}}", "--", "{{prompt}}"}

	withoutModel := RenderArgs(tpl, driver.SpawnRequest{Prompt: "hi"})
	wantEmpty := []string{"run", "--", "hi"}
	if !slices.Equal(withoutModel, wantEmpty) {
		t.Fatalf("expected combined empty flags dropped: got %v, want %v", withoutModel, wantEmpty)
	}

	withModel := RenderArgs(tpl, driver.SpawnRequest{Model: "gpt-5", Prompt: "hi"})
	wantModel := []string{"run", "--model=gpt-5", "-m=gpt-5", "--", "hi"}
	if !slices.Equal(withModel, wantModel) {
		t.Fatalf("expected combined flags rendered: got %v, want %v", withModel, wantModel)
	}

	// Literal flag with empty value (no placeholder) must be preserved.
	literal := RenderArgs([]string{"run", "--empty=", "--", "{{prompt}}"}, driver.SpawnRequest{Prompt: "hi"})
	wantLiteral := []string{"run", "--empty=", "--", "hi"}
	if !slices.Equal(literal, wantLiteral) {
		t.Fatalf("expected literal empty flag preserved: got %v, want %v", literal, wantLiteral)
	}
}
