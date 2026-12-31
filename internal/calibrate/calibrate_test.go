package calibrate

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"
)

func TestCalibrateAndUncalibratePreservesExistingAndNoBOM(t *testing.T) {
	home := t.TempDir()

	// Pre-seed existing files including a UTF-8 BOM on OMP mcp.json and existing Codex AGENTS.md.
	ompPath := filepath.Join(home, ".omp", "agent", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(ompPath), 0o755); err != nil {
		t.Fatal(err)
	}
	bomSeed := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"mcpServers":{"other":{"command":"other"}}}`)...)
	if err := os.WriteFile(ompPath, bomSeed, 0o644); err != nil {
		t.Fatal(err)
	}

	codexAgentsMD := filepath.Join(home, ".codex", "AGENTS.md")
	if err := os.MkdirAll(filepath.Dir(codexAgentsMD), 0o755); err != nil {
		t.Fatal(err)
	}
	origAgents := "# User Rules\nKeep my AGENTS.md untouched.\n"
	if err := os.WriteFile(codexAgentsMD, []byte(origAgents), 0o644); err != nil {
		t.Fatal(err)
	}

	opts := Options{
		HomeDir: home,
		HTTPURL: "http://127.0.0.1:7420/mcp",
	}
	res, err := Calibrate(opts)
	if err != nil {
		t.Fatalf("Calibrate: %v", err)
	}
	if len(res.PatchedFiles) != 8 {
		t.Fatalf("expected 8 patched files, got %d", len(res.PatchedFiles))
	}

	// Verify OMP mcp.json has NO BOM and preserves existing server.
	ompBytes, err := os.ReadFile(ompPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(ompBytes, utf8BOM) {
		t.Fatalf("OMP mcp.json must NOT start with UTF-8 BOM")
	}
	var ompObj map[string]any
	if err := json.Unmarshal(ompBytes, &ompObj); err != nil {
		t.Fatalf("invalid OMP json: %v", err)
	}
	servers := ompObj["mcpServers"].(map[string]any)
	if _, ok := servers["other"]; !ok {
		t.Fatalf("existing MCP server 'other' was lost")
	}
	if _, ok := servers["telesense"]; !ok {
		t.Fatalf("telesense MCP server missing")
	}

	// Verify AGY hooks.json uses named-rule-map array schema under "telesense"
	// matching agy-tg/systemd/hooks.json.example.
	agyHooksRaw, _ := os.ReadFile(opts.TargetPaths()["agy_hooks"])
	var agyHooks map[string]any
	if err := json.Unmarshal(agyHooksRaw, &agyHooks); err != nil {
		t.Fatalf("invalid AGY hooks json: %v", err)
	}
	tsRule, ok := agyHooks["telesense"].(map[string]any)
	if !ok {
		t.Fatalf("expected named rule key 'telesense' in AGY hooks: %s", string(agyHooksRaw))
	}
	agySSArr := tsRule["SessionStart"].([]any)
	agySS := agySSArr[0].(map[string]any)
	if agySS["type"] != "command" || agySS["timeout"].(float64) != 15 || agySS["command"] != "telesense hook agy session-start" {
		t.Fatalf("unexpected AGY SessionStart hook: %v", agySS)
	}
	agyPTUArr := tsRule["PreToolUse"].([]any)
	agyPTU := agyPTUArr[0].(map[string]any)
	if agyPTU["type"] != "command" || agyPTU["timeout"].(float64) != 240 || agyPTU["command"] != "telesense hook agy pre-tool-use" {
		t.Fatalf("unexpected AGY PreToolUse hook: %v", agyPTU)
	}
	if strings.Contains(string(agyHooksRaw), "hook-dispatch") {
		t.Fatalf("AGY hooks must not contain legacy hook-dispatch: %s", string(agyHooksRaw))
	}

	// Verify Gemini settings.json has httpUrl, Authorization header, BeforeTool hook, and timeout 240000 ms.
	gemRaw, _ := os.ReadFile(opts.TargetPaths()["gemini_settings"])
	var gemObj map[string]any
	if err := json.Unmarshal(gemRaw, &gemObj); err != nil {
		t.Fatalf("invalid Gemini settings json: %v", err)
	}
	gemTS := gemObj["mcpServers"].(map[string]any)["telesense"].(map[string]any)
	if gemTS["httpUrl"] != "http://127.0.0.1:7420/mcp" || gemTS["timeout"].(float64) != 240000 {
		t.Fatalf("unexpected gemini settings: %v", gemTS)
	}
	gemHeaders := gemTS["headers"].(map[string]any)
	if gemHeaders["Authorization"] != "Bearer $TELESENSE_TOKEN" {
		t.Fatalf("expected Gemini Authorization header, got %v", gemHeaders)
	}
	gemBT := gemObj["hooks"].(map[string]any)["BeforeTool"].(map[string]any)
	if gemBT["timeout"].(float64) != 240000 || gemBT["command"] != "telesense hook gemini before-tool" {
		t.Fatalf("unexpected Gemini BeforeTool hook: %v", gemBT)
	}

	// Verify Claude settings.json has PreToolUse hook (240s) with canonical subcommand.
	claudeRaw, _ := os.ReadFile(opts.TargetPaths()["claude_settings"])
	var claudeObj map[string]any
	if err := json.Unmarshal(claudeRaw, &claudeObj); err != nil {
		t.Fatalf("invalid Claude settings json: %v", err)
	}
	claudeHook := claudeObj["hooks"].(map[string]any)["PreToolUse"].(map[string]any)
	if claudeHook["timeout"].(float64) != 240 || claudeHook["command"] != "telesense hook claude pre-tool-use" {
		t.Fatalf("unexpected Claude PreToolUse hook: %v", claudeHook)
	}
	if strings.Contains(string(claudeRaw), "hook-dispatch") {
		t.Fatalf("Claude settings must not contain legacy hook-dispatch: %s", string(claudeRaw))
	}

	// Verify Codex hooks.json has PreToolUse hook (240s) with canonical subcommand.
	codexHooksRaw, _ := os.ReadFile(opts.TargetPaths()["codex_hooks"])
	var codexHooksObj map[string]any
	if err := json.Unmarshal(codexHooksRaw, &codexHooksObj); err != nil {
		t.Fatalf("invalid Codex hooks json: %v", err)
	}
	codexHook := codexHooksObj["hooks"].(map[string]any)["PreToolUse"].(map[string]any)
	if codexHook["timeout"].(float64) != 240 || codexHook["command"] != "telesense hook codex pre-tool-use" {
		t.Fatalf("unexpected Codex PreToolUse hook: %v", codexHook)
	}

	// Verify Codex config.toml parses cleanly and contains sentinel markers.
	codexTOML, _ := os.ReadFile(opts.TargetPaths()["codex_config"])
	if !strings.Contains(string(codexTOML), TOMLSentinelBegin) || !strings.Contains(string(codexTOML), TOMLSentinelEnd) {
		t.Fatalf("codex config missing sentinel markers")
	}
	var parsedTOML map[string]any
	if err := toml.Unmarshal(codexTOML, &parsedTOML); err != nil {
		t.Fatalf("codex config invalid TOML: %v", err)
	}

	// Verify AGENTS.md untouched and AGENTS.override.md has sentinel.
	agentsGot, _ := os.ReadFile(codexAgentsMD)
	if string(agentsGot) != origAgents {
		t.Fatalf("AGENTS.md must never be modified! got %q", string(agentsGot))
	}
	overrideGot, _ := os.ReadFile(opts.TargetPaths()["codex_agents"])
	if !strings.Contains(string(overrideGot), MDSentinelBegin) {
		t.Fatalf("AGENTS.override.md missing sentinel markers")
	}

	// Verify immutable .telesense.bak exists and Uncalibrate(false) cleans sentinel.
	if _, err := os.Stat(ompPath + BackupSuffix); err != nil {
		t.Fatalf("missing immutable backup: %v", err)
	}
	if _, err := Uncalibrate(opts, false); err != nil {
		t.Fatalf("Uncalibrate: %v", err)
	}
	afterCodex, _ := os.ReadFile(opts.TargetPaths()["codex_config"])
	if strings.Contains(string(afterCodex), TOMLSentinelBegin) {
		t.Fatalf("expected sentinel block removed by Uncalibrate")
	}

	// Verify Uncalibrate(true) restores original .telesense.bak content.
	if _, err := Calibrate(opts); err != nil {
		t.Fatalf("re-Calibrate: %v", err)
	}
	if _, err := Uncalibrate(opts, true); err != nil {
		t.Fatalf("Uncalibrate restoreBak: %v", err)
	}
	restored, _ := os.ReadFile(ompPath)
	if !strings.Contains(string(restored), `"other"`) || strings.Contains(string(restored), `"telesense"`) {
		t.Fatalf("expected backup restored without telesense, got %s", string(restored))
	}
}

func TestCalibrateGeminiReadsRuntimeJSON(t *testing.T) {
	home := t.TempDir()
	rtPath := filepath.Join(home, "runtime.json")
	if err := os.WriteFile(rtPath, []byte(`{"mcp_url":"http://127.0.0.1:9999/mcp"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := Options{HomeDir: home}
	if _, err := Calibrate(opts); err != nil {
		t.Fatalf("Calibrate: %v", err)
	}
	gemRaw, err := os.ReadFile(opts.TargetPaths()["gemini_settings"])
	if err != nil {
		t.Fatal(err)
	}
	var gemObj map[string]any
	if err := json.Unmarshal(gemRaw, &gemObj); err != nil {
		t.Fatal(err)
	}
	gemTS := gemObj["mcpServers"].(map[string]any)["telesense"].(map[string]any)
	if gemTS["httpUrl"] != "http://127.0.0.1:9999/mcp" {
		t.Fatalf("expected live mcp_url from runtime.json, got %v", gemTS["httpUrl"])
	}
	headers := gemTS["headers"].(map[string]any)
	if headers["Authorization"] != "Bearer $TELESENSE_TOKEN" {
		t.Fatalf("expected Authorization header, got %v", headers)
	}
}

func TestCalibrate_HardeningRegressions(t *testing.T) {
	home := t.TempDir()
	opts := Options{
		HomeDir:    home,
		HTTPURL:    "http://127.0.0.1:7420/mcp",
		MCPCommand: "/opt/My Apps/telesense",
		MCPArgs:    []string{"mcp-stdio", "--verbose"},
	}
	paths := opts.TargetPaths()

	// Pre-seed user hooks in Claude settings with mode 0640.
	if err := os.MkdirAll(filepath.Dir(paths["claude_settings"]), 0o755); err != nil {
		t.Fatal(err)
	}
	userClaude := `{"hooks":{"PreToolUse":[{"command":"user-linter check","timeout":10}]}}`
	if err := os.WriteFile(paths["claude_settings"], []byte(userClaude), 0o640); err != nil {
		t.Fatal(err)
	}

	if _, err := Calibrate(opts); err != nil {
		t.Fatalf("Calibrate: %v", err)
	}

	// Verify existing file mode preserved on claude_settings (0640) and new files default to 0600.
	if info, err := os.Stat(paths["claude_settings"]); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("expected claude_settings perm 0640, got %v (err=%v)", info.Mode().Perm(), err)
	}
	if info, err := os.Stat(paths["omp_mcp"]); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected new omp_mcp perm 0600, got %v (err=%v)", info.Mode().Perm(), err)
	}

	// Verify user hook preserved alongside quoted TeleSense hook.
	rawClaude, _ := os.ReadFile(paths["claude_settings"])
	var claudeObj map[string]any
	if err := json.Unmarshal(rawClaude, &claudeObj); err != nil {
		t.Fatal(err)
	}
	arr := claudeObj["hooks"].(map[string]any)["PreToolUse"].([]any)
	if len(arr) != 2 {
		t.Fatalf("expected 2 PreToolUse hooks (user + telesense), got %d: %s", len(arr), string(rawClaude))
	}
	tsHook := arr[1].(map[string]any)
	if tsHook["command"] != `"/opt/My Apps/telesense" hook claude pre-tool-use` {
		t.Fatalf("expected shell-quoted MCPCommand, got %v", tsHook["command"])
	}

	// Verify ALL MCPArgs are quoted in Codex config.toml.
	rawTOML, _ := os.ReadFile(paths["codex_config"])
	if !strings.Contains(string(rawTOML), `args = ["mcp-stdio", "--verbose"]`) {
		t.Fatalf("expected all MCPArgs in TOML, got:\n%s", string(rawTOML))
	}

	// Verify Uncalibrate(false) removes only TeleSense hook, keeping user hook.
	if _, err := Uncalibrate(opts, false); err != nil {
		t.Fatalf("Uncalibrate(false): %v", err)
	}
	rawClaudeAfter, _ := os.ReadFile(paths["claude_settings"])
	if !strings.Contains(string(rawClaudeAfter), "user-linter check") || strings.Contains(string(rawClaudeAfter), "hook claude pre-tool-use") {
		t.Fatalf("expected only telesense hook removed, got: %s", string(rawClaudeAfter))
	}

	// Verify Uncalibrate(true) returns non-ErrNotExist errors when reading .telesense.bak (e.g. dir at bak path).
	badBak := paths["omp_mcp"] + BackupSuffix
	_ = os.Remove(badBak)
	if err := os.Mkdir(badBak, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Uncalibrate(opts, true); err == nil {
		t.Fatal("expected error when .telesense.bak cannot be read")
	}
}

func TestCalibrate_ClaudeMCPAndHookEnv(t *testing.T) {
	home := t.TempDir()
	customTSHome := filepath.Join(home, "custom-telesense")
	t.Setenv("TELESENSE_HOME", customTSHome)

	opts := Options{
		HomeDir: home,
		HTTPURL: "http://127.0.0.1:7420/mcp",
	}
	if _, err := Calibrate(opts); err != nil {
		t.Fatalf("Calibrate: %v", err)
	}
	paths := opts.TargetPaths()

	// Verify Claude settings.json has mcpServers.telesense with $TELESENSE_TOKEN placeholder and hook env.
	rawClaude, err := os.ReadFile(paths["claude_settings"])
	if err != nil {
		t.Fatal(err)
	}
	var claudeObj map[string]any
	if err := json.Unmarshal(rawClaude, &claudeObj); err != nil {
		t.Fatal(err)
	}
	claudeTS := claudeObj["mcpServers"].(map[string]any)["telesense"].(map[string]any)
	if claudeTS["type"] != "http" || claudeTS["url"] != "http://127.0.0.1:7420/mcp" {
		t.Fatalf("unexpected Claude mcpServers.telesense: %v", claudeTS)
	}
	claudeHeaders := claudeTS["headers"].(map[string]any)
	if claudeHeaders["Authorization"] != "Bearer $TELESENSE_TOKEN" {
		t.Fatalf("expected Authorization Bearer $TELESENSE_TOKEN, got %v", claudeHeaders)
	}
	claudeHook := claudeObj["hooks"].(map[string]any)["PreToolUse"].(map[string]any)
	claudeEnv := claudeHook["env"].(map[string]any)
	if claudeEnv["TELESENSE_HOME"] != customTSHome {
		t.Fatalf("expected TELESENSE_HOME=%q in Claude hook env, got %v", customTSHome, claudeEnv)
	}

	// Verify Uncalibrate(false) removes mcpServers.telesense from Claude settings.json.
	if _, err := Uncalibrate(opts, false); err != nil {
		t.Fatalf("Uncalibrate(false): %v", err)
	}
	rawClaudeAfter, _ := os.ReadFile(paths["claude_settings"])
	var claudeAfter map[string]any
	if err := json.Unmarshal(rawClaudeAfter, &claudeAfter); err != nil {
		t.Fatal(err)
	}
	if _, exists := claudeAfter["mcpServers"].(map[string]any)["telesense"]; exists {
		t.Fatalf("expected mcpServers.telesense removed on Uncalibrate, got %s", string(rawClaudeAfter))
	}
}

func TestRunBoundedTimeoutNoHang(t *testing.T) {
	script := filepath.Join(t.TempDir(), "hang.sh")
	body := "#!/bin/sh\nsleep 15 &\necho started\nsleep 15\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := RunBounded(context.Background(), script, nil, 200*time.Millisecond, 1024)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "probe timeout") {
		t.Fatalf("expected probe timeout error, got %v", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("RunBounded hung too long on timeout: %s", elapsed)
	}
}
