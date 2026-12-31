package calibrate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/lustresense/telesense/internal/core"
)

// Options configures calibration paths and endpoints.
type Options struct {
	HomeDir       string
	TelesenseHome string
	HTTPURL       string // e.g. http://127.0.0.1:7420/mcp
	MCPCommand    string // e.g. telesense
	MCPArgs       []string
	AGENTSBody    string
}

// Result reports which files were created or updated during calibration.
type Result struct {
	PatchedFiles []string `json:"patched_files"`
	BackupsMade  []string `json:"backups_made"`
}

func resolveGeminiHTTPURL(homeDir, tsHome, explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	var candidates []string
	if strings.TrimSpace(tsHome) != "" {
		candidates = append(candidates, filepath.Join(tsHome, "runtime.json"))
	}
	candidates = append(candidates,
		filepath.Join(homeDir, "runtime.json"),
		filepath.Join(homeDir, ".telesense", "runtime.json"),
	)
	for _, p := range candidates {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var rf struct {
			MCPURL string `json:"mcp_url"`
		}
		if err := json.Unmarshal(stripUTF8BOM(raw), &rf); err == nil {
			if u := strings.TrimSpace(rf.MCPURL); u != "" {
				return u
			}
		}
	}
	return "http://127.0.0.1:7420/mcp"
}

func (o Options) normalized() (Options, error) {
	if o.HomeDir == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return o, err
		}
		o.HomeDir = h
		if strings.TrimSpace(o.TelesenseHome) == "" {
			if resolved, err := core.ResolveHomeDir(); err == nil && strings.TrimSpace(resolved) != "" {
				o.TelesenseHome = resolved
			}
		}
	}
	o.HTTPURL = resolveGeminiHTTPURL(o.HomeDir, o.TelesenseHome, o.HTTPURL)
	if o.MCPCommand == "" {
		o.MCPCommand = "telesense"
	}
	if len(o.MCPArgs) == 0 {
		o.MCPArgs = []string{"mcp-stdio"}
	}
	if o.AGENTSBody == "" {
		o.AGENTSBody = "## Telesense Integration\nTelesense manages MCP tools and workspace context for this harness."
	}
	return o, nil
}

// TargetPaths returns all config paths managed by Calibrate.
func (o Options) TargetPaths() map[string]string {
	return map[string]string{
		"omp_mcp":         filepath.Join(o.HomeDir, ".omp", "agent", "mcp.json"),
		"agy_mcp":         filepath.Join(o.HomeDir, ".gemini", "config", "mcp_config.json"),
		"agy_hooks":       filepath.Join(o.HomeDir, ".gemini", "config", "hooks.json"),
		"gemini_settings": filepath.Join(o.HomeDir, ".gemini", "settings.json"),
		"claude_settings": filepath.Join(o.HomeDir, ".claude", "settings.json"),
		"codex_hooks":     filepath.Join(o.HomeDir, ".codex", "hooks.json"),
		"codex_config":    filepath.Join(o.HomeDir, ".codex", "config.toml"),
		"codex_agents":    filepath.Join(o.HomeDir, ".codex", "AGENTS.override.md"),
	}
}

func existingFileMode(path string, defaultMode os.FileMode) os.FileMode {
	if info, err := os.Stat(path); err == nil {
		return info.Mode().Perm()
	}
	return defaultMode
}

func shellQuoteIfNeeded(cmd string) string {
	if strings.ContainsAny(cmd, " \t\r\n$`\"'\\;&|<>()") {
		if len(cmd) >= 2 && strings.HasPrefix(cmd, `"`) && strings.HasSuffix(cmd, `"`) && !strings.ContainsAny(cmd[1:len(cmd)-1], "\"$`\\\r\n") {
			return cmd
		}
		escaped := strings.ReplaceAll(cmd, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		escaped = strings.ReplaceAll(escaped, "$", `\$`)
		escaped = strings.ReplaceAll(escaped, "`", "\\`")
		escaped = strings.ReplaceAll(escaped, "\r", "")
		escaped = strings.ReplaceAll(escaped, "\n", "")
		return `"` + escaped + `"`
	}
	return cmd
}

func isTeleSenseHookEntry(entry any, harness, event, mcpCmd string) bool {
	m, ok := entry.(map[string]any)
	if !ok {
		return false
	}
	cmd, _ := m["command"].(string)
	if cmd == "" {
		return false
	}
	quoted := shellQuoteIfNeeded(mcpCmd)
	suffix := " hook " + harness + " " + event
	return cmd == quoted+suffix || cmd == mcpCmd+suffix || (strings.Contains(cmd, suffix) && strings.Contains(strings.ToLower(cmd), "telesense"))
}

func upsertHookEntry(hooks map[string]any, key string, entry map[string]any, isOurs func(any) bool) {
	existing, ok := hooks[key]
	if !ok || existing == nil {
		hooks[key] = entry
		return
	}
	switch v := existing.(type) {
	case map[string]any:
		if isOurs(v) {
			hooks[key] = entry
		} else {
			hooks[key] = []any{v, entry}
		}
	case []any:
		out := make([]any, 0, len(v)+1)
		replaced := false
		for _, el := range v {
			if isOurs(el) {
				if !replaced {
					out = append(out, entry)
					replaced = true
				}
				continue
			}
			out = append(out, el)
		}
		if !replaced {
			out = append(out, entry)
		}
		hooks[key] = out
	default:
		hooks[key] = []any{existing, entry}
	}
}

func removeHookEntry(hooks map[string]any, key string, isOurs func(any) bool) {
	existing, ok := hooks[key]
	if !ok || existing == nil {
		return
	}
	switch v := existing.(type) {
	case map[string]any:
		if isOurs(v) {
			delete(hooks, key)
		}
	case []any:
		out := make([]any, 0, len(v))
		for _, el := range v {
			if !isOurs(el) {
				out = append(out, el)
			}
		}
		if len(out) == 0 {
			delete(hooks, key)
		} else {
			hooks[key] = out
		}
	}
}

func mergeJSONFile(path string, mutate func(root map[string]any)) (backedUp bool, err error) {
	backedUp, err = EnsureImmutableBackup(path)
	if err != nil {
		return false, err
	}
	perm := existingFileMode(path, 0o600)
	root := make(map[string]any)
	if raw, readErr := os.ReadFile(path); readErr == nil {
		raw = stripUTF8BOM(raw)
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &root); err != nil {
				return backedUp, fmt.Errorf("parse %s: %w", path, err)
			}
		}
	} else if !os.IsNotExist(readErr) {
		return backedUp, readErr
	}

	mutate(root)

	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return backedUp, err
	}
	out = append(out, '\n')
	return backedUp, writeFileAtomicNoBOM(path, out, perm)
}

func ensureMap(parent map[string]any, key string) map[string]any {
	if existing, ok := parent[key].(map[string]any); ok && existing != nil {
		return existing
	}
	m := make(map[string]any)
	parent[key] = m
	return m
}

// Calibrate non-destructively patches all supported harness configs with immutable
// .telesense.bak backups, strict UTF-8 no-BOM JSON merges, TOML sentinel blocks,
// and Codex AGENTS.override.md sentinel sync (leaving AGENTS.md untouched).
func Calibrate(opts Options) (*Result, error) {
	opts, err := opts.normalized()
	if err != nil {
		return nil, err
	}
	paths := opts.TargetPaths()
	res := &Result{}

	record := func(p string, bak bool) {
		res.PatchedFiles = append(res.PatchedFiles, p)
		if bak {
			res.BackupsMade = append(res.BackupsMade, p+BackupSuffix)
		}
	}

	quotedCmd := shellQuoteIfNeeded(opts.MCPCommand)
	var hookEnv map[string]any
	if tsHome := strings.TrimSpace(os.Getenv("TELESENSE_HOME")); tsHome != "" {
		hookEnv = map[string]any{"TELESENSE_HOME": tsHome}
	} else if tsHome := strings.TrimSpace(opts.TelesenseHome); tsHome != "" {
		defaultHome := filepath.Join(opts.HomeDir, ".telesense")
		if filepath.Clean(tsHome) != filepath.Clean(defaultHome) {
			hookEnv = map[string]any{"TELESENSE_HOME": tsHome}
		}
	}
	stdioEntry := map[string]any{
		"command": opts.MCPCommand,
		"args":    opts.MCPArgs,
	}
	if len(hookEnv) > 0 {
		stdioEntry["env"] = hookEnv
	}
	withHookEnv := func(entry map[string]any) map[string]any {
		if len(hookEnv) > 0 {
			entry["env"] = hookEnv
		}
		return entry
	}

	// 1. OMP ~/.omp/agent/mcp.json (strict UTF-8 NO BOM)
	if bak, err := mergeJSONFile(paths["omp_mcp"], func(root map[string]any) {
		servers := ensureMap(root, "mcpServers")
		servers["telesense"] = stdioEntry
	}); err != nil {
		return nil, err
	} else {
		record(paths["omp_mcp"], bak)
	}

	// 2. AGY ~/.gemini/config/mcp_config.json -> telesense mcp-stdio
	if bak, err := mergeJSONFile(paths["agy_mcp"], func(root map[string]any) {
		servers := ensureMap(root, "mcpServers")
		servers["telesense"] = stdioEntry
	}); err != nil {
		return nil, err
	} else {
		record(paths["agy_mcp"], bak)
	}

	// 3. AGY ~/.gemini/config/hooks.json (named-rule-map array schema matching agy-tg/systemd/hooks.json.example)
	if bak, err := mergeJSONFile(paths["agy_hooks"], func(root map[string]any) {
		root["telesense"] = map[string]any{
			"SessionStart": []any{
				withHookEnv(map[string]any{
					"type":    "command",
					"command": quotedCmd + " hook agy session-start",
					"timeout": 15,
				}),
			},
			"PreToolUse": []any{
				withHookEnv(map[string]any{
					"type":    "command",
					"command": quotedCmd + " hook agy pre-tool-use",
					"timeout": 240,
				}),
			},
		}
	}); err != nil {
		return nil, err
	} else {
		record(paths["agy_hooks"], bak)
	}

	// 4. Gemini ~/.gemini/settings.json (httpUrl + Bearer auth header + BeforeTool hook, timeout: 240000 ms)
	if bak, err := mergeJSONFile(paths["gemini_settings"], func(root map[string]any) {
		servers := ensureMap(root, "mcpServers")
		servers["telesense"] = map[string]any{
			"httpUrl": opts.HTTPURL,
			"headers": map[string]any{
				"Authorization": "Bearer $TELESENSE_TOKEN",
			},
			"timeout": 240000,
		}
		hooks := ensureMap(root, "hooks")
		upsertHookEntry(hooks, "BeforeTool", withHookEnv(map[string]any{
			"command": quotedCmd + " hook gemini before-tool",
			"timeout": 240000,
		}), func(entry any) bool {
			return isTeleSenseHookEntry(entry, "gemini", "before-tool", opts.MCPCommand)
		})
		delete(hooks, "telesense")
	}); err != nil {
		return nil, err
	} else {
		record(paths["gemini_settings"], bak)
	}

	// 5. Claude ~/.claude/settings.json (PreToolUse hook, timeout: 240 seconds + optional http mcpServers)
	if bak, err := mergeJSONFile(paths["claude_settings"], func(root map[string]any) {
		if opts.HTTPURL != "" {
			servers := ensureMap(root, "mcpServers")
			servers["telesense"] = map[string]any{
				"type": "http",
				"url":  opts.HTTPURL,
				"headers": map[string]any{
					"Authorization": "Bearer $TELESENSE_TOKEN",
				},
			}
		}
		hooks := ensureMap(root, "hooks")
		upsertHookEntry(hooks, "PreToolUse", withHookEnv(map[string]any{
			"command": quotedCmd + " hook claude pre-tool-use",
			"timeout": 240,
		}), func(entry any) bool {
			return isTeleSenseHookEntry(entry, "claude", "pre-tool-use", opts.MCPCommand)
		})
		delete(hooks, "telesense")
	}); err != nil {
		return nil, err
	} else {
		record(paths["claude_settings"], bak)
	}

	// 6. Codex ~/.codex/hooks.json (PreToolUse hook, timeout: 240 seconds)
	if bak, err := mergeJSONFile(paths["codex_hooks"], func(root map[string]any) {
		hooks := ensureMap(root, "hooks")
		upsertHookEntry(hooks, "PreToolUse", withHookEnv(map[string]any{
			"command": quotedCmd + " hook codex pre-tool-use",
			"timeout": 240,
		}), func(entry any) bool {
			return isTeleSenseHookEntry(entry, "codex", "pre-tool-use", opts.MCPCommand)
		})
		delete(hooks, "telesense")
	}); err != nil {
		return nil, err
	} else {
		record(paths["codex_hooks"], bak)
	}

	// 7. Codex ~/.codex/config.toml (TOML sentinel block + toml.Unmarshal validation)
	codexCfg := paths["codex_config"]
	bak, err := EnsureImmutableBackup(codexCfg)
	if err != nil {
		return nil, err
	}
	codexCfgPerm := existingFileMode(codexCfg, 0o600)
	existingTOML := ""
	if b, readErr := os.ReadFile(codexCfg); readErr == nil {
		existingTOML = string(stripUTF8BOM(b))
	} else if !os.IsNotExist(readErr) {
		return nil, readErr
	}
	quotedArgs := make([]string, len(opts.MCPArgs))
	for i, a := range opts.MCPArgs {
		quotedArgs[i] = fmt.Sprintf("%q", a)
	}
	managedTOML := fmt.Sprintf("[mcp_servers.telesense]\ncommand = %q\nargs = [%s]\n", opts.MCPCommand, strings.Join(quotedArgs, ", "))
	updatedTOML := UpsertSentinelBlock(existingTOML, TOMLSentinelBegin, TOMLSentinelEnd, managedTOML)
	if err := ValidateTOML([]byte(updatedTOML)); err != nil {
		return nil, err
	}
	if err := writeFileAtomicNoBOM(codexCfg, []byte(updatedTOML), codexCfgPerm); err != nil {
		return nil, err
	}
	record(codexCfg, bak)

	// 8. Codex ~/.codex/AGENTS.override.md (NEVER touches ~/.codex/AGENTS.md!)
	agentsOverride := paths["codex_agents"]
	bak, err = EnsureImmutableBackup(agentsOverride)
	if err != nil {
		return nil, err
	}
	agentsPerm := existingFileMode(agentsOverride, 0o600)
	existingMD := ""
	if b, readErr := os.ReadFile(agentsOverride); readErr == nil {
		existingMD = string(stripUTF8BOM(b))
	} else if !os.IsNotExist(readErr) {
		return nil, readErr
	}
	updatedMD := UpsertSentinelBlock(existingMD, MDSentinelBegin, MDSentinelEnd, opts.AGENTSBody)
	if err := writeFileAtomicNoBOM(agentsOverride, []byte(updatedMD), agentsPerm); err != nil {
		return nil, err
	}
	record(agentsOverride, bak)

	return res, nil
}

// Uncalibrate reverses calibration changes. When restoreBak is true, files with
// .telesense.bak are restored verbatim; otherwise only Telesense-managed keys/blocks are removed.
func Uncalibrate(opts Options, restoreBak bool) ([]string, error) {
	opts, err := opts.normalized()
	if err != nil {
		return nil, err
	}
	paths := opts.TargetPaths()
	var touched []string

	restoreOrClean := func(p string, clean func() error) error {
		if restoreBak {
			bakPath := p + BackupSuffix
			data, err := os.ReadFile(bakPath)
			if err == nil {
				perm := existingFileMode(p, 0o600)
				if err := writeFileAtomicNoBOM(p, data, perm); err != nil {
					return err
				}
				touched = append(touched, p)
				return nil
			}
			if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("read backup %s: %w", bakPath, err)
			}
		}
		if err := clean(); err != nil {
			return err
		}
		touched = append(touched, p)
		return nil
	}

	mutateJSON := func(p string, mutate func(root map[string]any)) error {
		return restoreOrClean(p, func() error {
			raw, err := os.ReadFile(p)
			if os.IsNotExist(err) {
				return nil
			}
			if err != nil {
				return err
			}
			perm := existingFileMode(p, 0o600)
			var root map[string]any
			if err := json.Unmarshal(stripUTF8BOM(raw), &root); err != nil {
				return err
			}
			mutate(root)
			out, err := json.MarshalIndent(root, "", "  ")
			if err != nil {
				return err
			}
			return writeFileAtomicNoBOM(p, append(out, '\n'), perm)
		})
	}

	for _, item := range []struct {
		path   string
		mutate func(root map[string]any)
	}{
		{paths["omp_mcp"], func(root map[string]any) {
			if sub, ok := root["mcpServers"].(map[string]any); ok {
				delete(sub, "telesense")
			}
		}},
		{paths["agy_mcp"], func(root map[string]any) {
			if sub, ok := root["mcpServers"].(map[string]any); ok {
				delete(sub, "telesense")
			}
		}},
		{paths["agy_hooks"], func(root map[string]any) {
			delete(root, "telesense")
			removeHookEntry(root, "SessionStart", func(entry any) bool {
				return isTeleSenseHookEntry(entry, "agy", "session-start", opts.MCPCommand)
			})
			removeHookEntry(root, "PreToolUse", func(entry any) bool {
				return isTeleSenseHookEntry(entry, "agy", "pre-tool-use", opts.MCPCommand)
			})
		}},
		{paths["gemini_settings"], func(root map[string]any) {
			if sub, ok := root["mcpServers"].(map[string]any); ok {
				delete(sub, "telesense")
			}
			if sub, ok := root["hooks"].(map[string]any); ok {
				delete(sub, "telesense")
				removeHookEntry(sub, "BeforeTool", func(entry any) bool {
					return isTeleSenseHookEntry(entry, "gemini", "before-tool", opts.MCPCommand)
				})
			}
		}},
		{paths["claude_settings"], func(root map[string]any) {
			if sub, ok := root["mcpServers"].(map[string]any); ok {
				delete(sub, "telesense")
			}
			if sub, ok := root["hooks"].(map[string]any); ok {
				delete(sub, "telesense")
				removeHookEntry(sub, "PreToolUse", func(entry any) bool {
					return isTeleSenseHookEntry(entry, "claude", "pre-tool-use", opts.MCPCommand)
				})
			}
		}},
		{paths["codex_hooks"], func(root map[string]any) {
			if sub, ok := root["hooks"].(map[string]any); ok {
				delete(sub, "telesense")
				removeHookEntry(sub, "PreToolUse", func(entry any) bool {
					return isTeleSenseHookEntry(entry, "codex", "pre-tool-use", opts.MCPCommand)
				})
			}
		}},
	} {
		if err := mutateJSON(item.path, item.mutate); err != nil {
			return touched, err
		}
	}

	if err := restoreOrClean(paths["codex_config"], func() error {
		p := paths["codex_config"]
		raw, err := os.ReadFile(p)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		perm := existingFileMode(p, 0o600)
		updated, changed := RemoveSentinelBlock(string(raw), TOMLSentinelBegin, TOMLSentinelEnd)
		if !changed {
			return nil
		}
		if strings.TrimSpace(updated) != "" {
			if err := ValidateTOML([]byte(updated)); err != nil {
				return err
			}
		}
		return writeFileAtomicNoBOM(p, []byte(updated), perm)
	}); err != nil {
		return touched, err
	}

	if err := restoreOrClean(paths["codex_agents"], func() error {
		p := paths["codex_agents"]
		raw, err := os.ReadFile(p)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		perm := existingFileMode(p, 0o600)
		updated, changed := RemoveSentinelBlock(string(raw), MDSentinelBegin, MDSentinelEnd)
		if !changed {
			return nil
		}
		return writeFileAtomicNoBOM(p, []byte(updated), perm)
	}); err != nil {
		return touched, err
	}

	return touched, nil
}
