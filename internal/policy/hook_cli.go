package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lustresense/telesense/internal/core"
)

// MaxApprovalWait is strictly below the 240s harness hook timeout.
const MaxApprovalWait = 220 * time.Second

// ApprovalFunc asks an operator whether a Tier 2 risky operation should proceed.
// Returning (true, nil) approves the call; anything else denies it.
type ApprovalFunc func(ctx context.Context, req ToolRequest, cls Classification) (bool, error)

// RunHookCLI implements `telesense hook <harness> <event>`.
// It always returns 0 (fail-closed via explicit deny JSON on timeout/error/panic).
func RunHookCLI(harness, event string, stdin io.Reader, stdout io.Writer, approveFn ApprovalFunc) int {
	h := strings.ToLower(strings.TrimSpace(harness))
	ev := strings.ToLower(strings.TrimSpace(event))

	defer func() {
		if r := recover(); r != nil {
			_ = writeDenyJSON(stdout, h, fmt.Sprintf("hook panic: %v", r))
		}
	}()

	if h == "agy" && ev == "session-start" {
		return writeAgySessionStart(stdout, stdin)
	}

	raw, err := io.ReadAll(io.LimitReader(stdin, 4<<20))
	if err != nil {
		_ = writeDenyJSON(stdout, h, fmt.Sprintf("read stdin failed: %v", err))
		return 0
	}

	req, err := parseHookInput(h, raw)
	if err != nil {
		_ = writeDenyJSON(stdout, h, fmt.Sprintf("invalid hook payload: %v", err))
		return 0
	}

	cls := ClassifyTool(req)
	switch cls.Decision {
	case DecisionAllow:
		_ = writeAllowJSON(stdout, h)
		return 0
	case DecisionDeny:
		_ = writeDenyJSON(stdout, h, cls.Reason)
		return 0
	case DecisionApprove:
		if approveFn == nil {
			_ = writeDenyJSON(stdout, h, cls.Reason+" (no approval handler)")
			return 0
		}
		ctx, cancel := context.WithTimeout(context.Background(), MaxApprovalWait)
		defer cancel()

		type result struct {
			approved bool
			err      error
		}
		ch := make(chan result, 1)
		go func() {
			defer func() {
				if r := recover(); r != nil {
					ch <- result{false, fmt.Errorf("approval panic: %v", r)}
				}
			}()
			ok, err := approveFn(ctx, req, cls)
			ch <- result{ok, err}
		}()

		select {
		case <-ctx.Done():
			_ = writeDenyJSON(stdout, h, fmt.Sprintf("approval timed out after %s: %s", MaxApprovalWait, cls.Reason))
			return 0
		case res := <-ch:
			if res.err != nil {
				_ = writeDenyJSON(stdout, h, fmt.Sprintf("approval error: %v", res.err))
				return 0
			}
			if !res.approved {
				_ = writeDenyJSON(stdout, h, "denied by operator: "+cls.Reason)
				return 0
			}
			_ = writeAllowJSON(stdout, h)
			return 0
		}
	default:
		_ = writeDenyJSON(stdout, h, "unknown policy decision")
		return 0
	}
}

type agySessionStartPayload struct {
	InjectSteps []agyInjectStep `json:"injectSteps"`
}

type agyInjectStep struct {
	SystemMessage agySystemMessage `json:"systemMessage"`
}

type agySystemMessage struct {
	SystemMessage string `json:"systemMessage"`
}

func resolveTelesenseHome() string {
	if h, err := core.ResolveHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		return h
	}
	return ".telesense"
}

func buildAgyBootstrapHeader(rootDir string) string {
	skillsRoot := filepath.ToSlash(filepath.Join(rootDir, "skills")) + "/"
	memoriesRoot := filepath.ToSlash(filepath.Join(rootDir, "memories")) + "/"
	return fmt.Sprintf(
		"TELESENSE NATIVE PERSONA & MEMORY BOOTSTRAP (LIVE SYNC WITH ~/.telesense). "+
			"Follow RULES.md, SOUL.md, memories/MEMORY.md, and memories/USER.md faithfully. "+
			"Load skills on demand by reading SKILL.md under %s, "+
			"persist durable learnings under %s, and obey TeleSense PreToolUse policy gates.",
		skillsRoot,
		memoriesRoot,
	)
}

// BuildAgySessionStartJSON builds the canonical AGY SessionStart hook JSON payload
// from rootDir (~/.telesense) using core.LoadRules, core.RenderLockedRulesBlock,
// core.ListSkillsIndex, and core.AssembleContextWithMeta so L0..L4 match byte-for-byte.
func BuildAgySessionStartJSON(rootDir string, extraContext string) ([]byte, error) {
	rules, _ := core.LoadRules(rootDir)
	lockedBlock, _ := core.RenderLockedRulesBlock(rootDir, rules)
	skills := core.ListSkillsIndex(rootDir)

	var frozenMem, frozenUser string
	if raw, err := readRegularFileCapped(filepath.Join(rootDir, "memories", "MEMORY.md"), core.MaxMemoryMDBytes); err == nil {
		frozenMem = string(raw)
	}
	if raw, err := readRegularFileCapped(filepath.Join(rootDir, "memories", "USER.md"), core.MaxUserMDBytes); err == nil {
		frozenUser = string(raw)
	}

	turnEphemeral := buildAgyBootstrapHeader(rootDir)
	if extra := strings.TrimSpace(extraContext); extra != "" {
		turnEphemeral += "\n\n=== SESSION CONTEXT ===\n" + extra
	}

	res, err := core.AssembleContextWithMeta(core.ContextConfig{
		HomeDir:           rootDir,
		LockedRulesBlock:  lockedBlock,
		SkillsIndex:       strings.Join(skills, ", "),
		FrozenMemoryMD:    frozenMem,
		FrozenUserMD:      frozenUser,
		HasFrozenMemories: true,
		TurnEphemeral:     turnEphemeral,
	})
	if err != nil {
		return nil, err
	}

	payload := agySessionStartPayload{
		InjectSteps: []agyInjectStep{
			{
				SystemMessage: agySystemMessage{
					SystemMessage: res.Prompt,
				},
			},
		},
	}
	return json.Marshal(payload)
}

func writeAgySessionStart(stdout io.Writer, stdin io.Reader) int {
	var extra string
	if stdin != nil {
		if raw, err := io.ReadAll(io.LimitReader(stdin, 64<<10)); err == nil && len(bytesTrimSpace(raw)) > 0 {
			var payload map[string]any
			if json.Unmarshal(raw, &payload) == nil {
				if s, ok := payload["system_message"].(string); ok && strings.TrimSpace(s) != "" {
					extra = s
				} else if s, ok := payload["message"].(string); ok && strings.TrimSpace(s) != "" {
					extra = s
				}
			}
		}
	}

	data, err := BuildAgySessionStartJSON(resolveTelesenseHome(), extra)
	if err != nil {
		fallback := agySessionStartPayload{
			InjectSteps: []agyInjectStep{
				{SystemMessage: agySystemMessage{SystemMessage: "TeleSense policy gate active."}},
			},
		}
		data, _ = json.Marshal(fallback)
	}
	_, _ = stdout.Write(append(data, '\n'))
	return 0
}

func readRegularFileCapped(path string, maxBytes int64) ([]byte, error) {
	parentDir := filepath.Dir(path)
	if parentInfo, err := os.Lstat(parentDir); err == nil {
		if parentInfo.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("symlink parent dir rejected: %s", parentDir)
		}
	} else {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("symlink rejected: %s", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("non-regular file: %s", path)
	}
	f, err := openRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("non-regular file: %s", path)
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func parseHookInput(harness string, raw []byte) (ToolRequest, error) {
	trimmed := bytesTrimSpace(raw)
	if len(trimmed) == 0 {
		return ToolRequest{}, fmt.Errorf("empty hook payload")
	}
	var payload map[string]any
	if err := json.Unmarshal(trimmed, &payload); err != nil {
		return ToolRequest{}, err
	}

	req := ToolRequest{
		Harness:  harness,
		RawInput: string(trimmed),
	}

	for _, k := range []string{"tool_name", "toolName", "tool", "name"} {
		if v, ok := payload[k].(string); ok && v != "" {
			req.ToolName = v
			break
		}
	}

	// Never trust brainstorm_mode or local_host_kind from stdin JSON payload.
	applyEnvPolicyContext(&req)

	// Prioritize nested tool_input/input/arguments over top-level while collecting all command candidates.
	for _, k := range []string{"tool_input", "toolInput", "input", "arguments", "args", "parameters"} {
		if sub, ok := payload[k].(map[string]any); ok {
			extractFields(sub, &req)
		}
	}
	extractFields(payload, &req)
	return req, nil
}

func applyEnvPolicyContext(req *ToolRequest) {
	if v, ok := os.LookupEnv("TELESENSE_BRAINSTORM_MODE"); ok {
		lv := strings.ToLower(strings.TrimSpace(v))
		req.BrainstormMode = lv == "1" || lv == "true" || lv == "yes" || lv == "on"
	}
	if v, ok := os.LookupEnv("TELESENSE_HOST_KIND"); ok {
		req.LocalHostKind = strings.TrimSpace(v)
	}
}

func addCommandCandidate(req *ToolRequest, v string) {
	if v == "" {
		return
	}
	if req.Command == "" {
		req.Command = v
	}
	for _, existing := range req.CommandCandidates {
		if existing == v {
			return
		}
	}
	req.CommandCandidates = append(req.CommandCandidates, v)
}

func extractFields(m map[string]any, req *ToolRequest) {
	for _, k := range []string{"command", "cmd", "script", "CommandLine", "command_line"} {
		if v, ok := m[k].(string); ok && v != "" {
			addCommandCandidate(req, v)
		}
	}
	for _, k := range []string{"path", "file_path", "filePath", "target_file", "targetFile", "AbsolutePath", "Cwd", "cwd"} {
		if v, ok := m[k].(string); ok && v != "" {
			req.Paths = append(req.Paths, v)
		}
	}
	for _, k := range []string{"paths", "file_paths"} {
		if arr, ok := m[k].([]any); ok {
			for _, item := range arr {
				if s, ok := item.(string); ok && s != "" {
					req.Paths = append(req.Paths, s)
				}
			}
		}
	}
	if arr, ok := m["args"].([]any); ok {
		for _, item := range arr {
			if s, ok := item.(string); ok {
				req.Args = append(req.Args, s)
			}
		}
	}
}

func writeAllowJSON(w io.Writer, harness string) error {
	var resp map[string]any
	switch harness {
	case "claude":
		resp = map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":      "PreToolUse",
				"permissionDecision": "allow",
			},
		}
	case "gemini":
		resp = map[string]any{"decision": "allow"}
	case "codex":
		resp = map[string]any{"decision": "allow"}
	case "agy":
		resp = map[string]any{"decision": "allow"}
	default:
		resp = map[string]any{"decision": "allow"}
	}
	return json.NewEncoder(w).Encode(resp)
}

func writeDenyJSON(w io.Writer, harness, reason string) error {
	var resp map[string]any
	switch harness {
	case "claude":
		resp = map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":            "PreToolUse",
				"permissionDecision":       "deny",
				"permissionDecisionReason": reason,
			},
		}
	case "gemini":
		resp = map[string]any{"decision": "deny", "reason": reason}
	case "codex":
		resp = map[string]any{"decision": "deny", "reason": reason}
	case "agy":
		resp = map[string]any{"decision": "deny", "reason": reason}
	default:
		resp = map[string]any{"decision": "deny", "reason": reason}
	}
	return json.NewEncoder(w).Encode(resp)
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}
