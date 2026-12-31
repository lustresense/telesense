package omp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lustresense/telesense/internal/driver"
)

const DriverName = "omp"

// Driver implements the native OMP (Oh My Pi) persistent RPC-UI driver.
type Driver struct{}

// New returns a new OMP driver instance.
func New() *Driver { return &Driver{} }

func (d *Driver) Name() string { return DriverName }

func (d *Driver) Capabilities() driver.Capabilities {
	return driver.Capabilities{
		Name:               DriverName,
		DisplayName:        "OMP",
		Mode:               driver.ModePersistentStream,
		BinaryName:         "omp",
		SupportsResume:     true,
		SupportsMCP:        true,
		SupportsHooks:      false,
		SupportsStreaming:  true,
		SupportsCancel:     true,
		SupportsCleanup:    true,
		SupportsUIRequests: true,
		MidTurnMode:        driver.MidTurnNativeSteer,
	}
}

// BuildArgs builds the CLI invocation for omp --mode rpc-ui --approval-mode write.
func (d *Driver) BuildArgs(req driver.SpawnRequest) []string {
	args := []string{"--mode", "rpc-ui"}
	if req.ApprovalMode != "" {
		args = append(args, "--approval-mode", req.ApprovalMode)
	}
	if req.Model != "" {
		args = append(args, "--model", req.Model)
	}
	if req.Resume && req.SessionID != "" {
		args = append(args, "--resume", req.SessionID)
	}
	if req.MCPConfigPath != "" {
		args = append(args, "--mcp-config", req.MCPConfigPath)
	}
	if strings.TrimSpace(req.SystemPrompt) != "" {
		args = append(args, "--append-system-prompt", req.SystemPrompt)
	}
	args = append(args, req.ExtraArgs...)
	return args
}

func (d *Driver) Start(ctx context.Context, req driver.SpawnRequest, sink driver.AbsorbSink) (driver.SessionHandle, error) {
	bin, err := driver.ResolveBinary(req.BinaryPath, "omp")
	if err != nil {
		return nil, err
	}
	args := d.BuildArgs(req)
	encodePrompt := func(prompt string) ([]byte, error) {
		return driver.MarshalJSONLine(map[string]any{
			"type":    "prompt",
			"message": prompt,
		})
	}
	encodeUI := func(requestID string, payload map[string]any) ([]byte, error) {
		msg := map[string]any{
			"type": "extension_ui_response",
			"id":   requestID,
		}
		for k, v := range payload {
			msg[k] = v
		}
		return driver.MarshalJSONLine(msg)
	}
	ps, err := driver.StartProcessSession(ctx, bin, args, req, d.ParseLine, encodePrompt, encodeUI, sink)
	if err != nil {
		return nil, err
	}
	if req.Prompt != "" {
		if err := ps.SendPrompt(ctx, req.Prompt); err != nil {
			_ = ps.Close()
			return nil, err
		}
	}
	return ps, nil
}

func (d *Driver) RunTurn(ctx context.Context, req driver.SpawnRequest, sink driver.AbsorbSink) (*driver.TurnEvent, error) {
	h, err := d.Start(ctx, req, sink)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	var waitErr error
	if ps, ok := h.(*driver.ProcessSession); ok {
		waitErr = ps.WaitTurn(ctx)
		if res := ps.LastResult(); res != nil {
			return res, waitErr
		}
	} else {
		waitErr = h.Wait(ctx)
	}
	return &driver.TurnEvent{
		Type:      driver.EventTurnResult,
		SessionID: h.SessionID(),
		Timestamp: time.Now().UTC(),
	}, waitErr
}

// Cleanup removes native OMP session files (.jsonl and matching artifact
// directory) for sessionID inside $PI_CODING_AGENT_DIR/sessions (default
// ~/.omp/agent/sessions) once the transcript has been absorbed into hub.db.
func (d *Driver) Cleanup(ctx context.Context, _ string, sessionID string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	id := strings.TrimSpace(sessionID)
	if id == "" {
		return nil
	}
	if strings.ContainsAny(id, `/\`) || id == "." || id == ".." || strings.Contains(id, "..") {
		return fmt.Errorf("omp cleanup: invalid session id %q", id)
	}

	agentDir := strings.TrimSpace(os.Getenv("PI_CODING_AGENT_DIR"))
	if agentDir == "" {
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return nil
		}
		agentDir = filepath.Join(home, ".omp", "agent")
	}
	sessionsRoot := filepath.Join(agentDir, "sessions")
	topEntries, err := os.ReadDir(sessionsRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("omp cleanup: read sessions dir: %w", err)
	}

	fileSuffix := "_" + id + ".jsonl"
	exactFile := id + ".jsonl"
	dirSuffix := "_" + id

	removeIfMatch := func(dir string, entry os.DirEntry) error {
		name := entry.Name()
		fullPath := filepath.Join(dir, name)
		if name == exactFile || strings.HasSuffix(name, fileSuffix) {
			if err := os.Remove(fullPath); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("omp cleanup: remove %s: %w", fullPath, err)
			}
			return nil
		}
		if entry.IsDir() && (name == id || strings.HasSuffix(name, dirSuffix)) {
			info, err := os.Lstat(fullPath)
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			if err := os.RemoveAll(fullPath); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("omp cleanup: remove dir %s: %w", fullPath, err)
			}
		}
		return nil
	}

	for _, top := range topEntries {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if err := removeIfMatch(sessionsRoot, top); err != nil {
			return err
		}
		if !top.IsDir() {
			continue
		}
		subDir := filepath.Join(sessionsRoot, top.Name())
		subEntries, err := os.ReadDir(subDir)
		if err != nil {
			continue
		}
		for _, sub := range subEntries {
			if err := removeIfMatch(subDir, sub); err != nil {
				return err
			}
		}
	}
	return nil
}

type ompEnvelope struct {
	Type                  string          `json:"type"`
	SessionID             string          `json:"sessionId,omitempty"`
	ID                    string          `json:"id,omitempty"`
	Method                string          `json:"method,omitempty"`
	ToolCallID            string          `json:"toolCallId,omitempty"`
	ToolName              string          `json:"toolName,omitempty"`
	Args                  map[string]any  `json:"args,omitempty"`
	Result                json.RawMessage `json:"result,omitempty"`
	IsError               bool            `json:"isError,omitempty"`
	Error                 string          `json:"error,omitempty"`
	Text                  string          `json:"text,omitempty"`
	Payload               map[string]any  `json:"payload,omitempty"`
	AssistantMessageEvent *struct {
		Type  string `json:"type"`
		Delta string `json:"delta"`
		Text  string `json:"text"`
	} `json:"assistantMessageEvent,omitempty"`
}

func (d *Driver) ParseLine(line []byte) ([]driver.TurnEvent, error) {
	var env ompEnvelope
	if err := json.Unmarshal(line, &env); err != nil {
		return nil, fmt.Errorf("omp: invalid jsonl: %w", err)
	}
	now := time.Now().UTC()
	raw := string(line)

	switch env.Type {
	case "message_update":
		if env.AssistantMessageEvent != nil {
			ame := env.AssistantMessageEvent
			text := ame.Delta
			if text == "" {
				text = ame.Text
			}
			switch ame.Type {
			case "text_delta":
				return []driver.TurnEvent{{
					Type:      driver.EventTextDelta,
					SessionID: env.SessionID,
					Text:      text,
					Timestamp: now,
					Raw:       raw,
				}}, nil
			case "thinking_delta":
				return []driver.TurnEvent{{
					Type:      driver.EventThinkingDelta,
					SessionID: env.SessionID,
					Text:      text,
					Timestamp: now,
					Raw:       raw,
				}}, nil
			}
		}
		return []driver.TurnEvent{{
			Type:      driver.EventRaw,
			SessionID: env.SessionID,
			Timestamp: now,
			Raw:       raw,
		}}, nil

	case "tool_execution_start":
		return []driver.TurnEvent{{
			Type:       driver.EventToolStart,
			SessionID:  env.SessionID,
			ToolCallID: env.ToolCallID,
			ToolName:   env.ToolName,
			ToolInput:  env.Args,
			Timestamp:  now,
			Raw:        raw,
		}}, nil

	case "tool_execution_end":
		out := strings.TrimSpace(string(env.Result))
		if len(env.Result) > 0 && env.Result[0] == '"' {
			var s string
			if err := json.Unmarshal(env.Result, &s); err == nil {
				out = s
			}
		}
		return []driver.TurnEvent{{
			Type:       driver.EventToolEnd,
			SessionID:  env.SessionID,
			ToolCallID: env.ToolCallID,
			ToolName:   env.ToolName,
			ToolOutput: out,
			IsError:    env.IsError,
			Timestamp:  now,
			Raw:        raw,
		}}, nil

	case "prompt_result":
		text := env.Text
		if text == "" && len(env.Result) > 0 {
			var s string
			if err := json.Unmarshal(env.Result, &s); err == nil {
				text = s
			} else {
				text = string(env.Result)
			}
		}
		return []driver.TurnEvent{{
			Type:         driver.EventTurnResult,
			SessionID:    env.SessionID,
			Text:         text,
			IsError:      env.IsError,
			ErrorMessage: env.Error,
			Timestamp:    now,
			Raw:          raw,
		}}, nil

	case "session_settled":
		return []driver.TurnEvent{{
			Type:      driver.EventSessionSettled,
			SessionID: env.SessionID,
			Timestamp: now,
			Raw:       raw,
		}}, nil

	case "extension_ui_request":
		return []driver.TurnEvent{{
			Type:        driver.EventUIRequest,
			SessionID:   env.SessionID,
			UIRequestID: env.ID,
			UIMethod:    env.Method,
			UIPayload:   env.Payload,
			Timestamp:   now,
			Raw:         raw,
		}}, nil

	default:
		return []driver.TurnEvent{{
			Type:      driver.EventRaw,
			SessionID: env.SessionID,
			Timestamp: now,
			Raw:       raw,
		}}, nil
	}
}
