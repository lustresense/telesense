package gemini

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/lustresense/telesense/internal/driver"
)

const DriverName = "gemini"

// Driver implements the native Gemini CLI turn-per-process driver.
type Driver struct {
	mu           sync.Mutex
	defaultState geminiParserState
}

type geminiParserState struct {
	toolNames map[string]string
}

// New returns a new Gemini CLI driver instance.
func New() *Driver { return &Driver{} }

func (d *Driver) Name() string { return DriverName }

func (d *Driver) Capabilities() driver.Capabilities {
	return driver.Capabilities{
		Name:               DriverName,
		DisplayName:        "Gemini CLI",
		Mode:               driver.ModeTurnPerProcess,
		BinaryName:         "gemini",
		SupportsResume:     true,
		SupportsMCP:        true,
		SupportsHooks:      true,
		SupportsStreaming:  true,
		SupportsCancel:     true,
		SupportsCleanup:    false,
		SupportsUIRequests: false,
		MidTurnMode:        driver.MidTurnGatewayQueue,
	}
}

// BuildArgs builds the Gemini CLI arguments: gemini -p <prompt> --output-format stream-json [-r <id>].
func (d *Driver) BuildArgs(req driver.SpawnRequest) []string {
	var args []string
	if req.Resume && req.SessionID != "" {
		args = append(args, "-r", req.SessionID)
	}
	if req.Model != "" {
		args = append(args, "-m", req.Model)
	}
	args = append(args, "-p", req.Prompt, "--output-format", "stream-json")
	args = append(args, req.ExtraArgs...)
	return args
}

func (d *Driver) Start(ctx context.Context, req driver.SpawnRequest, sink driver.AbsorbSink) (driver.SessionHandle, error) {
	bin, err := driver.ResolveBinary(req.BinaryPath, "gemini")
	if err != nil {
		return nil, err
	}
	var state geminiParserState
	parseFn := func(line []byte) ([]driver.TurnEvent, error) {
		return parseGeminiLine(line, &state)
	}
	ps, err := driver.StartProcessSession(ctx, bin, d.BuildArgs(req), req, parseFn, nil, nil, sink)
	if err != nil {
		return nil, err
	}
	_ = ps.CloseStdin()
	return ps, nil
}

func (d *Driver) RunTurn(ctx context.Context, req driver.SpawnRequest, sink driver.AbsorbSink) (*driver.TurnEvent, error) {
	bin, err := driver.ResolveBinary(req.BinaryPath, "gemini")
	if err != nil {
		return nil, err
	}
	var state geminiParserState
	parseFn := func(line []byte) ([]driver.TurnEvent, error) {
		return parseGeminiLine(line, &state)
	}
	return driver.RunSingleTurn(ctx, bin, d.BuildArgs(req), req, parseFn, sink)
}

func (d *Driver) Cleanup(_ context.Context, _, _ string) error {
	return nil
}

type geminiEnvelope struct {
	Type       string         `json:"type"`
	SessionID  string         `json:"session_id,omitempty"`
	Role       string         `json:"role,omitempty"`
	Content    string         `json:"content,omitempty"`
	Delta      bool           `json:"delta,omitempty"`
	ToolName   string         `json:"tool_name,omitempty"`
	ToolID     string         `json:"tool_id,omitempty"`
	Parameters map[string]any `json:"parameters,omitempty"`
	Status     string         `json:"status,omitempty"`
	Output     string         `json:"output,omitempty"`
	Severity   string         `json:"severity,omitempty"`
	Message    string         `json:"message,omitempty"`
	Stats      *struct {
		InputTokens  int64 `json:"input_tokens"`
		OutputTokens int64 `json:"output_tokens"`
		TotalTokens  int64 `json:"total_tokens"`
		DurationMS   int64 `json:"duration_ms"`
	} `json:"stats,omitempty"`
}

func (d *Driver) ParseLine(line []byte) ([]driver.TurnEvent, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return parseGeminiLine(line, &d.defaultState)
}

func parseGeminiLine(line []byte, state *geminiParserState) ([]driver.TurnEvent, error) {
	var env geminiEnvelope
	if err := json.Unmarshal(line, &env); err != nil {
		return nil, fmt.Errorf("gemini: invalid jsonl: %w", err)
	}
	now := time.Now().UTC()
	raw := string(line)

	switch env.Type {
	case "init":
		return []driver.TurnEvent{{
			Type:      driver.EventSessionInit,
			SessionID: env.SessionID,
			Timestamp: now,
			Raw:       raw,
		}}, nil

	case "message":
		if env.Role == "assistant" {
			return []driver.TurnEvent{{
				Type:      driver.EventTextDelta,
				SessionID: env.SessionID,
				Text:      env.Content,
				Timestamp: now,
				Raw:       raw,
			}}, nil
		}
		return []driver.TurnEvent{{Type: driver.EventRaw, SessionID: env.SessionID, Timestamp: now, Raw: raw}}, nil

	case "tool_use":
		if env.ToolID != "" && env.ToolName != "" {
			if state.toolNames == nil {
				state.toolNames = make(map[string]string)
			}
			state.toolNames[env.ToolID] = env.ToolName
		}
		return []driver.TurnEvent{{
			Type:       driver.EventToolStart,
			SessionID:  env.SessionID,
			ToolCallID: env.ToolID,
			ToolName:   env.ToolName,
			ToolInput:  env.Parameters,
			Timestamp:  now,
			Raw:        raw,
		}}, nil

	case "tool_result":
		toolName := env.ToolName
		if toolName == "" {
			toolName = state.toolNames[env.ToolID]
		}
		delete(state.toolNames, env.ToolID)
		return []driver.TurnEvent{{
			Type:       driver.EventToolEnd,
			SessionID:  env.SessionID,
			ToolCallID: env.ToolID,
			ToolName:   toolName,
			ToolOutput: env.Output,
			IsError:    env.Status == "error",
			Timestamp:  now,
			Raw:        raw,
		}}, nil

	case "result":
		var usage *driver.Usage
		var dur int64
		if env.Stats != nil {
			dur = env.Stats.DurationMS
			total := env.Stats.TotalTokens
			if total == 0 {
				total = env.Stats.InputTokens + env.Stats.OutputTokens
			}
			usage = &driver.Usage{
				InputTokens:  env.Stats.InputTokens,
				OutputTokens: env.Stats.OutputTokens,
				TotalTokens:  total,
			}
		}
		return []driver.TurnEvent{{
			Type:         driver.EventTurnResult,
			SessionID:    env.SessionID,
			IsError:      env.Status == "error",
			ErrorMessage: env.Message,
			Usage:        usage,
			DurationMS:   dur,
			Timestamp:    now,
			Raw:          raw,
		}}, nil

	case "error":
		return []driver.TurnEvent{{
			Type:         driver.EventError,
			SessionID:    env.SessionID,
			IsError:      true,
			ErrorMessage: env.Message,
			Timestamp:    now,
			Raw:          raw,
		}}, nil

	default:
		return []driver.TurnEvent{{Type: driver.EventRaw, SessionID: env.SessionID, Timestamp: now, Raw: raw}}, nil
	}
}
