package claude

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/lustresense/telesense/internal/driver"
)

const DriverName = "claude"

// Driver implements the native Claude Code persistent stream-json driver.
type Driver struct {
	mu           sync.Mutex
	defaultState claudeParserState
}

type claudeParserState struct {
	emittedStreamDelta bool
	toolNames          map[string]string
}

// New returns a new Claude driver instance.
func New() *Driver { return &Driver{} }

func (d *Driver) Name() string { return DriverName }

func (d *Driver) Capabilities() driver.Capabilities {
	return driver.Capabilities{
		Name:               DriverName,
		DisplayName:        "Claude Code",
		Mode:               driver.ModePersistentStream,
		BinaryName:         "claude",
		SupportsResume:     true,
		SupportsMCP:        true,
		SupportsHooks:      true,
		SupportsStreaming:  true,
		SupportsCancel:     true,
		SupportsCleanup:    false,
		SupportsUIRequests: false,
		MidTurnMode:        driver.MidTurnStdinQueue,
	}
}

// BuildArgs constructs the Claude Code stream-json arguments.
// Critically, --mcp-config and --append-system-prompt are always re-passed on --resume.
func (d *Driver) BuildArgs(req driver.SpawnRequest) []string {
	args := []string{
		"-p",
		"--input-format", "stream-json",
		"--output-format", "stream-json",
		"--verbose",
		"--include-partial-messages",
	}
	if req.Resume && req.SessionID != "" {
		args = append(args, "--resume", req.SessionID)
	}
	if req.MCPConfigPath != "" {
		args = append(args, "--mcp-config", req.MCPConfigPath)
	}
	if req.SystemPrompt != "" {
		args = append(args, "--append-system-prompt", req.SystemPrompt)
	}
	if req.Model != "" {
		args = append(args, "--model", req.Model)
	}
	args = append(args, req.ExtraArgs...)
	return args
}

// EncodeUserMessage encodes a prompt into Claude Code stream-json stdin format.
func EncodeUserMessage(prompt string) ([]byte, error) {
	return driver.MarshalJSONLine(map[string]any{
		"type": "user",
		"message": map[string]any{
			"role": "user",
			"content": []map[string]any{
				{"type": "text", "text": prompt},
			},
		},
	})
}

func (d *Driver) Start(ctx context.Context, req driver.SpawnRequest, sink driver.AbsorbSink) (driver.SessionHandle, error) {
	bin, err := driver.ResolveBinary(req.BinaryPath, "claude")
	if err != nil {
		return nil, err
	}
	args := d.BuildArgs(req)
	var state claudeParserState
	parseFn := func(line []byte) ([]driver.TurnEvent, error) {
		return parseClaudeLine(line, &state)
	}
	ps, err := driver.StartProcessSession(ctx, bin, args, req, parseFn, EncodeUserMessage, nil, sink)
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

func (d *Driver) Cleanup(_ context.Context, _, _ string) error {
	return nil
}

type claudeEnvelope struct {
	Type      string `json:"type"`
	Subtype   string `json:"subtype,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	IsError   bool   `json:"is_error,omitempty"`
	Result    string `json:"result,omitempty"`
	Duration  int64  `json:"duration_ms,omitempty"`
	Event     *struct {
		Type  string `json:"type"`
		Delta *struct {
			Type     string `json:"type"`
			Text     string `json:"text"`
			Thinking string `json:"thinking"`
		} `json:"delta,omitempty"`
	} `json:"event,omitempty"`
	Message *struct {
		Content []struct {
			Type      string         `json:"type"`
			ID        string         `json:"id,omitempty"`
			Name      string         `json:"name,omitempty"`
			Text      string         `json:"text,omitempty"`
			Input     map[string]any `json:"input,omitempty"`
			ToolUseID string         `json:"tool_use_id,omitempty"`
			Content   string         `json:"content,omitempty"`
			IsError   bool           `json:"is_error,omitempty"`
		} `json:"content,omitempty"`
	} `json:"message,omitempty"`
	Usage *struct {
		InputTokens  int64 `json:"input_tokens"`
		OutputTokens int64 `json:"output_tokens"`
	} `json:"usage,omitempty"`
}

func (d *Driver) ParseLine(line []byte) ([]driver.TurnEvent, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return parseClaudeLine(line, &d.defaultState)
}

func parseClaudeLine(line []byte, state *claudeParserState) ([]driver.TurnEvent, error) {
	var env claudeEnvelope
	if err := json.Unmarshal(line, &env); err != nil {
		return nil, fmt.Errorf("claude: invalid jsonl: %w", err)
	}
	now := time.Now().UTC()
	raw := string(line)

	switch env.Type {
	case "system":
		if env.Subtype == "init" {
			state.emittedStreamDelta = false
			return []driver.TurnEvent{{
				Type:      driver.EventSessionInit,
				SessionID: env.SessionID,
				Timestamp: now,
				Raw:       raw,
			}}, nil
		}
		return []driver.TurnEvent{{Type: driver.EventRaw, SessionID: env.SessionID, Timestamp: now, Raw: raw}}, nil

	case "stream_event":
		if env.Event != nil {
			if env.Event.Type == "message_start" {
				state.emittedStreamDelta = false
			}
			if env.Event.Delta != nil {
				switch env.Event.Delta.Type {
				case "text_delta":
					state.emittedStreamDelta = true
					return []driver.TurnEvent{{
						Type:      driver.EventTextDelta,
						SessionID: env.SessionID,
						Text:      env.Event.Delta.Text,
						Timestamp: now,
						Raw:       raw,
					}}, nil
				case "thinking_delta":
					return []driver.TurnEvent{{
						Type:      driver.EventThinkingDelta,
						SessionID: env.SessionID,
						Text:      env.Event.Delta.Thinking,
						Timestamp: now,
						Raw:       raw,
					}}, nil
				}
			}
		}
		return []driver.TurnEvent{{Type: driver.EventRaw, SessionID: env.SessionID, Timestamp: now, Raw: raw}}, nil

	case "assistant":
		if env.Message == nil {
			return nil, nil
		}
		var out []driver.TurnEvent
		for _, block := range env.Message.Content {
			switch block.Type {
			case "tool_use":
				if block.ID != "" && block.Name != "" {
					if state.toolNames == nil {
						state.toolNames = make(map[string]string)
					}
					state.toolNames[block.ID] = block.Name
				}
				out = append(out, driver.TurnEvent{
					Type:       driver.EventToolStart,
					SessionID:  env.SessionID,
					ToolCallID: block.ID,
					ToolName:   block.Name,
					ToolInput:  block.Input,
					Timestamp:  now,
					Raw:        raw,
				})
			case "text":
				if block.Text != "" && !state.emittedStreamDelta {
					out = append(out, driver.TurnEvent{
						Type:      driver.EventTextDelta,
						SessionID: env.SessionID,
						Text:      block.Text,
						Timestamp: now,
						Raw:       raw,
					})
				}
			}
		}
		return out, nil

	case "user":
		state.emittedStreamDelta = false
		if env.Message == nil {
			return nil, nil
		}
		var out []driver.TurnEvent
		for _, block := range env.Message.Content {
			if block.Type == "tool_result" {
				toolName := state.toolNames[block.ToolUseID]
				delete(state.toolNames, block.ToolUseID)
				out = append(out, driver.TurnEvent{
					Type:       driver.EventToolEnd,
					SessionID:  env.SessionID,
					ToolCallID: block.ToolUseID,
					ToolName:   toolName,
					ToolOutput: block.Content,
					IsError:    block.IsError,
					Timestamp:  now,
					Raw:        raw,
				})
			}
		}
		return out, nil

	case "result":
		state.emittedStreamDelta = false
		var usage *driver.Usage
		if env.Usage != nil {
			usage = &driver.Usage{
				InputTokens:  env.Usage.InputTokens,
				OutputTokens: env.Usage.OutputTokens,
				TotalTokens:  env.Usage.InputTokens + env.Usage.OutputTokens,
			}
		}
		// Always check result.is_error BEFORE interpreting result.result as success text.
		if env.IsError {
			return []driver.TurnEvent{{
				Type:         driver.EventTurnResult,
				SessionID:    env.SessionID,
				IsError:      true,
				ErrorMessage: env.Result,
				Usage:        usage,
				DurationMS:   env.Duration,
				Timestamp:    now,
				Raw:          raw,
			}}, nil
		}
		return []driver.TurnEvent{{
			Type:       driver.EventTurnResult,
			SessionID:  env.SessionID,
			Text:       env.Result,
			IsError:    false,
			Usage:      usage,
			DurationMS: env.Duration,
			Timestamp:  now,
			Raw:        raw,
		}}, nil

	default:
		return []driver.TurnEvent{{Type: driver.EventRaw, SessionID: env.SessionID, Timestamp: now, Raw: raw}}, nil
	}
}
