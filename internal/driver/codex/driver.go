package codex

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lustresense/telesense/internal/driver"
)

const DriverName = "codex"

// Driver implements the native OpenAI Codex CLI turn-per-process driver.
type Driver struct{}

// New returns a new Codex driver instance.
func New() *Driver { return &Driver{} }

func (d *Driver) Name() string { return DriverName }

func (d *Driver) Capabilities() driver.Capabilities {
	return driver.Capabilities{
		Name:               DriverName,
		DisplayName:        "Codex CLI",
		Mode:               driver.ModeTurnPerProcess,
		BinaryName:         "codex",
		SupportsResume:     true,
		SupportsMCP:        true,
		SupportsHooks:      false,
		SupportsStreaming:  true,
		SupportsCancel:     true,
		SupportsCleanup:    true,
		SupportsUIRequests: false,
		MidTurnMode:        driver.MidTurnGatewayQueue,
	}
}

// BuildArgs builds the Codex exec invocation.
// Critically, --sandbox MUST appear BEFORE `resume <id>`.
func (d *Driver) BuildArgs(req driver.SpawnRequest) []string {
	sandbox := req.SandboxMode
	if sandbox == "" {
		sandbox = "workspace-write"
	}
	args := []string{"exec", "--sandbox", sandbox, "--json"}
	if req.Model != "" {
		args = append(args, "--model", req.Model)
	}
	args = append(args, req.ExtraArgs...)
	if req.Resume && req.SessionID != "" {
		args = append(args, "resume", req.SessionID)
	}
	if req.Prompt != "" {
		args = append(args, "--", req.Prompt)
	}
	return args
}

func (d *Driver) Start(ctx context.Context, req driver.SpawnRequest, sink driver.AbsorbSink) (driver.SessionHandle, error) {
	bin, err := driver.ResolveBinary(req.BinaryPath, "codex")
	if err != nil {
		return nil, err
	}
	args := d.BuildArgs(req)
	ps, err := driver.StartProcessSession(ctx, bin, args, req, d.ParseLine, nil, nil, sink)
	if err != nil {
		return nil, err
	}
	_ = ps.CloseStdin()
	return ps, nil
}

func (d *Driver) RunTurn(ctx context.Context, req driver.SpawnRequest, sink driver.AbsorbSink) (*driver.TurnEvent, error) {
	bin, err := driver.ResolveBinary(req.BinaryPath, "codex")
	if err != nil {
		return nil, err
	}
	return driver.RunSingleTurn(ctx, bin, d.BuildArgs(req), req, d.ParseLine, sink)
}

// Cleanup deletes a Codex session via `codex delete <UUID> --force`.
func (d *Driver) Cleanup(ctx context.Context, binaryPath, sessionID string) error {
	if sessionID == "" {
		return nil
	}
	if _, err := uuid.Parse(sessionID); err != nil {
		return fmt.Errorf("codex cleanup: session id %q is not a valid UUID: %w", sessionID, err)
	}
	bin, err := driver.ResolveBinary(binaryPath, "codex")
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, bin, "delete", sessionID, "--force")
	cmd.Env = driver.SanitizeEnv(os.Environ(), nil)
	driver.ConfigureProcess(cmd)
	cmd.WaitDelay = 3 * time.Second
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("codex cleanup %s: %w: %s", sessionID, err, string(out))
	}
	return nil
}

type codexEnvelope struct {
	Type     string `json:"type"`
	ThreadID string `json:"thread_id,omitempty"`
	Item     *struct {
		ID               string `json:"id,omitempty"`
		Type             string `json:"type,omitempty"`
		Text             string `json:"text,omitempty"`
		Command          string `json:"command,omitempty"`
		AggregatedOutput string `json:"aggregated_output,omitempty"`
		ExitCode         *int   `json:"exit_code,omitempty"`
		Status           string `json:"status,omitempty"`
	} `json:"item,omitempty"`
	Usage *struct {
		InputTokens       int64 `json:"input_tokens"`
		CachedInputTokens int64 `json:"cached_input_tokens"`
		OutputTokens      int64 `json:"output_tokens"`
	} `json:"usage,omitempty"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func (d *Driver) ParseLine(line []byte) ([]driver.TurnEvent, error) {
	var env codexEnvelope
	if err := json.Unmarshal(line, &env); err != nil {
		return nil, fmt.Errorf("codex: invalid jsonl: %w", err)
	}
	now := time.Now().UTC()
	raw := string(line)

	switch env.Type {
	case "thread.started":
		return []driver.TurnEvent{{
			Type:      driver.EventSessionInit,
			SessionID: env.ThreadID,
			Timestamp: now,
			Raw:       raw,
		}}, nil

	case "item.started":
		if env.Item != nil && env.Item.Type == "command_execution" {
			return []driver.TurnEvent{{
				Type:       driver.EventToolStart,
				ToolCallID: env.Item.ID,
				ToolName:   "command_execution",
				ToolInput:  map[string]any{"command": env.Item.Command},
				Timestamp:  now,
				Raw:        raw,
			}}, nil
		}
		return []driver.TurnEvent{{Type: driver.EventRaw, Timestamp: now, Raw: raw}}, nil

	case "item.completed":
		if env.Item == nil {
			return nil, nil
		}
		switch env.Item.Type {
		case "agent_message":
			return []driver.TurnEvent{{
				Type:      driver.EventTextDelta,
				Text:      env.Item.Text,
				Timestamp: now,
				Raw:       raw,
			}}, nil
		case "reasoning":
			return []driver.TurnEvent{{
				Type:      driver.EventThinkingDelta,
				Text:      env.Item.Text,
				Timestamp: now,
				Raw:       raw,
			}}, nil
		case "command_execution":
			isErr := env.Item.ExitCode != nil && *env.Item.ExitCode != 0
			return []driver.TurnEvent{{
				Type:       driver.EventToolEnd,
				ToolCallID: env.Item.ID,
				ToolName:   "command_execution",
				ToolOutput: env.Item.AggregatedOutput,
				IsError:    isErr,
				Timestamp:  now,
				Raw:        raw,
			}}, nil
		default:
			return []driver.TurnEvent{{Type: driver.EventRaw, Timestamp: now, Raw: raw}}, nil
		}

	case "turn.completed":
		var usage *driver.Usage
		if env.Usage != nil {
			usage = &driver.Usage{
				InputTokens:  env.Usage.InputTokens,
				CachedTokens: env.Usage.CachedInputTokens,
				OutputTokens: env.Usage.OutputTokens,
				TotalTokens:  env.Usage.InputTokens + env.Usage.OutputTokens,
			}
		}
		return []driver.TurnEvent{{
			Type:      driver.EventTurnResult,
			Usage:     usage,
			Timestamp: now,
			Raw:       raw,
		}}, nil

	case "turn.failed":
		msg := "turn failed"
		if env.Error != nil && env.Error.Message != "" {
			msg = env.Error.Message
		}
		return []driver.TurnEvent{{
			Type:         driver.EventTurnResult,
			IsError:      true,
			ErrorMessage: msg,
			Timestamp:    now,
			Raw:          raw,
		}}, nil

	default:
		if strings.HasPrefix(env.Type, "item.") {
			return []driver.TurnEvent{{Type: driver.EventRaw, Timestamp: now, Raw: raw}}, nil
		}
		return []driver.TurnEvent{{Type: driver.EventRaw, Timestamp: now, Raw: raw}}, nil
	}
}
