package driver

import (
	"context"
	"time"
)

// ExecutionMode describes whether a harness process persists across turns
// or spawns a fresh process for each turn.
type ExecutionMode string

const (
	ModePersistentStream ExecutionMode = "persistent_stream"
	ModeTurnPerProcess   ExecutionMode = "turn_per_process"

	// Mid-turn busy handling modes reported by drivers and calibration probes.
	MidTurnNativeSteer  = "native_steer"
	MidTurnStdinQueue   = "stdin_queue"
	MidTurnGatewayQueue = "gateway_queue"
)

// TurnEventType classifies normalized events emitted by any harness driver.
type TurnEventType string

const (
	EventSessionInit    TurnEventType = "session_init"
	EventTextDelta      TurnEventType = "text_delta"
	EventThinkingDelta  TurnEventType = "thinking_delta"
	EventToolStart      TurnEventType = "tool_start"
	EventToolEnd        TurnEventType = "tool_end"
	EventTurnResult     TurnEventType = "turn_result"
	EventTurnStopped    TurnEventType = "turn_stopped"
	EventSessionSettled TurnEventType = "session_settled"
	EventUIRequest      TurnEventType = "ui_request"
	EventError          TurnEventType = "error"
	EventRaw            TurnEventType = "raw"
)

// Usage captures optional token and cost accounting returned by a harness.
type Usage struct {
	InputTokens    int64   `json:"input_tokens,omitempty"`
	OutputTokens   int64   `json:"output_tokens,omitempty"`
	CachedTokens   int64   `json:"cached_tokens,omitempty"`
	ThinkingTokens int64   `json:"thinking_tokens,omitempty"`
	TotalTokens    int64   `json:"total_tokens,omitempty"`
	CostUSD        float64 `json:"cost_usd,omitempty"`
}

// TurnEvent is the normalized streaming event emitted by all drivers.
type TurnEvent struct {
	Type         TurnEventType  `json:"type"`
	SessionID    string         `json:"session_id,omitempty"`
	Text         string         `json:"text,omitempty"`
	ToolName     string         `json:"tool_name,omitempty"`
	ToolCallID   string         `json:"tool_call_id,omitempty"`
	ToolInput    map[string]any `json:"tool_input,omitempty"`
	ToolOutput   string         `json:"tool_output,omitempty"`
	IsError      bool           `json:"is_error,omitempty"`
	ErrorMessage string         `json:"error_message,omitempty"`
	UIRequestID  string         `json:"ui_request_id,omitempty"`
	UIMethod     string         `json:"ui_method,omitempty"`
	UIPayload    map[string]any `json:"ui_payload,omitempty"`
	Usage        *Usage         `json:"usage,omitempty"`
	DurationMS   int64          `json:"duration_ms,omitempty"`
	Timestamp    time.Time      `json:"timestamp"`
	Raw          string         `json:"raw,omitempty"`
}

// AbsorbSink receives normalized TurnEvents from a driver session.
type AbsorbSink interface {
	OnEvent(ctx context.Context, evt TurnEvent)
}

// AbsorbSinkFunc adapts a plain function to AbsorbSink.
type AbsorbSinkFunc func(ctx context.Context, evt TurnEvent)

func (f AbsorbSinkFunc) OnEvent(ctx context.Context, evt TurnEvent) {
	if f != nil {
		f(ctx, evt)
	}
}

// Capabilities declares what features a harness driver supports.
type Capabilities struct {
	Name                 string        `json:"name"`
	DisplayName          string        `json:"display_name"`
	Mode                 ExecutionMode `json:"mode"`
	BinaryName           string        `json:"binary_name"`
	SupportsResume       bool          `json:"supports_resume"`
	SupportsMCP          bool          `json:"supports_mcp"`
	SupportsHooks        bool          `json:"supports_hooks"`
	SupportsStreaming    bool          `json:"supports_streaming"`
	SupportsCancel       bool          `json:"supports_cancel"`
	SupportsCleanup      bool          `json:"supports_cleanup"`
	SupportsUIRequests   bool          `json:"supports_ui_requests"`
	SupportsSystemPrompt bool          `json:"supports_system_prompt,omitempty"`
	MidTurnMode          string        `json:"mid_turn_mode,omitempty"`
}

// SpawnRequest specifies the parameters to launch or resume a harness turn.
type SpawnRequest struct {
	SessionID     string
	Workdir       string
	Prompt        string
	Model         string
	BinaryPath    string
	MCPConfigPath string
	SystemPrompt  string
	ApprovalMode  string
	SandboxMode   string
	ExtraEnv      []string
	ExtraArgs     []string
	Resume        bool
	Timeout       time.Duration
	OnSessionID   func(string)
}

// SessionHandle manages a running persistent or single-turn harness process.
type SessionHandle interface {
	SessionID() string
	SendPrompt(ctx context.Context, prompt string) error
	RespondUI(ctx context.Context, requestID string, payload map[string]any) error
	Wait(ctx context.Context) error
	Cancel() error
	Close() error
}

// HarnessDriver is the unified contract implemented by all native and TOML drivers.
type HarnessDriver interface {
	Name() string
	Capabilities() Capabilities
	Start(ctx context.Context, req SpawnRequest, sink AbsorbSink) (SessionHandle, error)
	RunTurn(ctx context.Context, req SpawnRequest, sink AbsorbSink) (*TurnEvent, error)
	Cleanup(ctx context.Context, binaryPath, sessionID string) error
	ParseLine(line []byte) ([]TurnEvent, error)
}
