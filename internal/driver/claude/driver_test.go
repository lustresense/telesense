package claude

import (
	"slices"
	"testing"

	"github.com/lustresense/telesense/internal/driver"
)

func TestClaudeBuildArgsRepassesMCPAndSystemPromptOnResume(t *testing.T) {
	d := New()
	args := d.BuildArgs(driver.SpawnRequest{
		SessionID:     "cl-1",
		Resume:        true,
		MCPConfigPath: "/cfg/mcp.json",
		SystemPrompt:  "be concise",
	})
	for _, want := range []string{"-p", "--input-format", "--output-format", "--verbose", "--include-partial-messages", "--resume", "cl-1", "--mcp-config", "/cfg/mcp.json", "--append-system-prompt", "be concise"} {
		if !slices.Contains(args, want) {
			t.Fatalf("missing %q in %v", want, args)
		}
	}
}

func TestClaudeParseLineGoldenJSONL(t *testing.T) {
	d := New()
	cases := []struct {
		name     string
		line     string
		wantType driver.TurnEventType
		check    func(t *testing.T, e driver.TurnEvent)
	}{
		{
			name:     "init",
			line:     `{"type":"system","subtype":"init","session_id":"cl-42"}`,
			wantType: driver.EventSessionInit,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.SessionID != "cl-42" {
					t.Fatalf("got session %q", e.SessionID)
				}
			},
		},
		{
			name:     "stream_text_delta",
			line:     `{"type":"stream_event","session_id":"cl-42","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Hi!"}}}`,
			wantType: driver.EventTextDelta,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.Text != "Hi!" {
					t.Fatalf("got text %q", e.Text)
				}
			},
		},
		{
			name:     "assistant_tool_use",
			line:     `{"type":"assistant","session_id":"cl-42","message":{"content":[{"type":"tool_use","id":"tu-1","name":"Bash","input":{"command":"go test"}}]}}`,
			wantType: driver.EventToolStart,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.ToolCallID != "tu-1" || e.ToolName != "Bash" {
					t.Fatalf("unexpected tool start: %+v", e)
				}
			},
		},
		{
			name:     "result_is_error_checked_before_result_text",
			line:     `{"type":"result","session_id":"cl-42","is_error":true,"result":"API rate limit exceeded","duration_ms":1200,"usage":{"input_tokens":10,"output_tokens":0}}`,
			wantType: driver.EventTurnResult,
			check: func(t *testing.T, e driver.TurnEvent) {
				if !e.IsError {
					t.Fatalf("expected IsError=true")
				}
				if e.ErrorMessage != "API rate limit exceeded" || e.Text != "" {
					t.Fatalf("is_error must map result to ErrorMessage and leave Text empty: %+v", e)
				}
			},
		},
		{
			name:     "result_ok",
			line:     `{"type":"result","session_id":"cl-42","is_error":false,"result":"Completed","duration_ms":500,"usage":{"input_tokens":12,"output_tokens":8}}`,
			wantType: driver.EventTurnResult,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.IsError || e.Text != "Completed" || e.Usage == nil || e.Usage.TotalTokens != 20 {
					t.Fatalf("unexpected ok result: %+v", e)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			evts, err := d.ParseLine([]byte(tc.line))
			if err != nil {
				t.Fatalf("ParseLine error: %v", err)
			}
			if len(evts) != 1 || evts[0].Type != tc.wantType {
				t.Fatalf("got %+v, want type %s", evts, tc.wantType)
			}
			tc.check(t, evts[0])
		})
	}
}

func TestClaudeSuppressesDuplicateAssistantTextAfterStreamDelta(t *testing.T) {
	d := New()
	// 1. Streaming delta arrives first.
	evts, err := d.ParseLine([]byte(`{"type":"stream_event","session_id":"cl-1","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Hello "}}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventTextDelta || evts[0].Text != "Hello " {
		t.Fatalf("unexpected delta event: %+v err=%v", evts, err)
	}
	// 2. Final assistant message repeats the same text alongside tool_use -> text suppressed, tool_use kept.
	evts, err = d.ParseLine([]byte(`{"type":"assistant","session_id":"cl-1","message":{"content":[{"type":"text","text":"Hello "},{"type":"tool_use","id":"tu-1","name":"Bash","input":{"command":"ls"}}]}}`))
	if err != nil {
		t.Fatalf("ParseLine assistant error: %v", err)
	}
	if len(evts) != 1 || evts[0].Type != driver.EventToolStart {
		t.Fatalf("expected duplicate assistant text to be suppressed leaving only tool_use, got %+v", evts)
	}
	// 3. After user tool_result, next non-streamed assistant text MUST be emitted.
	if _, err := d.ParseLine([]byte(`{"type":"user","session_id":"cl-1","message":{"content":[{"type":"tool_result","tool_use_id":"tu-1","content":"ok"}]}}`)); err != nil {
		t.Fatal(err)
	}
	evts, err = d.ParseLine([]byte(`{"type":"assistant","session_id":"cl-1","message":{"content":[{"type":"text","text":"Done!"}]}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventTextDelta || evts[0].Text != "Done!" {
		t.Fatalf("expected non-streamed assistant text after tool_result, got %+v err=%v", evts, err)
	}
	// 4. After result, next turn's non-streamed assistant text MUST be emitted.
	_, _ = d.ParseLine([]byte(`{"type":"stream_event","session_id":"cl-1","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"x"}}}`))
	_, _ = d.ParseLine([]byte(`{"type":"result","session_id":"cl-1","is_error":false,"result":"x"}`))
	evts, err = d.ParseLine([]byte(`{"type":"assistant","session_id":"cl-1","message":{"content":[{"type":"text","text":"Next turn"}]}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventTextDelta || evts[0].Text != "Next turn" {
		t.Fatalf("expected assistant text in next turn after result reset, got %+v err=%v", evts, err)
	}
}

func TestClaudeToolEndPreservesToolName(t *testing.T) {
	d := New()

	// Success case
	evts, err := d.ParseLine([]byte(`{"type":"assistant","session_id":"cl-1","message":{"content":[{"type":"tool_use","id":"tu-ok","name":"Read","input":{"path":"a.go"}}]}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventToolStart {
		t.Fatalf("unexpected tool_use event: %+v err=%v", evts, err)
	}
	if evts[0].ToolCallID != "tu-ok" || evts[0].ToolName != "Read" {
		t.Fatalf("unexpected tool start fields: %+v", evts[0])
	}

	evts, err = d.ParseLine([]byte(`{"type":"user","session_id":"cl-1","message":{"content":[{"type":"tool_result","tool_use_id":"tu-ok","content":"file contents","is_error":false}]}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventToolEnd {
		t.Fatalf("unexpected tool_result event: %+v err=%v", evts, err)
	}
	if evts[0].ToolCallID != "tu-ok" || evts[0].ToolName != "Read" || evts[0].IsError {
		t.Fatalf("expected ToolName=Read and IsError=false on tool end, got %+v", evts[0])
	}

	// Subsequent duplicate tool_result with same ID must not leak stale name
	evts, err = d.ParseLine([]byte(`{"type":"user","session_id":"cl-1","message":{"content":[{"type":"tool_result","tool_use_id":"tu-ok","content":"stale"}]}}`))
	if err != nil || len(evts) != 1 || evts[0].ToolName != "" {
		t.Fatalf("expected tool name to be deleted after first tool_result, got %+v err=%v", evts, err)
	}

	// Error case
	evts, err = d.ParseLine([]byte(`{"type":"assistant","session_id":"cl-1","message":{"content":[{"type":"tool_use","id":"tu-err","name":"Bash","input":{"command":"false"}}]}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventToolStart {
		t.Fatalf("unexpected tool_use event: %+v err=%v", evts, err)
	}

	evts, err = d.ParseLine([]byte(`{"type":"user","session_id":"cl-1","message":{"content":[{"type":"tool_result","tool_use_id":"tu-err","content":"exit status 1","is_error":true}]}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventToolEnd {
		t.Fatalf("unexpected tool_result event: %+v err=%v", evts, err)
	}
	if evts[0].ToolCallID != "tu-err" || evts[0].ToolName != "Bash" || !evts[0].IsError {
		t.Fatalf("expected ToolName=Bash and IsError=true on error tool end, got %+v", evts[0])
	}
}
