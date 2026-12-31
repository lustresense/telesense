package gemini

import (
	"slices"
	"testing"

	"github.com/lustresense/telesense/internal/driver"
)

func TestGeminiBuildArgs(t *testing.T) {
	d := New()
	args := d.BuildArgs(driver.SpawnRequest{
		SessionID: "gem-1",
		Resume:    true,
		Prompt:    "explain",
	})
	for _, want := range []string{"-r", "gem-1", "-p", "explain", "--output-format", "stream-json"} {
		if !slices.Contains(args, want) {
			t.Fatalf("missing %q in %v", want, args)
		}
	}
	if d.Capabilities().Mode != driver.ModeTurnPerProcess {
		t.Fatalf("expected ModeTurnPerProcess")
	}
	if !d.Capabilities().SupportsHooks {
		t.Fatalf("expected SupportsHooks=true for gemini driver")
	}
}

func TestGeminiParseLineGoldenJSONL(t *testing.T) {
	d := New()
	cases := []struct {
		name     string
		line     string
		wantType driver.TurnEventType
		check    func(t *testing.T, e driver.TurnEvent)
	}{
		{
			name:     "init",
			line:     `{"type":"init","session_id":"gem-7"}`,
			wantType: driver.EventSessionInit,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.SessionID != "gem-7" {
					t.Fatalf("got %q", e.SessionID)
				}
			},
		},
		{
			name:     "message",
			line:     `{"type":"message","role":"assistant","content":"Hello from Gemini","delta":true}`,
			wantType: driver.EventTextDelta,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.Text != "Hello from Gemini" {
					t.Fatalf("got %q", e.Text)
				}
			},
		},
		{
			name:     "tool_use",
			line:     `{"type":"tool_use","tool_id":"tu-9","tool_name":"shell","parameters":{"cmd":"pwd"}}`,
			wantType: driver.EventToolStart,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.ToolCallID != "tu-9" || e.ToolName != "shell" {
					t.Fatalf("unexpected tool_use: %+v", e)
				}
			},
		},
		{
			name:     "tool_result",
			line:     `{"type":"tool_result","tool_id":"tu-9","status":"success","output":"/work"}`,
			wantType: driver.EventToolEnd,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.ToolOutput != "/work" || e.IsError {
					t.Fatalf("unexpected tool_result: %+v", e)
				}
			},
		},
		{
			name:     "result",
			line:     `{"type":"result","status":"success","stats":{"input_tokens":50,"output_tokens":30,"total_tokens":80,"duration_ms":900}}`,
			wantType: driver.EventTurnResult,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.IsError || e.Usage == nil || e.Usage.TotalTokens != 80 || e.DurationMS != 900 {
					t.Fatalf("unexpected result: %+v", e)
				}
			},
		},
		{
			name:     "error",
			line:     `{"type":"error","severity":"error","message":"quota exceeded"}`,
			wantType: driver.EventError,
			check: func(t *testing.T, e driver.TurnEvent) {
				if !e.IsError || e.ErrorMessage != "quota exceeded" {
					t.Fatalf("unexpected error: %+v", e)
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

func TestGeminiToolEndPreservesToolName(t *testing.T) {
	d := New()

	// Success case
	evts, err := d.ParseLine([]byte(`{"type":"tool_use","session_id":"gem-1","tool_id":"tu-ok","tool_name":"shell","parameters":{"cmd":"pwd"}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventToolStart {
		t.Fatalf("unexpected tool_use event: %+v err=%v", evts, err)
	}
	if evts[0].ToolCallID != "tu-ok" || evts[0].ToolName != "shell" {
		t.Fatalf("unexpected tool start fields: %+v", evts[0])
	}

	evts, err = d.ParseLine([]byte(`{"type":"tool_result","session_id":"gem-1","tool_id":"tu-ok","status":"success","output":"/work"}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventToolEnd {
		t.Fatalf("unexpected tool_result event: %+v err=%v", evts, err)
	}
	if evts[0].ToolCallID != "tu-ok" || evts[0].ToolName != "shell" || evts[0].IsError {
		t.Fatalf("expected ToolName=shell and IsError=false on tool end, got %+v", evts[0])
	}

	// Subsequent duplicate tool_result with same ID must not leak stale name
	evts, err = d.ParseLine([]byte(`{"type":"tool_result","session_id":"gem-1","tool_id":"tu-ok","status":"success","output":"stale"}`))
	if err != nil || len(evts) != 1 || evts[0].ToolName != "" {
		t.Fatalf("expected tool name to be deleted after first tool_result, got %+v err=%v", evts, err)
	}

	// Error case
	evts, err = d.ParseLine([]byte(`{"type":"tool_use","session_id":"gem-1","tool_id":"tu-err","tool_name":"read_file","parameters":{"path":"missing"}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventToolStart {
		t.Fatalf("unexpected tool_use event: %+v err=%v", evts, err)
	}

	evts, err = d.ParseLine([]byte(`{"type":"tool_result","session_id":"gem-1","tool_id":"tu-err","status":"error","output":"not found"}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventToolEnd {
		t.Fatalf("unexpected tool_result event: %+v err=%v", evts, err)
	}
	if evts[0].ToolCallID != "tu-err" || evts[0].ToolName != "read_file" || !evts[0].IsError {
		t.Fatalf("expected ToolName=read_file and IsError=true on error tool end, got %+v", evts[0])
	}
}
