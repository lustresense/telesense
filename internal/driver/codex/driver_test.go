package codex

import (
	"context"
	"slices"
	"testing"

	"github.com/lustresense/telesense/internal/driver"
)

func TestCodexSandboxBeforeResume(t *testing.T) {
	d := New()
	args := d.BuildArgs(driver.SpawnRequest{
		SessionID: "550e8400-e29b-41d4-a716-446655440000",
		Resume:    true,
		Prompt:    "continue",
	})
	sandboxIdx := slices.Index(args, "--sandbox")
	resumeIdx := slices.Index(args, "resume")
	if sandboxIdx == -1 || resumeIdx == -1 || sandboxIdx >= resumeIdx {
		t.Fatalf("--sandbox must appear BEFORE resume in %v", args)
	}
	if d.Capabilities().Mode != driver.ModeTurnPerProcess {
		t.Fatalf("expected ModeTurnPerProcess")
	}
}

func TestCodexPromptPrecededByDoubleDash(t *testing.T) {
	d := New()
	args := d.BuildArgs(driver.SpawnRequest{Prompt: "--dangerously-override"})
	ddIdx := slices.Index(args, "--")
	pIdx := slices.Index(args, "--dangerously-override")
	if ddIdx == -1 || pIdx != ddIdx+1 {
		t.Fatalf("expected -- immediately before prompt in %v", args)
	}
}

func TestCodexCleanupRejectsNonUUID(t *testing.T) {
	d := New()
	err := d.Cleanup(context.Background(), "codex", "not-a-uuid; rm -rf /")
	if err == nil {
		t.Fatalf("expected error for non-UUID session id")
	}
}

func TestCodexParseLineGoldenJSONL(t *testing.T) {
	d := New()
	cases := []struct {
		name     string
		line     string
		wantType driver.TurnEventType
		check    func(t *testing.T, e driver.TurnEvent)
	}{
		{
			name:     "thread_started",
			line:     `{"type":"thread.started","thread_id":"550e8400-e29b-41d4-a716-446655440000"}`,
			wantType: driver.EventSessionInit,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.SessionID != "550e8400-e29b-41d4-a716-446655440000" {
					t.Fatalf("unexpected thread_id: %q", e.SessionID)
				}
			},
		},
		{
			name:     "item_agent_message",
			line:     `{"type":"item.completed","item":{"id":"i1","type":"agent_message","text":"Patched bug"}}`,
			wantType: driver.EventTextDelta,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.Text != "Patched bug" {
					t.Fatalf("unexpected text: %q", e.Text)
				}
			},
		},
		{
			name:     "item_command_started",
			line:     `{"type":"item.started","item":{"id":"c1","type":"command_execution","command":"go test ./..."}}`,
			wantType: driver.EventToolStart,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.ToolCallID != "c1" || e.ToolName != "command_execution" {
					t.Fatalf("unexpected tool start: %+v", e)
				}
			},
		},
		{
			name:     "item_command_completed_error",
			line:     `{"type":"item.completed","item":{"id":"c1","type":"command_execution","aggregated_output":"FAIL","exit_code":1}}`,
			wantType: driver.EventToolEnd,
			check: func(t *testing.T, e driver.TurnEvent) {
				if !e.IsError || e.ToolOutput != "FAIL" {
					t.Fatalf("unexpected tool end: %+v", e)
				}
			},
		},
		{
			name:     "turn_completed",
			line:     `{"type":"turn.completed","usage":{"input_tokens":100,"cached_input_tokens":40,"output_tokens":25}}`,
			wantType: driver.EventTurnResult,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.IsError || e.Usage == nil || e.Usage.TotalTokens != 125 || e.Usage.CachedTokens != 40 {
					t.Fatalf("unexpected turn.completed: %+v", e)
				}
			},
		},
		{
			name:     "turn_failed",
			line:     `{"type":"turn.failed","error":{"message":"sandbox denied"}}`,
			wantType: driver.EventTurnResult,
			check: func(t *testing.T, e driver.TurnEvent) {
				if !e.IsError || e.ErrorMessage != "sandbox denied" {
					t.Fatalf("unexpected turn.failed: %+v", e)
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
