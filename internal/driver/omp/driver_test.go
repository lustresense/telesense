package omp

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/lustresense/telesense/internal/driver"
)

func TestOMPBuildArgs(t *testing.T) {
	d := New()
	args := d.BuildArgs(driver.SpawnRequest{
		SessionID:     "sess-123",
		Resume:        true,
		Model:         "gpt-5",
		MCPConfigPath: "/tmp/mcp.json",
	})
	want := []string{"--mode", "rpc-ui", "--model", "gpt-5", "--resume", "sess-123", "--mcp-config", "/tmp/mcp.json"}
	if len(args) != len(want) {
		t.Fatalf("got args %v, want %v", args, want)
	}
	for i := range want {
		if args[i] != want[i] {
			t.Fatalf("arg[%d] = %q, want %q", i, args[i], want[i])
		}
	}
	withMode := d.BuildArgs(driver.SpawnRequest{ApprovalMode: "write"})
	if len(withMode) != 4 || withMode[2] != "--approval-mode" || withMode[3] != "write" {
		t.Fatalf("expected explicit --approval-mode write, got %v", withMode)
	}
	if d.Capabilities().Mode != driver.ModePersistentStream {
		t.Fatalf("expected persistent stream mode")
	}
}

func TestOMPParseLineGoldenJSONL(t *testing.T) {
	d := New()
	lines := []struct {
		name     string
		input    string
		wantType driver.TurnEventType
		check    func(t *testing.T, e driver.TurnEvent)
	}{
		{
			name:     "text_delta",
			input:    `{"type":"message_update","sessionId":"omp-1","assistantMessageEvent":{"type":"text_delta","delta":"Hello world"}}`,
			wantType: driver.EventTextDelta,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.Text != "Hello world" || e.SessionID != "omp-1" {
					t.Fatalf("unexpected event: %+v", e)
				}
			},
		},
		{
			name:     "thinking_delta",
			input:    `{"type":"message_update","sessionId":"omp-1","assistantMessageEvent":{"type":"thinking_delta","delta":"Analyzing code..."}}`,
			wantType: driver.EventThinkingDelta,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.Text != "Analyzing code..." {
					t.Fatalf("unexpected thinking: %q", e.Text)
				}
			},
		},
		{
			name:     "tool_execution_start",
			input:    `{"type":"tool_execution_start","sessionId":"omp-1","toolCallId":"tc-1","toolName":"read_file","args":{"path":"main.go"}}`,
			wantType: driver.EventToolStart,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.ToolCallID != "tc-1" || e.ToolName != "read_file" {
					t.Fatalf("unexpected tool start: %+v", e)
				}
			},
		},
		{
			name:     "tool_execution_end",
			input:    `{"type":"tool_execution_end","sessionId":"omp-1","toolCallId":"tc-1","toolName":"read_file","result":"package main","isError":false}`,
			wantType: driver.EventToolEnd,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.ToolOutput != "package main" || e.IsError {
					t.Fatalf("unexpected tool end: %+v", e)
				}
			},
		},
		{
			name:     "prompt_result",
			input:    `{"type":"prompt_result","sessionId":"omp-1","result":"Done!","isError":false}`,
			wantType: driver.EventTurnResult,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.Text != "Done!" || e.IsError {
					t.Fatalf("unexpected prompt_result: %+v", e)
				}
			},
		},
		{
			name:     "session_settled",
			input:    `{"type":"session_settled","sessionId":"omp-1"}`,
			wantType: driver.EventSessionSettled,
			check:    func(t *testing.T, e driver.TurnEvent) {},
		},
		{
			name:     "extension_ui_request",
			input:    `{"type":"extension_ui_request","sessionId":"omp-1","id":"ui-42","method":"confirm","payload":{"title":"Run test?"}}`,
			wantType: driver.EventUIRequest,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.UIRequestID != "ui-42" || e.UIMethod != "confirm" {
					t.Fatalf("unexpected ui request: %+v", e)
				}
			},
		},
	}

	for _, tc := range lines {
		t.Run(tc.name, func(t *testing.T) {
			evts, err := d.ParseLine([]byte(tc.input))
			if err != nil {
				t.Fatalf("ParseLine error: %v", err)
			}
			if len(evts) != 1 {
				t.Fatalf("got %d events, want 1", len(evts))
			}
			if evts[0].Type != tc.wantType {
				t.Fatalf("got type %s, want %s", evts[0].Type, tc.wantType)
			}
			tc.check(t, evts[0])
		})
	}
}

func TestOMPCleanup(t *testing.T) {
	d := New()
	if !d.Capabilities().SupportsCleanup {
		t.Fatalf("expected SupportsCleanup=true for omp driver")
	}

	agentDir := t.TempDir()
	t.Setenv("PI_CODING_AGENT_DIR", agentDir)

	cwdDir := filepath.Join(agentDir, "sessions", "-tmp")
	if err := os.MkdirAll(cwdDir, 0o755); err != nil {
		t.Fatalf("mkdir sessions: %v", err)
	}

	targetID := "01a2c26f-e9bb-750a-93c2-8409f2acaf2e"
	targetFile := filepath.Join(cwdDir, "2026-12-29T15-34-03-963Z_"+targetID+".jsonl")
	targetDir := filepath.Join(cwdDir, "2026-12-29T15-34-03-963Z_"+targetID)
	otherFile := filepath.Join(cwdDir, "2026-12-29T15-35-00-000Z_keep-me-uuid.jsonl")

	if err := os.WriteFile(targetFile, []byte(`{"type":"session"}`+"\n"), 0o600); err != nil {
		t.Fatalf("write target file: %v", err)
	}
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatalf("mkdir target dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "artifact.txt"), []byte("tmp"), 0o600); err != nil {
		t.Fatalf("write artifact: %v", err)
	}
	if err := os.WriteFile(otherFile, []byte(`{"type":"session"}`+"\n"), 0o600); err != nil {
		t.Fatalf("write other file: %v", err)
	}

	if err := d.Cleanup(context.Background(), "", targetID); err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	if _, err := os.Stat(targetFile); !os.IsNotExist(err) {
		t.Fatalf("expected target session file to be removed")
	}
	if _, err := os.Stat(targetDir); !os.IsNotExist(err) {
		t.Fatalf("expected target session dir to be removed")
	}
	if _, err := os.Stat(otherFile); err != nil {
		t.Fatalf("expected unrelated session file to remain intact: %v", err)
	}

	// Idempotent second call succeeds.
	if err := d.Cleanup(context.Background(), "", targetID); err != nil {
		t.Fatalf("idempotent Cleanup failed: %v", err)
	}

	// Path traversal is rejected.
	if err := d.Cleanup(context.Background(), "", "../evil"); err == nil {
		t.Fatalf("expected error on path traversal sessionID")
	}
}
