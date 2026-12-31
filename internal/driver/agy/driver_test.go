package agy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lustresense/telesense/internal/driver"
)

func TestAGYBuildArgsAndEncode(t *testing.T) {
	d := New()
	args := d.BuildArgs(driver.SpawnRequest{SessionID: "conv-1", Resume: true, Model: "gemini-2.5-pro"})
	if slices.Contains(args, "-p") {
		t.Fatalf("AGY persistent stream must NOT include -p: %v", args)
	}
	if slices.Contains(args, "--resume") {
		t.Fatalf("AGY must use --conversation, not --resume: %v", args)
	}
	for _, flag := range []string{"--dangerously-skip-permissions", "--input-format", "--output-format", "stream-json", "--model", "gemini-2.5-pro", "--conversation", "conv-1"} {
		if !slices.Contains(args, flag) {
			t.Fatalf("missing flag %q in %v", flag, args)
		}
	}
	frame, err := EncodeUserMessage("hello agy")
	if err != nil {
		t.Fatalf("EncodeUserMessage: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(frame, &decoded); err != nil {
		t.Fatalf("invalid stdin json: %v", err)
	}
	if decoded["event"] != "user" {
		t.Fatalf("expected event=user, got %v", decoded["event"])
	}
	msg := decoded["message"].(map[string]any)
	if msg["content"] != "hello agy" {
		t.Fatalf("expected content='hello agy', got %v", msg["content"])
	}
}

func TestAGYParseLineRealAgyTgGoldenJSONL(t *testing.T) {
	d := New()
	cases := []struct {
		name     string
		line     string
		wantType driver.TurnEventType
		check    func(t *testing.T, e driver.TurnEvent)
	}{
		{
			name:     "init_nested",
			line:     `{"event":"init","init":{"conversation_id":"agy-99"}}`,
			wantType: driver.EventSessionInit,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.SessionID != "agy-99" {
					t.Fatalf("got session %q", e.SessionID)
				}
			},
		},
		{
			name:     "step_update_thinking_delta",
			line:     `{"event":"step_update","step_update":{"conversation_id":"agy-99","step_index":1,"step_type":"agent_thought","thinking_delta":"Analyzing...","duration_seconds":1.5,"usage":{"thinking_tokens":42}}}`,
			wantType: driver.EventThinkingDelta,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.Text != "Analyzing..." || e.SessionID != "agy-99" {
					t.Fatalf("unexpected thinking event: %+v", e)
				}
				if e.DurationMS != 1500 {
					t.Fatalf("DurationMS = %d, want 1500", e.DurationMS)
				}
				if e.Usage == nil || e.Usage.ThinkingTokens != 42 {
					t.Fatalf("unexpected Usage: %+v", e.Usage)
				}
			},
		},
		{
			name:     "step_update_agent_response_delta",
			line:     `{"event":"step_update","step_update":{"conversation_id":"agy-99","step_index":2,"step_type":"agent_response","state":"ACTIVE","text_delta":"Working..."}}`,
			wantType: driver.EventTextDelta,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.Text != "Working..." || e.SessionID != "agy-99" {
					t.Fatalf("got text %q sid %q", e.Text, e.SessionID)
				}
			},
		},
		{
			name:     "step_update_tool_active",
			line:     `{"event":"step_update","step_update":{"conversation_id":"agy-99","step_index":3,"step_type":"tool","state":"ACTIVE","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"go test ./..."}}}}`,
			wantType: driver.EventToolStart,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.ToolName != "run_command" || e.ToolCallID != "step-3" {
					t.Fatalf("unexpected tool start: %+v", e)
				}
				if e.ToolInput["CommandLine"] != "go test ./..." {
					t.Fatalf("missing CommandLine in ToolInput: %+v", e.ToolInput)
				}
			},
		},
		{
			name:     "step_update_tool_error",
			line:     `{"event":"step_update","step_update":{"conversation_id":"agy-99","step_index":3,"step_type":"tool","state":"ERROR","tool_name":"run_command","tool_info":{"name":"run_command","error":"exit status 1"}}}`,
			wantType: driver.EventToolEnd,
			check: func(t *testing.T, e driver.TurnEvent) {
				if !e.IsError || e.ErrorMessage != "exit status 1" {
					t.Fatalf("unexpected tool error: %+v", e)
				}
			},
		},
		{
			name:     "result_success_response",
			line:     `{"event":"result","result":{"conversation_id":"agy-99","status":"SUCCESS","response":"All checks passed."}}`,
			wantType: driver.EventTurnResult,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.IsError || e.Text != "All checks passed." || e.SessionID != "agy-99" {
					t.Fatalf("unexpected result: %+v", e)
				}
			},
		},
		{
			name:     "result_canceled_status",
			line:     `{"event":"result","result":{"conversation_id":"agy-99","status":"CANCELED"}}`,
			wantType: driver.EventTurnStopped,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.IsError || e.SessionID != "agy-99" {
					t.Fatalf("expected non-error turn_stopped: %+v", e)
				}
			},
		},
		{
			name:     "result_cancelled_status_british",
			line:     `{"event":"result","result":{"conversation_id":"agy-99","status":"CANCELLED"}}`,
			wantType: driver.EventTurnStopped,
			check: func(t *testing.T, e driver.TurnEvent) {
				if e.IsError {
					t.Fatalf("expected non-error turn_stopped: %+v", e)
				}
			},
		},
		{
			name:     "result_error_status",
			line:     `{"event":"result","result":{"conversation_id":"agy-99","status":"ERROR","error":"quota exceeded"}}`,
			wantType: driver.EventTurnResult,
			check: func(t *testing.T, e driver.TurnEvent) {
				if !e.IsError || e.ErrorMessage != "quota exceeded" {
					t.Fatalf("expected error result: %+v", e)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			events, err := d.ParseLine([]byte(tc.line))
			if err != nil {
				t.Fatalf("ParseLine error: %v", err)
			}
			if len(events) != 1 {
				t.Fatalf("expected 1 event, got %d", len(events))
			}
			if events[0].Type != tc.wantType {
				t.Fatalf("type = %q, want %q", events[0].Type, tc.wantType)
			}
			tc.check(t, events[0])
		})
	}
}

func TestIsStaleConversationErr(t *testing.T) {
	if !IsStaleConversationErr(errors.New("Conversation abc not found"), "") {
		t.Fatalf("expected true for conversation not found error")
	}
	if !IsStaleConversationErr(nil, "error: conversation xyz not found") {
		t.Fatalf("expected true for stderr tail match")
	}
	if IsStaleConversationErr(errors.New("network timeout"), "connection refused") {
		t.Fatalf("expected false for unrelated error")
	}
}

func TestLookupTranscriptThinkingAt(t *testing.T) {
	home := t.TempDir()
	// Path traversal must be rejected.
	if got := lookupTranscriptThinkingAt(home, "../escape", 1); got != "" {
		t.Fatalf("expected empty for traversal convID, got %q", got)
	}
	if got := lookupTranscriptThinkingAt(home, "a/b", 1); got != "" {
		t.Fatalf("expected empty for slash convID, got %q", got)
	}

	logDir := filepath.Join(home, ".gemini", "antigravity-cli", "brain", "conv-42", ".system_generated", "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	transcriptPath := filepath.Join(logDir, "transcript.jsonl")
	line := `{"step_index":3,"thinking":"checking token sk-1234567890abcdefghijklmnop safely"}` + "\n"
	if err := os.WriteFile(transcriptPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	got := lookupTranscriptThinkingAt(home, "conv-42", 3)
	if !strings.Contains(got, "checking token") {
		t.Fatalf("expected thinking text, got %q", got)
	}
	if strings.Contains(got, "sk-1234567890") {
		t.Fatalf("expected secret to be redacted, got %q", got)
	}
	// Leading dash and whitespace must be rejected.
	if got := lookupTranscriptThinkingAt(home, "-bad", 1); got != "" {
		t.Fatalf("expected empty for leading-dash convID, got %q", got)
	}
	if got := lookupTranscriptThinkingAt(home, "bad id", 1); got != "" {
		t.Fatalf("expected empty for whitespace convID, got %q", got)
	}
}

func TestAGYSuppressesDuplicateAgentResponseOnDone(t *testing.T) {
	d := New()
	evts, err := d.ParseLine([]byte(`{"event":"step_update","step_update":{"conversation_id":"c1","step_index":5,"step_type":"agent_response","state":"ACTIVE","text_delta":"Hi "}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventTextDelta {
		t.Fatalf("expected delta, got %+v err=%v", evts, err)
	}
	// DONE with full text for same step_index must NOT emit duplicate EventTextDelta.
	evts, err = d.ParseLine([]byte(`{"event":"step_update","step_update":{"conversation_id":"c1","step_index":5,"step_type":"agent_response","state":"DONE","text":"Hi there"}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventRaw {
		t.Fatalf("expected EventRaw suppressing duplicate text on DONE, got %+v err=%v", evts, err)
	}
	// DONE with full text for a different step_index without prior delta MUST emit EventTextDelta.
	evts, err = d.ParseLine([]byte(`{"event":"step_update","step_update":{"conversation_id":"c1","step_index":6,"step_type":"agent_response","state":"DONE","text":"Fallback"}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventTextDelta || evts[0].Text != "Fallback" {
		t.Fatalf("expected EventTextDelta when no delta was streamed, got %+v err=%v", evts, err)
	}
}

func TestAGYIgnoresNonJSONStdoutLines(t *testing.T) {
	d := New()
	evts, err := d.ParseLine([]byte("some diagnostic stdout banner"))
	if err != nil || len(evts) != 0 {
		t.Fatalf("expected non-JSON stdout to be ignored cleanly, got evts=%+v err=%v", evts, err)
	}
}

func TestAGYResultParsesUsageAndDuration(t *testing.T) {
	d := New()
	evts, err := d.ParseLine([]byte(`{"event":"result","result":{"conversation_id":"c1","status":"SUCCESS","response":"ok","duration_seconds":2.25,"usage":{"input_tokens":10,"output_tokens":5,"thinking_tokens":3}}}`))
	if err != nil || len(evts) != 1 {
		t.Fatalf("unexpected result: %+v err=%v", evts, err)
	}
	e := evts[0]
	if e.DurationMS != 2250 {
		t.Fatalf("DurationMS = %d, want 2250", e.DurationMS)
	}
	if e.Usage == nil || e.Usage.InputTokens != 10 || e.Usage.OutputTokens != 5 || e.Usage.ThinkingTokens != 3 || e.Usage.TotalTokens != 15 {
		t.Fatalf("unexpected Usage: %+v", e.Usage)
	}
}

func TestAGYCleanupRejectsInvalidSessionID(t *testing.T) {
	d := New()
	for _, bad := range []string{"-flag", "a b", "../escape", `a\b`, "a/b"} {
		if err := d.Cleanup(t.Context(), "agy", bad); err == nil {
			t.Fatalf("expected error for invalid sessionID %q", bad)
		}
	}
}

func TestAGYAgentResponseDoneThinkingLookupAndFallback(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	logDir := filepath.Join(home, ".gemini", "antigravity-cli", "brain", "conv-think", ".system_generated", "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	transcriptPath := filepath.Join(logDir, "transcript.jsonl")
	if err := os.WriteFile(transcriptPath, []byte(`{"step_index":7,"thinking":"planning carefully"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	d := New()

	// 1. Transcript hit emits EventThinkingDelta with "💭 " + clean, plus EventTextDelta.
	evts, err := d.ParseLine([]byte(`{"event":"step_update","step_update":{"conversation_id":"conv-think","step_index":7,"step_type":"agent_response","state":"DONE","text":"Final answer","usage":{"thinking_tokens":120}}}`))
	if err != nil {
		t.Fatalf("ParseLine error: %v", err)
	}
	if len(evts) != 2 {
		t.Fatalf("expected 2 events (thinking + text), got %d: %+v", len(evts), evts)
	}
	if evts[0].Type != driver.EventThinkingDelta || evts[0].Text != "💭 planning carefully" {
		t.Fatalf("unexpected thinking event: %+v", evts[0])
	}
	if evts[1].Type != driver.EventTextDelta || evts[1].Text != "Final answer" {
		t.Fatalf("unexpected text event: %+v", evts[1])
	}

	// 2. Transcript miss with duration emits "💭 Berpikir (%.1fs, %d tok)".
	evts, err = d.ParseLine([]byte(`{"event":"step_update","step_update":{"conversation_id":"conv-miss","step_index":8,"step_type":"agent_response","state":"DONE","text":"Done","duration_seconds":2.3,"usage":{"thinking_tokens":50}}}`))
	if err != nil {
		t.Fatalf("ParseLine error: %v", err)
	}
	if len(evts) != 2 {
		t.Fatalf("expected 2 events, got %d: %+v", len(evts), evts)
	}
	if evts[0].Type != driver.EventThinkingDelta || evts[0].Text != "💭 Berpikir (2.3s, 50 tok)" {
		t.Fatalf("unexpected fallback thinking event: %+v", evts[0])
	}

	// 3. Transcript miss without duration emits "💭 Berpikir (%d tok)", and suppresses duplicate text when already streamed.
	_, _ = d.ParseLine([]byte(`{"event":"step_update","step_update":{"conversation_id":"conv-miss","step_index":9,"step_type":"agent_response","state":"ACTIVE","text_delta":"Hi"}}`))
	evts, err = d.ParseLine([]byte(`{"event":"step_update","step_update":{"conversation_id":"conv-miss","step_index":9,"step_type":"agent_response","state":"DONE","text":"Hi","usage":{"thinking_tokens":15}}}`))
	if err != nil {
		t.Fatalf("ParseLine error: %v", err)
	}
	if len(evts) != 1 || evts[0].Type != driver.EventThinkingDelta || evts[0].Text != "💭 Berpikir (15 tok)" {
		t.Fatalf("expected single token-only fallback thinking event, got %+v", evts)
	}
}

func TestAGYSeenStepsDedupRepeatedToolEvents(t *testing.T) {
	d := New()

	// First PENDING event for step 10 emits EventToolStart.
	evts, err := d.ParseLine([]byte(`{"event":"step_update","step_update":{"conversation_id":"c1","step_index":10,"step_type":"tool","state":"PENDING","tool_name":"bash"}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventToolStart {
		t.Fatalf("expected initial EventToolStart, got evts=%+v err=%v", evts, err)
	}

	// Repeated RUNNING and ACTIVE events for same step 10 are deduped.
	for _, st := range []string{"RUNNING", "ACTIVE", "ACTIVE"} {
		evts, err = d.ParseLine([]byte(`{"event":"step_update","step_update":{"conversation_id":"c1","step_index":10,"step_type":"tool","state":"` + st + `","tool_name":"bash"}}`))
		if err != nil || len(evts) != 0 {
			t.Fatalf("expected duplicate %s on step 10 to be suppressed, got evts=%+v err=%v", st, evts, err)
		}
	}

	// Different step_index (11) still emits EventToolStart.
	evts, err = d.ParseLine([]byte(`{"event":"step_update","step_update":{"conversation_id":"c1","step_index":11,"step_type":"tool","state":"ACTIVE","tool_name":"bash"}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventToolStart {
		t.Fatalf("expected EventToolStart for step 11, got evts=%+v err=%v", evts, err)
	}

	// DONE on step 10 emits EventToolEnd and clears seenSteps for step 10.
	evts, err = d.ParseLine([]byte(`{"event":"step_update","step_update":{"conversation_id":"c1","step_index":10,"step_type":"tool","state":"DONE","tool_name":"bash"}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventToolEnd {
		t.Fatalf("expected EventToolEnd for step 10, got evts=%+v err=%v", evts, err)
	}

	// After DONE, a new ACTIVE on step 10 is no longer suppressed.
	evts, err = d.ParseLine([]byte(`{"event":"step_update","step_update":{"conversation_id":"c1","step_index":10,"step_type":"tool","state":"ACTIVE","tool_name":"bash"}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventToolStart {
		t.Fatalf("expected EventToolStart after DONE cleared step 10, got evts=%+v err=%v", evts, err)
	}
}

func TestAGYNonDoneTextMarksStreamed(t *testing.T) {
	d := New()
	// Non-DONE agent_response carrying `text` (no text_delta) emits EventTextDelta and marks step streamed.
	evts, err := d.ParseLine([]byte(`{"event":"step_update","step_update":{"conversation_id":"c1","step_index":21,"step_type":"agent_response","state":"ACTIVE","text":"Hello world"}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventTextDelta || evts[0].Text != "Hello world" {
		t.Fatalf("expected initial EventTextDelta, got evts=%+v err=%v", evts, err)
	}
	// Subsequent DONE with same step_index must NOT emit duplicate EventTextDelta.
	evts, err = d.ParseLine([]byte(`{"event":"step_update","step_update":{"conversation_id":"c1","step_index":21,"step_type":"agent_response","state":"DONE","text":"Hello world"}}`))
	if err != nil || len(evts) != 1 || evts[0].Type != driver.EventRaw {
		t.Fatalf("expected EventRaw suppressing duplicate DONE text, got evts=%+v err=%v", evts, err)
	}
}

func TestAGYRunTurnNoRetryAfterProgress(t *testing.T) {
	dir := t.TempDir()
	counterFile := filepath.Join(dir, "count")
	script := filepath.Join(dir, "fake-agy.sh")
	body := `#!/bin/sh
n=0
if [ -f "` + counterFile + `" ]; then n=$(cat "` + counterFile + `"); fi
n=$((n+1))
echo "$n" > "` + counterFile + `"
printf '{"event":"step_update","step_update":{"conversation_id":"c1","step_index":1,"step_type":"agent_response","state":"ACTIVE","text_delta":"partial"}}\n'
printf '{"event":"result","result":{"conversation_id":"c1","status":"ERROR","error":"conversation c1 not found"}}\n'
exit 1
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	d := New()
	var seen []driver.TurnEvent
	_, _ = d.RunTurn(t.Context(), driver.SpawnRequest{
		BinaryPath: script,
		SessionID:  "c1",
		Resume:     true,
		Prompt:     "hi",
	}, driver.AbsorbSinkFunc(func(_ context.Context, ev driver.TurnEvent) {
		seen = append(seen, ev)
	}))
	rawCount, err := os.ReadFile(counterFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(rawCount)) != "1" {
		t.Fatalf("expected no stale retry after progress event (count=1), got %q", strings.TrimSpace(string(rawCount)))
	}
	if len(seen) == 0 {
		t.Fatal("expected at least one event forwarded to sink")
	}
}
