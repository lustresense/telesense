package telegram

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestToolProgressBubbleHeartbeatWhenShowReasoningFalse(t *testing.T) {
	mock := newMockBotAPI(t)
	client := NewClient("tok", WithBaseURL(mock.server.URL))
	bubble := NewToolProgressBubble(client, nil, NewTopicKey(42, 0))
	bubble.minInterval = 0
	bubble.SetShowReasoning(false)

	ctx := context.Background()

	// UpdateThinking must remain gated when showReasoning == false.
	bubble.UpdateThinking(ctx, "💭 hidden reasoning")
	mock.mu.Lock()
	sentAfterThinking := len(mock.sentMessages)
	editedAfterThinking := len(mock.editedMsgs)
	mock.mu.Unlock()
	if sentAfterThinking != 0 || editedAfterThinking != 0 {
		t.Fatalf("expected UpdateThinking to send nothing when showReasoning=false, got sent=%d edited=%d", sentAfterThinking, editedAfterThinking)
	}

	// Empty heartbeat should be ignored.
	bubble.UpdateHeartbeat(ctx, "   ")
	mock.mu.Lock()
	sentAfterEmpty := len(mock.sentMessages)
	mock.mu.Unlock()
	if sentAfterEmpty != 0 {
		t.Fatalf("expected empty UpdateHeartbeat to send nothing, got sent=%d", sentAfterEmpty)
	}

	// UpdateHeartbeat must send even when showReasoning == false.
	const hb = "⏳ Working · 2 min · 3 tools"
	bubble.UpdateHeartbeat(ctx, hb)
	mock.mu.Lock()
	sent := append([]SendMessageRequest(nil), mock.sentMessages...)
	mock.mu.Unlock()
	if len(sent) != 1 {
		t.Fatalf("expected 1 sent message after UpdateHeartbeat, got %d", len(sent))
	}
	if !strings.Contains(sent[0].Text, hb) {
		t.Fatalf("expected sent message to contain %q, got %q", hb, sent[0].Text)
	}
	if strings.Contains(sent[0].Text, "hidden reasoning") {
		t.Fatalf("expected hidden reasoning not to appear in sent message, got %q", sent[0].Text)
	}

	// Subsequent heartbeat updates the existing message in place instead of creating duplicates.
	const hb2 = "⏳ Working · 3 min · 5 tools"
	bubble.UpdateHeartbeat(ctx, hb2)
	mock.mu.Lock()
	sentCount := len(mock.sentMessages)
	edited := append([]EditMessageTextRequest(nil), mock.editedMsgs...)
	mock.mu.Unlock()
	if sentCount != 1 {
		t.Fatalf("expected heartbeat update to edit in place (sent=1), got sent=%d", sentCount)
	}
	if len(edited) == 0 || !strings.Contains(edited[len(edited)-1].Text, hb2) {
		t.Fatalf("expected edited message to contain %q, got %+v", hb2, edited)
	}

	// Recording a tool line preserves the heartbeat on Finalize.
	bubble.Record("terminal", "running", "go test ./...")
	bubble.Finalize(ctx)
	mock.mu.Lock()
	edited = append([]EditMessageTextRequest(nil), mock.editedMsgs...)
	mock.mu.Unlock()
	last := edited[len(edited)-1].Text
	if !strings.Contains(last, hb2) || !strings.Contains(last, "terminal") {
		t.Fatalf("expected final message to contain both heartbeat and tool line, got %q", last)
	}

	// UpdateHeartbeat after Finalize (closed) must be a no-op.
	countBefore := len(edited)
	bubble.UpdateHeartbeat(ctx, "⏳ Working · 9 min · 9 tools")
	mock.mu.Lock()
	countAfter := len(mock.editedMsgs)
	mock.mu.Unlock()
	if countAfter != countBefore {
		t.Fatalf("expected UpdateHeartbeat after Finalize to be ignored, edits changed %d -> %d", countBefore, countAfter)
	}
}

func TestToolProgressBubbleConcurrentHeartbeatRecordFinalize(t *testing.T) {
	mock := newMockBotAPI(t)
	client := NewClient("tok", WithBaseURL(mock.server.URL))
	bubble := NewToolProgressBubble(client, nil, NewTopicKey(99, 0))
	bubble.minInterval = 0
	bubble.SetShowReasoning(false)

	ctx := context.Background()
	var wg sync.WaitGroup

	// Concurrent UpdateHeartbeat writers.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				bubble.UpdateHeartbeat(ctx, fmt.Sprintf("⏳ Working · %d min · %d tools", id+1, j+1))
			}
		}(i)
	}

	// Concurrent Record (tool start) writers.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				bubble.Record(fmt.Sprintf("tool_%d", id), "running", fmt.Sprintf("step %d", j))
			}
		}(i)
	}

	// Concurrent Finalize call.
	wg.Add(1)
	go func() {
		defer wg.Done()
		bubble.Finalize(ctx)
	}()

	wg.Wait()
}
