package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// mockBotAPI is a thread-safe httptest.Server stub for the Telegram Bot API.
type mockBotAPI struct {
	mu            sync.Mutex
	server        *httptest.Server
	sentMessages  []SendMessageRequest
	editedMsgs    []EditMessageTextRequest
	answers       []AnswerCallbackQueryRequest
	documents     []string // captured filenames
	docContents   []string
	draftCalls    int
	draft404      bool
	getUpdatesErr error
	nextMsgID     int64
}

func newMockBotAPI(t *testing.T) *mockBotAPI {
	t.Helper()
	m := &mockBotAPI{nextMsgID: 100}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockBotAPI) handle(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	method := parts[len(parts)-1]

	w.Header().Set("Content-Type", "application/json")

	switch method {
	case "getMe":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":     true,
			"result": map[string]any{"id": 999, "is_bot": true, "first_name": "TeleSense", "username": "telesense_bot"},
		})
	case "getUpdates":
		m.mu.Lock()
		err := m.getUpdatesErr
		m.mu.Unlock()
		if err != nil {
			var apiErr *APIError
			if errors.As(err, &apiErr) {
				w.WriteHeader(apiErr.StatusCode)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":          false,
					"error_code":  apiErr.ErrorCode,
					"description": apiErr.Description,
				})
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": []Update{}})
	case "sendMessage":
		var req SendMessageRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		m.nextMsgID++
		id := m.nextMsgID
		m.sentMessages = append(m.sentMessages, req)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"result": Message{
				MessageID:       id,
				MessageThreadID: req.MessageThreadID,
				Chat:            Chat{ID: req.ChatID},
				Text:            req.Text,
			},
		})
	case "editMessageText":
		var req EditMessageTextRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		m.editedMsgs = append(m.editedMsgs, req)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"result": Message{
				MessageID: req.MessageID,
				Chat:      Chat{ID: req.ChatID},
				Text:      req.Text,
			},
		})
	case "sendMessageDraft":
		m.mu.Lock()
		m.draftCalls++
		fail404 := m.draft404
		m.mu.Unlock()
		if fail404 {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":          false,
				"error_code":  404,
				"description": "Not Found: method sendMessageDraft not supported",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
	case "sendDocument":
		if err := r.ParseMultipartForm(10 << 20); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 400, "description": err.Error()})
			return
		}
		f, hdr, err := r.FormFile("document")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 400, "description": err.Error()})
			return
		}
		data, _ := io.ReadAll(f)
		_ = f.Close()
		m.mu.Lock()
		m.nextMsgID++
		id := m.nextMsgID
		m.documents = append(m.documents, hdr.Filename)
		m.docContents = append(m.docContents, string(data))
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":     true,
			"result": Message{MessageID: id, Chat: Chat{ID: 1}},
		})
	case "answerCallbackQuery":
		var req AnswerCallbackQueryRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		m.answers = append(m.answers, req)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
	case "sendChatAction", "setMyCommands":
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
	default:
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 404, "description": "unknown method"})
	}
}

type stubCommandHandler struct {
	mu           sync.Mutex
	activeEngine string
	newCalls     int
	resetCalls   int
	lastDynamic  string
}

func (s *stubCommandHandler) HandleNewSession(_ context.Context, _ TopicKey, _ string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.newCalls++
	return fmt.Sprintf("New session started on %s.", s.activeEngine), nil
}

func (s *stubCommandHandler) HandleEngineCommand(_ context.Context, _ TopicKey, engine, _ string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.activeEngine = engine
	return fmt.Sprintf("Active engine: %s", engine), nil
}

func (s *stubCommandHandler) HandleCommand(_ context.Context, _ TopicKey, command, _ string) (string, error) {
	return fmt.Sprintf("ran /%s", command), nil
}

func (s *stubCommandHandler) HandleReset(_ context.Context, _ TopicKey) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resetCalls++
	return "Topic reset complete.", nil
}

func (s *stubCommandHandler) HandleStop(_ context.Context, _ TopicKey) (string, error) {
	return "", nil
}

func (s *stubCommandHandler) HandleDynamicCommand(_ context.Context, _ TopicKey, command, _ string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastDynamic = command
	return "dynamic:" + command, true, nil
}

type stubPairingHandler struct {
	paired   []int64
	rejected []int64
}

func (s *stubPairingHandler) OnPaired(_ context.Context, userID, _ int64) error {
	s.paired = append(s.paired, userID)
	return nil
}

func (s *stubPairingHandler) OnRejected(_ context.Context, userID, _ int64, _ error) error {
	s.rejected = append(s.rejected, userID)
	return nil
}

func TestPairingAndNonOwnerRejection(t *testing.T) {
	mock := newMockBotAPI(t)
	client := NewClient("test-token", WithBaseURL(mock.server.URL))
	adm := NewAdmission(0)
	adm.SetPairingCode("482910", 5*time.Minute)
	ph := &stubPairingHandler{}

	gw := NewGateway(GatewayConfig{
		Client:         client,
		Admission:      adm,
		PairingHandler: ph,
	})

	ctx := context.Background()

	// Non-owner message before pairing is rejected.
	gw.ProcessUpdate(ctx, Update{
		UpdateID: 1,
		Message: &Message{
			MessageID: 1,
			From:      &User{ID: 111},
			Chat:      Chat{ID: 111},
			Text:      "hello",
		},
	})
	if adm.OwnerID() != 0 {
		t.Fatalf("expected unpaid owner, got %d", adm.OwnerID())
	}

	// Wrong pairing code rejected.
	gw.ProcessUpdate(ctx, Update{
		UpdateID: 2,
		Message: &Message{
			MessageID: 2,
			From:      &User{ID: 111},
			Chat:      Chat{ID: 111},
			Text:      "/start 000000",
		},
	})
	if adm.OwnerID() != 0 {
		t.Fatalf("wrong code must not pair owner")
	}

	// Valid 6-digit pairing code succeeds for owner 42.
	gw.ProcessUpdate(ctx, Update{
		UpdateID: 3,
		Message: &Message{
			MessageID: 3,
			From:      &User{ID: 42},
			Chat:      Chat{ID: 42},
			Text:      "/start 482910",
		},
	})
	if adm.OwnerID() != 42 {
		t.Fatalf("expected owner 42, got %d", adm.OwnerID())
	}

	// Another user attempting to pair or message is rejected.
	gw.ProcessUpdate(ctx, Update{
		UpdateID: 4,
		Message: &Message{
			MessageID: 4,
			From:      &User{ID: 777},
			Chat:      Chat{ID: 777},
			Text:      "/start 482910",
		},
	})
	if adm.IsAuthorized(777) {
		t.Fatalf("non-owner 777 must remain unauthorized")
	}
	if len(ph.paired) != 1 || ph.paired[0] != 42 {
		t.Fatalf("unexpected paired callback list: %+v", ph.paired)
	}
	if len(ph.rejected) < 3 {
		t.Fatalf("expected at least 3 rejections, got %d", len(ph.rejected))
	}
}

func TestConflict409Detection(t *testing.T) {
	mock := newMockBotAPI(t)
	mock.getUpdatesErr = &APIError{
		Method:      "getUpdates",
		StatusCode:  http.StatusConflict,
		ErrorCode:   http.StatusConflict,
		Description: "Conflict: terminated by other getUpdates request; make sure that only one bot instance is running",
	}

	client := NewClient("test-token", WithBaseURL(mock.server.URL))
	_, err := client.GetUpdates(context.Background(), GetUpdatesRequest{Timeout: 1})
	if !IsConflict409(err) {
		t.Fatalf("expected ErrConflict409, got %v", err)
	}
	if !errors.Is(err, ErrConflict409) {
		t.Fatalf("expected errors.Is(err, ErrConflict409) to be true, got %v", err)
	}

	gw := NewGateway(GatewayConfig{Client: client, PollTimeoutSec: 1})
	runErr := gw.Run(context.Background())
	if !IsConflict409(runErr) {
		t.Fatalf("expected Gateway.Run to fail fast on 409 Conflict, got %v", runErr)
	}
}

func TestApprovalCallbacksAndExpiryCAS(t *testing.T) {
	// Round-trip checks for all ea:*, sc:*, cl:* callback formats.
	choices := []ApprovalChoice{ApprovalOnce, ApprovalSession, ApprovalDeny, ApprovalDetail}
	for _, ch := range choices {
		enc, err := EncodeApprovalCallback(ch, "abc123def456")
		if err != nil {
			t.Fatalf("encode %s: %v", ch, err)
		}
		if len(enc) > MaxCallbackDataBytes {
			t.Fatalf("callback exceeds 64 bytes: %q (%d)", enc, len(enc))
		}
		gotChoice, gotID, ok := DecodeApprovalCallback(enc)
		if !ok || gotChoice != ch || gotID != "abc123def456" {
			t.Fatalf("round-trip mismatch for %q: (%s, %s, %v)", enc, gotChoice, gotID, ok)
		}
	}

	// Oversized callback ID must fail.
	if _, err := EncodeApprovalCallback(ApprovalSession, strings.Repeat("x", 60)); err == nil {
		t.Fatalf("expected error for callback_data > 64 bytes")
	}

	// Slash confirm round-trip.
	sc, err := EncodeSlashConfirmCallback(SlashConfirmYes, "r123")
	if err != nil {
		t.Fatalf("encode sc: %v", err)
	}
	if c, id, ok := DecodeSlashConfirmCallback(sc); !ok || c != SlashConfirmYes || id != "r123" {
		t.Fatalf("unexpected sc decode: %v %s %v", c, id, ok)
	}

	// Clarify round-trip.
	cl, err := EncodeClarifyCallback("q9", 2)
	if err != nil {
		t.Fatalf("encode cl: %v", err)
	}
	if id, idx, ok := DecodeClarifyCallback(cl); !ok || id != "q9" || idx != 2 {
		t.Fatalf("unexpected cl decode: %s %d %v", id, idx, ok)
	}

	// Default TTL must be 220s.
	reg220 := NewApprovalRegistry(0)
	p220 := reg220.Register(1, 0, "rm -rf /tmp/x", "detail")
	ttl := p220.ExpiresAt.Sub(p220.CreatedAt)
	if ttl != 220*time.Second {
		t.Fatalf("expected default approval TTL 220s, got %s", ttl)
	}

	// Concurrent atomic CompareAndSwap: exactly one winner.
	var wg sync.WaitGroup
	wins := 0
	var winsMu sync.Mutex
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ch := ApprovalOnce
			if i%2 == 1 {
				ch = ApprovalDeny
			}
			_, resolveErr := reg220.Resolve(p220.ID, ch)
			if resolveErr == nil {
				winsMu.Lock()
				wins++
				winsMu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("expected exactly 1 atomic CAS winner, got %d", wins)
	}

	// Short-TTL fail-closed expiry.
	shortReg := NewApprovalRegistry(30 * time.Millisecond)
	ps := shortReg.Register(1, 0, "dangerous cmd", "details")
	got := ps.Wait()
	if got != ApprovalDeny {
		t.Fatalf("expected fail-closed ApprovalDeny on expiry, got %s", got)
	}
	if _, err := shortReg.Resolve(ps.ID, ApprovalOnce); !errors.Is(err, ErrApprovalExpired) {
		t.Fatalf("expected ErrApprovalExpired, got %v", err)
	}
}

func TestUTF16ChunkingAndMarkdownAttachmentFallback(t *testing.T) {
	// Surrogate-pair emoji counts as 2 UTF-16 code units in Telegram.
	if got := UTF16Len("🚀"); got != 2 {
		t.Fatalf("expected UTF16Len('🚀') == 2, got %d", got)
	}

	// Code-fence-aware split keeps fences balanced.
	codeBody := "```go\n" + strings.Repeat("fmt.Println(\"hello\")\n", 260) + "```"
	res := SplitMessage(codeBody, MaxMessageUTF16Len)
	if len(res.Chunks) < 2 {
		t.Fatalf("expected >= 2 chunks, got %d", len(res.Chunks))
	}
	if res.UseFileAttachment {
		t.Fatalf("did not expect file attachment for ~2 chunks")
	}
	for i, c := range res.Chunks {
		if UTF16Len(c) > MaxMessageUTF16Len {
			t.Fatalf("chunk %d exceeds 4096 UTF-16 units: %d", i, UTF16Len(c))
		}
		if strings.Count(c, "```")%2 != 0 {
			t.Fatalf("chunk %d has unbalanced code fence: %q", i, c)
		}
	}

	// >8 chunks triggers UseFileAttachment: true and SendReply uploads reply-<id>.md.
	huge := strings.Repeat("Line of output 🚀 with extra text to force many chunks.\n", 800)
	hugeSplit := SplitMessage(huge, MaxMessageUTF16Len)
	if !hugeSplit.UseFileAttachment {
		t.Fatalf("expected UseFileAttachment=true for >8 chunks (got %d chunks)", len(hugeSplit.Chunks))
	}

	mock := newMockBotAPI(t)
	client := NewClient("test-token", WithBaseURL(mock.server.URL))
	gw := NewGateway(GatewayConfig{Client: client, Admission: NewAdmission(42)})
	if err := gw.SendReply(context.Background(), NewTopicKey(42, 0), huge, nil); err != nil {
		t.Fatalf("SendReply attachment upload failed: %v", err)
	}
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.documents) != 1 {
		t.Fatalf("expected 1 uploaded document, got %d", len(mock.documents))
	}
	if !strings.HasPrefix(mock.documents[0], "reply-") || !strings.HasSuffix(mock.documents[0], ".md") {
		t.Fatalf("unexpected attachment filename: %q", mock.documents[0])
	}
}

func TestThinkRedaction(t *testing.T) {
	raw := "<think>internal step 1\nstep 2 reasoning</think>\n\nFinal answer here."
	res := RedactThink(raw, 20)
	if !res.HadThinking {
		t.Fatalf("expected HadThinking=true")
	}
	if res.VisibleText != "Final answer here." {
		t.Fatalf("unexpected visible text: %q", res.VisibleText)
	}
	if res.ThinkPreview == "" {
		t.Fatalf("expected non-empty ThinkPreview")
	}

	// Unclosed streaming <think> block must also be scrubbed.
	streaming := "Hello <think>secret partial reasoning"
	got := ScrubThink(streaming)
	if got != "Hello" {
		t.Fatalf("expected open <think> to be scrubbed, got %q", got)
	}
}

func TestRateBudgetWindowsSpacingAndRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	var slept []time.Duration
	budget := NewRateBudget(WithBudgetClock(
		func() time.Time { return now },
		func(_ context.Context, d time.Duration) error {
			slept = append(slept, d)
			now = now.Add(d)
			return nil
		},
	))

	ctx := context.Background()
	// First call immediate.
	if err := budget.Acquire(ctx, 1, "peer1"); err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	// Second immediate call to same chat waits 1.0s spacing.
	if err := budget.Acquire(ctx, 1, "peer1"); err != nil {
		t.Fatalf("second acquire: %v", err)
	}
	if len(slept) != 1 || slept[0] != time.Second {
		t.Fatalf("expected 1s per-chat spacing sleep, got %+v", slept)
	}

	// RetryAfter <= 5s waits inline.
	if err := budget.HandleRetryAfter(ctx, "peer1", "sendMessageDraft", 3*time.Second, nil); err != nil {
		t.Fatalf("expected inline wait for 3s RetryAfter, got %v", err)
	}
	// RetryAfter > 5s returns typed *FloodError.
	err := budget.HandleRetryAfter(ctx, "peer1", "sendMessageDraft", 12*time.Second, nil)
	var floodErr *FloodError
	if !errors.As(err, &floodErr) {
		t.Fatalf("expected *FloodError for 12s RetryAfter, got %v", err)
	}
	if floodErr.RetryAfter != 12*time.Second {
		t.Fatalf("unexpected FloodError RetryAfter: %s", floodErr.RetryAfter)
	}

	// Short window (20 calls / 5s) across different chats of same peer.
	slept = nil
	now2 := time.Date(2026, 12, 28, 13, 0, 0, 0, time.UTC)
	budget2 := NewRateBudget(WithBudgetClock(
		func() time.Time { return now2 },
		func(_ context.Context, d time.Duration) error {
			slept = append(slept, d)
			now2 = now2.Add(d)
			return nil
		},
	))
	for i := 0; i < 20; i++ {
		if err := budget2.Acquire(ctx, int64(100+i), "shared-peer"); err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
	}
	if wait := budget2.CheckOnly(999, "shared-peer"); wait <= 0 {
		t.Fatalf("expected 21st call within 5s to be throttled")
	}
}

func TestNewStaysOnActiveEngineAndResetTwoStepConfirm(t *testing.T) {
	mock := newMockBotAPI(t)
	client := NewClient("test-token", WithBaseURL(mock.server.URL))
	cmdH := &stubCommandHandler{activeEngine: "claude"}
	gw := NewGateway(GatewayConfig{
		Client:         client,
		Admission:      NewAdmission(42),
		CommandHandler: cmdH,
	})
	ctx := context.Background()

	// Switch to /claude, then issue /new — must stay on claude without asking!
	gw.ProcessUpdate(ctx, Update{
		UpdateID: 10,
		Message:  &Message{MessageID: 10, From: &User{ID: 42}, Chat: Chat{ID: 42}, Text: "/new"},
	})
	cmdH.mu.Lock()
	if cmdH.newCalls != 1 || cmdH.activeEngine != "claude" {
		cmdH.mu.Unlock()
		t.Fatalf("expected /new to stay on claude (calls=%d, engine=%s)", cmdH.newCalls, cmdH.activeEngine)
	}
	cmdH.mu.Unlock()

	mock.mu.Lock()
	if len(mock.sentMessages) == 0 || mock.sentMessages[0].ReplyMarkup != nil {
		mock.mu.Unlock()
		t.Fatalf("/new must NOT prompt with an inline keyboard")
	}
	mock.mu.Unlock()

	// /reset MUST send a 2-step inline keyboard (sc:confirm:<id> / sc:cancel:<id>).
	gw.ProcessUpdate(ctx, Update{
		UpdateID: 11,
		Message:  &Message{MessageID: 11, From: &User{ID: 42}, Chat: Chat{ID: 42}, Text: "/reset"},
	})
	mock.mu.Lock()
	resetMsg := mock.sentMessages[len(mock.sentMessages)-1]
	mock.mu.Unlock()
	if resetMsg.ReplyMarkup == nil || len(resetMsg.ReplyMarkup.InlineKeyboard) == 0 {
		t.Fatalf("expected inline keyboard on /reset")
	}
	confirmData := resetMsg.ReplyMarkup.InlineKeyboard[0][0].CallbackData
	if !strings.HasPrefix(confirmData, "sc:confirm:") {
		t.Fatalf("unexpected confirm callback: %q", confirmData)
	}

	// Clicking confirm executes HandleReset once.
	gw.ProcessUpdate(ctx, Update{
		UpdateID: 12,
		CallbackQuery: &CallbackQuery{
			ID:   "cb-1",
			From: User{ID: 42},
			Data: confirmData,
		},
	})
	cmdH.mu.Lock()
	resets := cmdH.resetCalls
	cmdH.mu.Unlock()
	if resets != 1 {
		t.Fatalf("expected 1 reset execution, got %d", resets)
	}
}

func TestDraftFallbackAndTopicNormalization(t *testing.T) {
	mock := newMockBotAPI(t)
	mock.draft404 = true
	client := NewClient("test-token", WithBaseURL(mock.server.URL))

	msg, usedDraft, err := client.SendMessageDraftWithFallback(context.Background(), SendMessageDraftRequest{
		ChatID: 42,
		Text:   "drafting...",
	}, 555)
	if err != nil {
		t.Fatalf("draft fallback failed: %v", err)
	}
	if usedDraft {
		t.Fatalf("expected usedDraft=false when server returns 404")
	}
	if msg == nil || msg.MessageID != 555 {
		t.Fatalf("expected fallback edit on message 555, got %+v", msg)
	}

	// Topic normalization: 0 and 1 -> lobby (0), >1 preserved.
	if k := NewTopicKey(42, 1); !k.IsLobby() || k.ThreadID != 0 {
		t.Fatalf("expected thread_id 1 normalized to lobby 0, got %+v", k)
	}
	if k := NewTopicKey(42, 123); k.IsLobby() || k.ThreadID != 123 {
		t.Fatalf("expected thread_id 123 preserved, got %+v", k)
	}
	if !IsDeadTopicError(&APIError{ErrorCode: 400, Description: "Bad Request: message thread not found"}) {
		t.Fatalf("expected dead-topic classification")
	}
}

func TestToolProgressBubbleAndMediaHelpers(t *testing.T) {
	mock := newMockBotAPI(t)
	client := NewClient("test-token", WithBaseURL(mock.server.URL))
	bubble := NewToolProgressBubble(client, nil, NewTopicKey(42, 0))
	bubble.Record("bash", "running", "go test ./...")
	if err := bubble.Flush(context.Background(), true); err != nil {
		t.Fatalf("initial flush: %v", err)
	}
	if bubble.MessageID() == 0 {
		t.Fatalf("expected non-zero bubble message ID")
	}
	bubble.Record("bash", "done", "ok")
	if err := bubble.Flush(context.Background(), true); err != nil {
		t.Fatalf("update flush: %v", err)
	}
	mock.mu.Lock()
	if len(mock.editedMsgs) != 1 || mock.editedMsgs[0].ParseMode != ParseModeHTML ||
		!strings.Contains(mock.editedMsgs[0].Text, "💻 terminal") ||
		!strings.Contains(mock.editedMsgs[0].Text, `<pre><code class="language-shell">ok</code></pre>`) {
		mock.mu.Unlock()
		t.Fatalf("expected coalesced HTML edit with Hermes terminal block, got %+v", mock.editedMsgs)
	}
	mock.mu.Unlock()

	if fn := BuildReplyMarkdownFilename("abc/123"); fn != "reply-abc-123.md" {
		t.Fatalf("unexpected filename: %q", fn)
	}
	media := ExtractInboundMedia(&Message{
		Photo: []PhotoSize{
			{FileID: "small", Width: 90},
			{FileID: "large", Width: 1280},
		},
		Caption: "screenshot",
	})
	if media == nil || media.FileID != "large" || media.Kind != "photo" {
		t.Fatalf("expected largest photo extracted, got %+v", media)
	}
}
