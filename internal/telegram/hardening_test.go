package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientScrubNonJSONAndURLEscapedToken(t *testing.T) {
	token := "123456789:SECRET_TOKEN_ABCDEFGHIJKLMN"
	escaped := url.QueryEscape(token)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream error for " + escaped + " and /bot987654321%3AOTHERSECRETTOKEN12345678/x"))
	}))
	defer srv.Close()

	c := NewClient(token, WithBaseURL(srv.URL))
	_, err := c.GetMe(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if strings.Contains(msg, token) || strings.Contains(msg, escaped) || strings.Contains(msg, "OTHERSECRETTOKEN12345678") {
		t.Fatalf("token leaked in non-JSON APIError: %q", msg)
	}
}

func TestDownloadMediaTraversalAndSymlink(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/getFile"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"result": File{FileID: "f1", FilePath: "docs/file.txt", FileSize: 3},
			})
		case strings.Contains(r.URL.Path, "/file/bot"):
			_, _ = w.Write([]byte("abc"))
		}
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	destDir := t.TempDir()

	// Prefix with traversal must be sanitized and stay inside destDir.
	saved, err := c.DownloadMedia(context.Background(), "f1", destDir, "../../escape", "note", 1024)
	if err != nil {
		t.Fatalf("DownloadMedia with sanitized prefix failed: %v", err)
	}
	rel, err := filepath.Rel(destDir, saved)
	if err != nil || strings.HasPrefix(rel, "..") {
		t.Fatalf("downloaded file escaped destDir: %q (rel=%q, err=%v)", saved, rel, err)
	}

	// Pre-existing symlink target must be rejected.
	outside := filepath.Join(t.TempDir(), "outside.txt")
	_ = os.WriteFile(outside, []byte("keep"), 0o600)
	symPrefix := "sym"
	symPath := filepath.Join(destDir, symPrefix+"_note.txt")
	if err := os.Symlink(outside, symPath); err == nil {
		if _, err := c.DownloadMedia(context.Background(), "f1", destDir, symPrefix, "note.txt", 1024); err == nil {
			t.Fatal("expected symlink overwrite to be rejected")
		}
	}
}

func TestSendDocumentFileLocalOpenNoRetry(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	start := time.Now()
	_, err := c.SendDocumentFile(context.Background(), 1, 0, filepath.Join(t.TempDir(), "missing.bin"), "", false)
	if err == nil {
		t.Fatal("expected open error")
	}
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("SendDocumentFile retried local open failure (took %s)", elapsed)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP hits, got %d", hits.Load())
	}
}

func TestClient429FloodErrorCap(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          false,
			"error_code":  429,
			"description": "Too Many Requests: retry after 60",
			"parameters":  map[string]any{"retry_after": 60},
		})
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	_, err := c.SendMessage(context.Background(), SendMessageRequest{ChatID: 1, Text: "hi"})
	var floodErr *FloodError
	if !errors.As(err, &floodErr) {
		t.Fatalf("expected *FloodError, got %T (%v)", err, err)
	}
	if floodErr.RetryAfter != 60*time.Second {
		t.Fatalf("expected 60s retry_after, got %s", floodErr.RetryAfter)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected immediate FloodError after 1 attempt, got %d", hits.Load())
	}
}

func TestSplitOversizedHTMLChunksUTF16AndFenceAware(t *testing.T) {
	codeBody := strings.Repeat("fmt.Println(\"hello\")\n", 140)
	md := "```go\n" + codeBody + "```"
	chunks := splitOversizedHTMLChunks([]string{md})
	if len(chunks) < 2 {
		t.Fatalf("expected split into multiple chunks, got %d", len(chunks))
	}
	for i, ch := range chunks {
		htmlLen := UTF16Len(MarkdownToTelegramHTML(ch))
		if htmlLen > MaxMessageUTF16Len {
			t.Fatalf("chunk %d HTML exceeds UTF-16 limit: %d", i, htmlLen)
		}
		if strings.Count(ch, "```")%2 != 0 {
			t.Fatalf("chunk %d has unbalanced code fence", i)
		}
	}
}

func TestSendMessageThreadFallbackReturnsRetryErr(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req SendMessageRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		if req.MessageThreadID == 77 {
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 400, "description": "Bad Request: message thread not found"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 400, "description": "Bad Request: chat not found"})
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	_, err := c.SendMessage(context.Background(), SendMessageRequest{ChatID: 1, MessageThreadID: 77, Text: "hi"})
	if err == nil || !strings.Contains(err.Error(), "chat not found") {
		t.Fatalf("expected retry error 'chat not found', got %v", err)
	}
}

type captureRouter struct {
	got chan *Message
}

func (r *captureRouter) HandleMessage(_ context.Context, _ TopicKey, msg *Message, _ *InboundMedia) (string, error) {
	r.got <- msg
	return "", nil
}

func TestGatewayStopMediaGroupsFlushesBuffered(t *testing.T) {
	router := &captureRouter{got: make(chan *Message, 1)}
	gw := NewGateway(GatewayConfig{
		Client:        NewClient("tok"),
		Admission:     NewAdmission(42),
		Router:        router,
		CoalesceDelay: 10 * time.Second,
		CoalesceMax:   10 * time.Second,
	})
	ctx, cancel := context.WithCancel(context.Background())
	key := NewTopicKey(100, 1)
	gw.bufferMediaGroup(ctx, key, &Message{
		MessageID:    1,
		MediaGroupID: "alb1",
		From:         &User{ID: 42},
		Chat:         Chat{ID: 100},
		Photo:        []PhotoSize{{FileID: "p1"}},
	})
	gw.stopMediaGroups(ctx)

	select {
	case msg := <-router.got:
		if msg == nil || msg.MediaGroupID != "alb1" {
			t.Fatalf("unexpected flushed album message: %+v", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for flushed album message to be delivered")
	}
	cancel()
	gw.wg.Wait()

	gw.queueMu.Lock()
	_, exists := gw.mediaGroups[key.String()+":alb1"]
	gw.queueMu.Unlock()
	if exists {
		t.Fatal("expected buffered media group to be removed on shutdown")
	}
}

func TestGatewayCallbackOwnershipCheck(t *testing.T) {
	mock := newMockBotAPI(t)
	adm := NewAdmission(42)
	gw := NewGateway(GatewayConfig{
		Client:    NewClient("tok", WithBaseURL(mock.server.URL)),
		Admission: adm,
	})

	ctx := context.Background()
	pending := gw.approvals.Register(100, 0, "run rm?", "detail")
	pending.UserID = 42

	// Wrong chat must not resolve/consume the approval.
	gw.handleCallbackQuery(ctx, &CallbackQuery{
		ID:      "cq1",
		From:    User{ID: 42},
		Message: &Message{MessageID: 10, Chat: Chat{ID: 999}},
		Data:    "ea:once:" + pending.ID,
	})
	if _, decided := pending.Decision(); decided {
		t.Fatal("approval must not be resolved from wrong chat")
	}

	// Same check for slash confirmation.
	sc := gw.confirms.Register("reset", 100, 0, 42)
	gw.handleCallbackQuery(ctx, &CallbackQuery{
		ID:      "cq2",
		From:    User{ID: 42},
		Message: &Message{MessageID: 11, Chat: Chat{ID: 999}},
		Data:    "sc:confirm:" + sc.ID,
	})
	if _, err := gw.confirms.Consume(sc.ID); err != nil {
		t.Fatalf("slash confirm should remain unconsumed after wrong-chat callback: %v", err)
	}

	// Same check for clarify prompt.
	cl := gw.clarifies.Register(100, 0, "pick?", []string{"A", "B"})
	gw.handleCallbackQuery(ctx, &CallbackQuery{
		ID:      "cq3",
		From:    User{ID: 42},
		Message: &Message{MessageID: 12, Chat: Chat{ID: 999}},
		Data:    "cl:" + cl.ID + ":0",
	})
	if _, _, err := gw.clarifies.Resolve(cl.ID, 0); err != nil {
		t.Fatalf("clarify should remain unresolved after wrong-chat callback: %v", err)
	}
}

func TestGatewayH5BareControlCommandExemption(t *testing.T) {
	for _, cmd := range []string{
		"model", "usage", "sessions", "project", "cd", "workspace",
		"reasoning", "thinking", "menu", "calibrate", "memory",
		"skills", "cron", "mode", "omp", "agy", "agi", "claude", "codex", "gemini",
	} {
		if !isBareControlCommand(cmd) {
			t.Fatalf("expected /%s to be exempt from H5 bare-command prompt routing", cmd)
		}
	}
}

func TestToolProgressFlushTimerNoResurrectionAndDedup(t *testing.T) {
	mock := newMockBotAPI(t)
	c := NewClient("tok", WithBaseURL(mock.server.URL))
	b := NewToolProgressBubble(c, NewRateBudget(), NewTopicKey(1, 0))
	b.minInterval = 20 * time.Millisecond
	b.SetStopCallback("ts:stop:1")

	ctx := context.Background()
	b.Record("bash", "running", "ls")
	b.Record("bash", "done", "ok")
	b.Record("bash", "done", "ok")
	if b.lines[0].RepeatCount != 2 {
		t.Fatalf("expected (x2) dedup after in-place running->done update, got RepeatCount=%d", b.lines[0].RepeatCount)
	}

	if err := b.Flush(ctx, true); err != nil {
		t.Fatal(err)
	}
	b.Record("bash", "done", "ok2")
	_ = b.Flush(ctx, false) // schedules flushTimer
	b.Finalize(ctx)

	// Wait past minInterval and verify timer-triggered flush does not overwrite finalized state.
	time.Sleep(40 * time.Millisecond)
	_ = b.flushInternal(ctx, true, true)

	mock.mu.Lock()
	edits := append([]EditMessageTextRequest(nil), mock.editedMsgs...)
	mock.mu.Unlock()
	if len(edits) == 0 {
		t.Fatal("expected finalize edit")
	}
	last := edits[len(edits)-1]
	if last.ReplyMarkup != nil && len(last.ReplyMarkup.InlineKeyboard) > 0 {
		t.Fatalf("stop button was resurrected after Finalize: %+v", last.ReplyMarkup)
	}
}

func TestExtractOutboundAttachmentsSkipsFencedAndNonAbs(t *testing.T) {
	root := t.TempDir()
	f := filepath.Join(root, "ok.txt")
	if err := os.WriteFile(f, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	text := strings.Join([]string{
		"```",
		"MEDIA:" + f,
		"```",
		"````",
		"MEDIA:" + f,
		"````",
		`MEDIA:C:\Users\me\a.png`,
	}, "\n")
	cleaned, atts := ExtractOutboundAttachmentsWithHome(text, root, root, DefaultMaxMediaBytes)
	if len(atts) != 0 {
		t.Fatalf("expected 0 attachments from fenced/non-abs lines, got %v", atts)
	}
	if runtime.GOOS != "windows" && !strings.Contains(cleaned, `MEDIA:C:\Users\me\a.png`) {
		t.Fatalf("expected Windows path kept untouched on non-Windows: %q", cleaned)
	}
}

func TestMarkdownToTelegramHTMLNoNullCollisionOrOverlap(t *testing.T) {
	in := "\x00PH0\x00 **bold ~~strike**~~ **outer **inner** end**"
	got := MarkdownToTelegramHTML(in)
	if strings.Contains(got, "\x00") {
		t.Fatalf("NUL byte leaked into HTML output: %q", got)
	}
	if strings.Contains(got, "<b><b>") || strings.Contains(got, "<b><s></b></s>") {
		t.Fatalf("invalid nested/overlapping HTML tags in %q", got)
	}
}

type memOffsetStore struct {
	mu   sync.Mutex
	vals map[string]string
}

func newMemOffsetStore() *memOffsetStore {
	return &memOffsetStore{vals: make(map[string]string)}
}

func (s *memOffsetStore) GetKV(key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.vals[key], nil
}

func (s *memOffsetStore) SetKV(key, val string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vals[key] = val
	return nil
}

func (s *memOffsetStore) getInt(key string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, _ := strconv.ParseInt(s.vals[key], 10, 64)
	return n
}

func TestOffsetTrackerContiguousWatermark(t *testing.T) {
	tr := newOffsetTracker(10)
	tr.add(10)
	tr.add(11)
	tr.add(12)

	// Completing 11 and 12 while 10 is still in-flight must NOT advance past 10.
	if off, adv := tr.markDone(11); adv || off != 10 {
		t.Fatalf("expected no advance past in-flight 10, got off=%d adv=%v", off, adv)
	}
	if off, adv := tr.markDone(12); adv || off != 10 {
		t.Fatalf("expected no advance past in-flight 10, got off=%d adv=%v", off, adv)
	}
	// Completing 10 jumps watermark to 13.
	if off, adv := tr.markDone(10); !adv || off != 13 {
		t.Fatalf("expected advance to 13, got off=%d adv=%v", off, adv)
	}

	// Non-contiguous gap: 15 then 17; completing 17 advances safely to 15 (still < 17).
	tr.add(15)
	tr.add(17)
	if off, adv := tr.markDone(17); !adv || off != 15 {
		t.Fatalf("expected safe advance to 15 with 15 still in-flight, got off=%d adv=%v", off, adv)
	}
	if off, adv := tr.markDone(15); !adv || off != 18 {
		t.Fatalf("expected advance to 18 after 15 finishes, got off=%d adv=%v", off, adv)
	}
}

func TestGatewayMediaGroupOffsetWaitsForFlush(t *testing.T) {
	store := newMemOffsetStore()
	router := &captureRouter{got: make(chan *Message, 1)}
	gw := NewGateway(GatewayConfig{
		Client:        NewClient("tok"),
		Admission:     NewAdmission(42),
		Router:        router,
		OffsetStore:   store,
		CoalesceDelay: 40 * time.Millisecond,
		CoalesceMax:   150 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	key := NewTopicKey(100, 1)
	gw.offsets.add(101)
	gw.offsets.add(102)
	gw.bufferMediaGroupWithIDs(ctx, key, &Message{
		MessageID:    1,
		MediaGroupID: "mg1",
		From:         &User{ID: 42},
		Chat:         Chat{ID: 100},
		Photo:        []PhotoSize{{FileID: "p1"}},
	}, []int64{101})
	gw.bufferMediaGroupWithIDs(ctx, key, &Message{
		MessageID:    2,
		MediaGroupID: "mg1",
		From:         &User{ID: 42},
		Chat:         Chat{ID: 100},
		Photo:        []PhotoSize{{FileID: "p2"}},
	}, []int64{102})

	// Before flush completes, offset must NOT be persisted yet.
	if got := store.getInt(offsetKVKey); got != 0 {
		t.Fatalf("expected offset 0 before media group flush, got %d", got)
	}

	select {
	case <-router.got:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for media group flush")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if store.getInt(offsetKVKey) == 103 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected persisted offset 103 after media group processed, got %d", store.getInt(offsetKVKey))
}

func TestGatewayTopicWorkerIdleEviction(t *testing.T) {
	router := &captureRouter{got: make(chan *Message, 1)}
	gw := NewGateway(GatewayConfig{
		Client:           NewClient("tok"),
		Admission:        NewAdmission(42),
		Router:           router,
		TopicIdleTimeout: 40 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	key := NewTopicKey(200, 7)
	gw.pushToTopicQueue(ctx, key, &Message{
		MessageID: 1,
		From:      &User{ID: 42},
		Chat:      Chat{ID: 200},
		Text:      "hello",
	})
	select {
	case <-router.got:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for message")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		gw.queueMu.Lock()
		_, exists := gw.topicQueues[key]
		gw.queueMu.Unlock()
		if !exists {
			gw.wg.Wait()
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("expected idle topicQueue worker and map entry to be evicted")
}

func TestGatewayMarkTopicDeadEvictsEmptyQueue(t *testing.T) {
	gw := NewGateway(GatewayConfig{
		Client:           NewClient("tok"),
		Admission:        NewAdmission(42),
		TopicIdleTimeout: 10 * time.Minute,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	key := NewTopicKey(300, 9)
	q := newTopicQueue()
	gw.queueMu.Lock()
	gw.topicQueues[key] = q
	gw.wg.Add(1)
	go gw.runTopicWorker(ctx, key, q)
	gw.queueMu.Unlock()

	gw.MarkTopicDead(key)
	gw.queueMu.Lock()
	_, exists := gw.topicQueues[key]
	gw.queueMu.Unlock()
	if exists {
		t.Fatal("expected empty topicQueue entry to be removed when topic marked dead")
	}
	gw.wg.Wait()
}

func TestGatewayStopMediaGroupsFlushesWithCancelledCtx(t *testing.T) {
	router := &captureRouter{got: make(chan *Message, 1)}
	gw := NewGateway(GatewayConfig{
		Client:        NewClient("tok"),
		Admission:     NewAdmission(42),
		Router:        router,
		CoalesceDelay: 10 * time.Second,
		CoalesceMax:   10 * time.Second,
	})
	ctx, cancel := context.WithCancel(context.Background())
	key := NewTopicKey(100, 2)
	gw.bufferMediaGroup(ctx, key, &Message{
		MessageID:    10,
		MediaGroupID: "alb-cancelled",
		From:         &User{ID: 42},
		Chat:         Chat{ID: 100},
		Photo:        []PhotoSize{{FileID: "p1"}},
	})
	cancel() // Cancel before stopMediaGroups is called.
	gw.stopMediaGroups(ctx)

	select {
	case msg := <-router.got:
		if msg == nil || msg.MediaGroupID != "alb-cancelled" {
			t.Fatalf("unexpected flushed message: %+v", msg)
		}
	default:
		t.Fatal("expected synchronous flush even when ctx is already cancelled")
	}
}

func TestGatewayClearCallbackMarkupMediaAndCaption(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	var lastMarkup json.RawMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
		method := parts[len(parts)-1]
		var body map[string]json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		methods = append(methods, method)
		lastMarkup = body["reply_markup"]
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": Message{MessageID: 55, Chat: Chat{ID: 1}}})
	}))
	defer srv.Close()

	gw := NewGateway(GatewayConfig{Client: NewClient("tok", WithBaseURL(srv.URL))})
	ctx := context.Background()

	// Media message with suffix -> editMessageCaption, NOT editMessageText.
	gw.clearCallbackMarkup(ctx, &CallbackQuery{
		Message: &Message{
			MessageID: 55,
			Chat:      Chat{ID: 1},
			Caption:   "Photo caption",
			Photo:     []PhotoSize{{FileID: "p1"}},
		},
	}, "Decision: once")

	// Media message without suffix -> editMessageReplyMarkup, NOT editMessageText.
	gw.clearCallbackMarkup(ctx, &CallbackQuery{
		Message: &Message{
			MessageID: 56,
			Chat:      Chat{ID: 1},
			Photo:     []PhotoSize{{FileID: "p2"}},
		},
	}, "")

	// Caption-only message with suffix -> editMessageCaption.
	gw.clearCallbackMarkup(ctx, &CallbackQuery{
		Message: &Message{
			MessageID: 57,
			Chat:      Chat{ID: 1},
			Caption:   "Doc caption",
		},
	}, "Confirmed.")

	mu.Lock()
	defer mu.Unlock()
	if len(methods) != 3 {
		t.Fatalf("expected 3 edit calls, got %v", methods)
	}
	if methods[0] != "editMessageCaption" || methods[1] != "editMessageReplyMarkup" || methods[2] != "editMessageCaption" {
		t.Fatalf("unexpected edit methods: %v", methods)
	}
	if !strings.Contains(string(lastMarkup), "inline_keyboard") {
		t.Fatalf("expected empty inline_keyboard reply_markup, got %s", string(lastMarkup))
	}
}

func TestRegistriesCleanupAndLazyEviction(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }

	// ApprovalRegistry
	ar := NewApprovalRegistry(10 * time.Second).WithClock(clock)
	a1 := ar.Register(1, 0, "s1", "d1")
	a2 := ar.Register(1, 0, "s2", "d2")
	_, _ = ar.Resolve(a2.ID, ApprovalOnce)
	now = now.Add(15 * time.Second)
	a3 := ar.Register(1, 0, "s3", "d3") // triggers lazy cleanup of expired a1 and decided a2
	if _, ok := ar.Get(a1.ID); ok {
		t.Fatal("expected expired approval to be evicted lazily on Register")
	}
	if _, ok := ar.Get(a2.ID); ok {
		t.Fatal("expected resolved approval to be evicted lazily on Register")
	}
	if _, ok := ar.Get(a3.ID); !ok {
		t.Fatal("expected fresh approval to remain in registry")
	}
	now = now.Add(15 * time.Second)
	if removed := ar.Cleanup(); removed != 1 {
		t.Fatalf("expected ApprovalRegistry.Cleanup() to remove 1 entry, got %d", removed)
	}

	// ClarifyRegistry
	now = time.Now()
	cr := NewClarifyRegistry(10 * time.Second).WithClock(clock)
	c1 := cr.Register(1, 0, "q1", []string{"A"})
	c2 := cr.Register(1, 0, "q2", []string{"B"})
	_, _, _ = cr.Resolve(c2.ID, 0)
	now = now.Add(15 * time.Second)
	c3 := cr.Register(1, 0, "q3", []string{"C"})
	if _, ok := cr.Get(c1.ID); ok {
		t.Fatal("expected expired clarify to be evicted lazily on Register")
	}
	if _, ok := cr.Get(c2.ID); ok {
		t.Fatal("expected resolved clarify to be evicted lazily on Register")
	}
	if _, ok := cr.Get(c3.ID); !ok {
		t.Fatal("expected fresh clarify to remain")
	}
	now = now.Add(15 * time.Second)
	if removed := cr.Cleanup(); removed != 1 {
		t.Fatalf("expected ClarifyRegistry.Cleanup() to remove 1 entry, got %d", removed)
	}

	// SlashConfirmRegistry
	now = time.Now()
	sr := NewSlashConfirmRegistry(10 * time.Second).WithClock(clock)
	s1 := sr.Register("reset", 1, 0, 42)
	s2 := sr.Register("reset", 1, 0, 42)
	_, _ = sr.Consume(s2.ID)
	now = now.Add(15 * time.Second)
	s3 := sr.Register("reset", 1, 0, 42)
	if _, ok := sr.Get(s1.ID); ok {
		t.Fatal("expected expired slash confirm to be evicted lazily on Register")
	}
	if _, ok := sr.Get(s2.ID); ok {
		t.Fatal("expected consumed slash confirm to be evicted lazily on Register")
	}
	if _, ok := sr.Get(s3.ID); !ok {
		t.Fatal("expected fresh slash confirm to remain")
	}
	now = now.Add(15 * time.Second)
	if removed := sr.Cleanup(); removed != 1 {
		t.Fatalf("expected SlashConfirmRegistry.Cleanup() to remove 1 entry, got %d", removed)
	}
}

type stubExtendedHandler struct {
	got []string
}

func (s *stubExtendedHandler) HandleExtendedCommand(_ context.Context, _ TopicKey, cmd string, args string) (CommandResponse, bool, error) {
	s.got = append(s.got, cmd+" "+args)
	return CommandResponse{Text: "ext:" + cmd, Handled: true}, true, nil
}

func (s *stubExtendedHandler) OnForumTopicEvent(context.Context, TopicKey, string) {}

func TestCommandDispatcherRoutesRulesAndSkillToExtended(t *testing.T) {
	ext := &stubExtendedHandler{}
	d := NewCommandDispatcher(nil, nil, nil)
	d.SetExtendedHandler(ext)

	key := NewTopicKey(1, 0)
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"/rules list", "ext:rules"},
		{"/rule add foo", "ext:rule"},
		{"/skill show bar", "ext:skill"},
	} {
		cmd, ok := ParseCommand(tc.raw)
		if !ok {
			t.Fatalf("ParseCommand(%q) failed", tc.raw)
		}
		resp, err := d.Dispatch(context.Background(), key, 42, cmd)
		if err != nil {
			t.Fatalf("Dispatch(%q) error: %v", tc.raw, err)
		}
		if !resp.Handled || resp.Text != tc.want {
			t.Fatalf("Dispatch(%q) = %+v, want Handled=true Text=%q", tc.raw, resp, tc.want)
		}
	}
}

func TestDefaultBotCommandsIncludesHelpAndRules(t *testing.T) {
	cmds := DefaultBotCommands()
	seen := make(map[string]string, len(cmds))
	for _, c := range cmds {
		seen[c.Command] = c.Description
	}
	for _, name := range []string{"help", "rules"} {
		desc, ok := seen[name]
		if !ok {
			t.Fatalf("expected /%s in DefaultBotCommands()", name)
		}
		if strings.TrimSpace(desc) == "" {
			t.Fatalf("expected non-empty description for /%s", name)
		}
	}

	ext := &stubExtendedHandler{}
	d := NewCommandDispatcher(nil, nil, nil)
	d.SetExtendedHandler(ext)
	cmd, ok := ParseCommand("/help")
	if !ok {
		t.Fatal("ParseCommand(/help) failed")
	}
	resp, err := d.Dispatch(context.Background(), NewTopicKey(1, 0), 42, cmd)
	if err != nil || !resp.Handled || resp.Text != "ext:help" {
		t.Fatalf("Dispatch(/help) = %+v, err=%v; want Handled=true Text=ext:help", resp, err)
	}
}

func TestScanFenceStateAndSplitNestedFourBacktickFence(t *testing.T) {
	sample := "````markdown\n```go\nfmt.Println(\"hi\")\n```\nstill inside outer fence\n"
	inFence, info, fenceLen := scanFenceState(sample, false, "", 0)
	if !inFence || info != "markdown" || fenceLen != 4 {
		t.Fatalf("expected (true, \"markdown\", 4), got (%v, %q, %d)", inFence, info, fenceLen)
	}
	inFence, info, fenceLen = scanFenceState(sample+"````\n", false, "", 0)
	if inFence || info != "" || fenceLen != 0 {
		t.Fatalf("expected closed fence, got (%v, %q, %d)", inFence, info, fenceLen)
	}

	// Build a nested 4-backtick block large enough to split across chunks.
	var sb strings.Builder
	sb.WriteString("````markdown\n```go\n")
	sb.WriteString(strings.Repeat("x := 1 // nested line\n", 15))
	sb.WriteString("```\n")
	sb.WriteString(strings.Repeat("still outer content\n", 10))
	sb.WriteString("````\n")

	res := SplitMessage(sb.String(), 220)
	if len(res.Chunks) < 2 {
		t.Fatalf("expected split into >=2 chunks, got %d", len(res.Chunks))
	}
	if !strings.HasSuffix(res.Chunks[0], "\n````") {
		t.Fatalf("expected first chunk to close with 4 backticks, got tail %q", res.Chunks[0][len(res.Chunks[0])-20:])
	}
	if !strings.HasPrefix(res.Chunks[1], "````markdown\n") {
		t.Fatalf("expected second chunk to reopen with 4-backtick markdown fence, got head %q", res.Chunks[1][:min(30, len(res.Chunks[1]))])
	}
}

func TestSendReplyDocumentFailureFallsBackToTruncatedText(t *testing.T) {
	var mu sync.Mutex
	var sentText string
	var docCalls int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendDocument"):
			docCalls++
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"ok":false,"error_code":500,"description":"upload exploded at /bot123456:ABCDEFGHIJKLMNOPQRSTUV"}`))
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			var body struct {
				Text string `json:"text"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			sentText = body.Text
			_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":99,"chat":{"id":1},"text":"ok"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewClient("123456:ABCDEFGHIJKLMNOPQRSTUV", WithBaseURL(srv.URL))
	gw := NewGateway(GatewayConfig{Client: client})
	// Exceed MaxSplitMessages (8) * MaxMessageUTF16Len (4096) to trigger SendDocument.
	oversized := strings.Repeat("hello world line\n", 2500)

	err := gw.SendReply(context.Background(), NewTopicKey(1, 0), oversized, nil)
	if err == nil {
		t.Fatal("expected SendReply to return SendDocument error")
	}

	mu.Lock()
	defer mu.Unlock()
	if docCalls < 1 {
		t.Fatalf("expected >=1 sendDocument call, got %d", docCalls)
	}
	if sentText == "" {
		t.Fatal("expected fallback truncated text message when sendDocument fails")
	}
	if !strings.Contains(sentText, "Reply attachment") || !strings.Contains(sentText, "[...truncated]") {
		t.Fatalf("unexpected fallback message: %.200q", sentText)
	}
	if strings.Contains(sentText, "ABCDEFGHIJKLMNOPQRSTUV") {
		t.Fatalf("bot token leaked in fallback error summary: %s", sentText)
	}
}

func TestToolProgressFlushUsesTimeout(t *testing.T) {
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	defer func() {
		close(stop)
		srv.Close()
	}()

	b := NewToolProgressBubble(NewClient("tok", WithBaseURL(srv.URL)), NewRateBudget(), NewTopicKey(1, 0))
	b.Record("shell", "running", "step")

	start := time.Now()
	err := b.Flush(context.Background(), true)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected Flush to fail on 5s timeout against stalled server")
	}
	if !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "deadline exceeded") {
		t.Fatalf("expected deadline exceeded error, got: %v", err)
	}
	if elapsed > 7*time.Second {
		t.Fatalf("expected Flush to time out near 5s, took %s", elapsed)
	}
}
