package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lustresense/telesense/internal/calibrate"
	"github.com/lustresense/telesense/internal/driver"
	"github.com/lustresense/telesense/internal/store"
	"github.com/lustresense/telesense/internal/telegram"
	"github.com/lustresense/telesense/internal/ui/web"
)

type stubHandle struct {
	sessionID string
	sink      driver.AbsorbSink
	output    string
	mu        sync.Mutex
	prompted  bool
}

func (h *stubHandle) SessionID() string { return h.sessionID }
func (h *stubHandle) SendPrompt(ctx context.Context, _ string) error {
	h.mu.Lock()
	h.prompted = true
	h.mu.Unlock()
	if h.sink != nil && h.output != "" {
		h.sink.OnEvent(ctx, driver.TurnEvent{Type: driver.EventTurnResult, Text: h.output})
	}
	return nil
}
func (h *stubHandle) RespondUI(_ context.Context, _ string, _ map[string]any) error { return nil }
func (h *stubHandle) Wait(_ context.Context) error                                  { return nil }
func (h *stubHandle) Cancel() error                                                 { return nil }
func (h *stubHandle) Close() error                                                  { return nil }

type stubDriver struct {
	name      string
	binary    string
	runTurnFn func(ctx context.Context, req driver.SpawnRequest, sink driver.AbsorbSink) (*driver.TurnEvent, error)
	startOut  string
}

func (d *stubDriver) Name() string { return d.name }
func (d *stubDriver) Capabilities() driver.Capabilities {
	return driver.Capabilities{
		Name:            d.name,
		DisplayName:     d.name,
		Mode:            driver.ModePersistentStream,
		BinaryName:      d.binary,
		SupportsCancel:  true,
		SupportsCleanup: false,
	}
}
func (d *stubDriver) Start(_ context.Context, req driver.SpawnRequest, sink driver.AbsorbSink) (driver.SessionHandle, error) {
	return &stubHandle{sessionID: req.SessionID, sink: sink, output: d.startOut}, nil
}
func (d *stubDriver) RunTurn(ctx context.Context, req driver.SpawnRequest, sink driver.AbsorbSink) (*driver.TurnEvent, error) {
	if d.runTurnFn != nil {
		return d.runTurnFn(ctx, req, sink)
	}
	return &driver.TurnEvent{Type: driver.EventTurnResult, Text: "ok"}, nil
}
func (d *stubDriver) Cleanup(_ context.Context, _, _ string) error   { return nil }
func (d *stubDriver) ParseLine(_ []byte) ([]driver.TurnEvent, error) { return nil, nil }

func newTestApp(t *testing.T, cfg Config) *App {
	t.Helper()
	if cfg.HomeDir == "" {
		cfg.HomeDir = filepath.Join(t.TempDir(), ".telesense")
	}
	if cfg.WorkDir == "" {
		cfg.WorkDir = t.TempDir()
	}
	cfg.SkipLock = true
	cfg.DisableWeb = true
	cfg.DisableMCP = true
	a, err := New(cfg)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = a.Close(ctx)
	})
	return a
}

func TestApprovalBridgeRoundTrip(t *testing.T) {
	var decisionMu sync.Mutex
	allowNext := true
	decisionReason := "operator approved"

	a := newTestApp(t, Config{
		ApprovalPromptFunc: func(_ context.Context, req ApprovalRequest) (bool, string) {
			decisionMu.Lock()
			defer decisionMu.Unlock()
			return allowNext, decisionReason
		},
	})
	if err := a.Start(context.Background()); err != nil {
		t.Fatalf("a.Start: %v", err)
	}

	// Verify runtime.json has approval_url and 0600 permissions.
	rtInfo, err := os.Stat(a.RuntimeJSONPath())
	if err != nil {
		t.Fatalf("stat runtime.json: %v", err)
	}
	if perm := rtInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected runtime.json mode 0600, got %o", perm)
	}
	rawRT, err := os.ReadFile(a.RuntimeJSONPath())
	if err != nil {
		t.Fatalf("read runtime.json: %v", err)
	}
	var rf RuntimeFile
	if err := json.Unmarshal(rawRT, &rf); err != nil {
		t.Fatalf("unmarshal runtime.json: %v", err)
	}
	if rf.ApprovalURL == "" || rf.ApprovalURL != a.ApprovalURL() {
		t.Fatalf("runtime.json approval_url mismatch: rf=%q app=%q", rf.ApprovalURL, a.ApprovalURL())
	}

	post := func(token string, req ApprovalRequest) (int, ApprovalResponse) {
		t.Helper()
		b, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		httpReq, err := http.NewRequest(http.MethodPost, rf.ApprovalURL, bytes.NewReader(b))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		if token != "" {
			httpReq.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(httpReq)
		if err != nil {
			t.Fatalf("http post: %v", err)
		}
		defer resp.Body.Close()
		var out ApprovalResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		return resp.StatusCode, out
	}

	// 1. Unauthorized (missing token) -> 401
	code, out := post("", ApprovalRequest{Harness: "claude", ToolName: "bash", Command: "rm -rf /tmp/x"})
	if code != http.StatusUnauthorized || out.Approved {
		t.Fatalf("expected 401 unauth, got status=%d resp=%+v", code, out)
	}

	// 2. Unauthorized (wrong token) -> 401
	code, out = post("wrong-token", ApprovalRequest{Harness: "claude", ToolName: "bash", Command: "rm -rf /tmp/x"})
	if code != http.StatusUnauthorized || out.Approved {
		t.Fatalf("expected 401 bad token, got status=%d resp=%+v", code, out)
	}

	// 3. Approved -> 200 true
	code, out = post(a.MCPBearerToken(), ApprovalRequest{Harness: "claude", ToolName: "bash", Command: "rm -rf /tmp/x"})
	if code != http.StatusOK || !out.Approved {
		t.Fatalf("expected 200 approved=true, got status=%d resp=%+v", code, out)
	}

	// 4. Denied -> 200 false
	decisionMu.Lock()
	allowNext = false
	decisionReason = "operator denied"
	decisionMu.Unlock()
	code, out = post(a.MCPBearerToken(), ApprovalRequest{Harness: "claude", ToolName: "bash", Command: "rm -rf /tmp/x"})
	if code != http.StatusOK || out.Approved {
		t.Fatalf("expected 200 approved=false, got status=%d resp=%+v", code, out)
	}
}

func TestRunPromptForTopicSurfacesBlockedReferenceWarning(t *testing.T) {
	a := newTestApp(t, Config{})
	a.Registry.Register(&stubDriver{
		name: "stub-ref",
		runTurnFn: func(_ context.Context, _ driver.SpawnRequest, _ driver.AbsorbSink) (*driver.TurnEvent, error) {
			return &driver.TurnEvent{Type: driver.EventTurnResult, Text: "done"}, nil
		},
	})
	if err := a.SwitchEngine(context.Background(), "stub-ref"); err != nil {
		t.Fatalf("SwitchEngine: %v", err)
	}

	key := telegram.TopicKey{ChatID: 123, ThreadID: 0}
	reply, err := a.runPromptForTopic(context.Background(), key, "Please inspect @file:.env")
	if err != nil {
		t.Fatalf("runPromptForTopic error: %v", err)
	}
	if !strings.Contains(reply, "[Reference Warning:") {
		t.Fatalf("expected [Reference Warning: in reply, got: %q", reply)
	}
	if !strings.Contains(strings.ToLower(reply), "blocked") {
		t.Fatalf("expected blocked path detail in warning, got: %q", reply)
	}
}

func TestHandleStopCancelsInFlightTurn(t *testing.T) {
	a := newTestApp(t, Config{})
	started := make(chan struct{})
	a.Registry.Register(&stubDriver{
		name: "stub-slow",
		runTurnFn: func(ctx context.Context, _ driver.SpawnRequest, _ driver.AbsorbSink) (*driver.TurnEvent, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	if err := a.SwitchEngine(context.Background(), "stub-slow"); err != nil {
		t.Fatalf("SwitchEngine: %v", err)
	}

	key := telegram.TopicKey{ChatID: 456, ThreadID: 7}
	errCh := make(chan error, 1)
	go func() {
		_, err := a.runPromptForTopic(context.Background(), key, "run slow task")
		errCh <- err
	}()

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for turn to start")
	}

	stopReply, err := a.HandleStop(context.Background(), key)
	if err != nil {
		t.Fatalf("HandleStop error: %v", err)
	}
	if stopReply != "Stopped active turn." {
		t.Fatalf("unexpected HandleStop reply: %q", stopReply)
	}

	select {
	case turnErr := <-errCh:
		if !errors.Is(turnErr, context.Canceled) {
			t.Fatalf("expected context.Canceled, got: %v", turnErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for cancelled turn to exit")
	}
}

func TestDefaultAutoRakitGeneratorPath(t *testing.T) {
	a := newTestApp(t, Config{})

	// Create a tiny executable script that prints TELESENSE_OK for smoke test.
	binDir := t.TempDir()
	fakeBin := filepath.Join(binDir, "mycli")
	script := "#!/bin/sh\nif [ \"$1\" = \"--help\" ]; then\n  echo \"usage: mycli --prompt TEXT\"\n  exit 0\nfi\necho \"TELESENSE_OK\"\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}

	// Register a driver with no calibrated binary -> expect clear error.
	a.Registry.Register(&stubDriver{
		name:     "stub-uncalibrated",
		binary:   "definitely-not-installed-telesense-xyz",
		startOut: `{}`,
	})
	if err := a.SwitchEngine(context.Background(), "stub-uncalibrated"); err != nil {
		t.Fatalf("SwitchEngine: %v", err)
	}
	if _, err := a.AutoRakit(context.Background(), web.AutoRakitRequest{BinaryPath: fakeBin}); err == nil {
		t.Fatal("expected error when no active driver is calibrated")
	}

	// Now register a calibrated active driver returning valid manifest JSON.
	manifestJSON := fmt.Sprintf(
		`{"name":"mycli","binary":%q,"args":["--prompt","{{prompt}}"],"smoke_args":["--smoke"]}`,
		fakeBin,
	)
	a.Registry.Register(&stubDriver{
		name:     "stub-gen",
		binary:   "mycli",
		startOut: manifestJSON,
	})
	if err := a.SwitchEngine(context.Background(), "stub-gen"); err != nil {
		t.Fatalf("SwitchEngine: %v", err)
	}

	caps := calibrate.CapabilitiesFile{
		Binaries: map[string]calibrate.ProbedBinary{
			"stub-gen": {Name: "stub-gen", Found: true, BinaryPath: fakeBin},
		},
	}
	capsPath := filepath.Join(a.cfg.HomeDir, "capabilities.json")
	if err := calibrate.WriteCapabilitiesAtomic(capsPath, caps); err != nil {
		t.Fatalf("WriteCapabilitiesAtomic: %v", err)
	}

	res, err := a.AutoRakit(context.Background(), web.AutoRakitRequest{BinaryPath: fakeBin})
	if err != nil {
		t.Fatalf("AutoRakit with default generator failed: %v", err)
	}
	if res.Name != "mycli" {
		t.Fatalf("expected manifest name mycli, got %q", res.Name)
	}
	if _, err := os.Stat(res.TOMLPath); err != nil {
		t.Fatalf("expected TOML manifest at %s: %v", res.TOMLPath, err)
	}
}

func TestAppendMessageConcurrentMonotonicSeq(t *testing.T) {
	a := newTestApp(t, Config{})
	key := telegram.TopicKey{ChatID: 999}
	sess, err := a.createTopicSession(context.Background(), key, a.activeEngine)
	if err != nil {
		t.Fatalf("createTopicSession: %v", err)
	}

	const n = 20
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		i := i
		go func() {
			defer wg.Done()
			a.appendMessage(context.Background(), sess.ID, "user", fmt.Sprintf("msg-%d", i))
		}()
	}
	wg.Wait()

	msgs, err := a.Daemon.DB.ListMessages(context.Background(), sess.ID)
	if err != nil {
		t.Fatalf("ListMessages: %v", err)
	}
	if len(msgs) != n {
		t.Fatalf("expected %d messages, got %d", n, len(msgs))
	}
	for i, m := range msgs {
		if m.Seq != i+1 {
			t.Fatalf("expected seq %d at index %d, got %d", i+1, i, m.Seq)
		}
	}
}

func TestCancellableHandleWaitUnblocksOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	h := &cancellableHandle{sessionID: "s-wait", cancel: cancel, done: make(chan struct{})}

	waitErrCh := make(chan error, 1)
	go func() {
		waitErrCh <- h.Wait(context.Background())
	}()

	time.Sleep(20 * time.Millisecond)
	_ = h.Cancel()

	select {
	case err := <-waitErrCh:
		if err != nil {
			t.Fatalf("expected nil error on Cancel, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellableHandle.Wait deadlocked after Cancel")
	}
	if ctx.Err() == nil {
		t.Fatal("expected underlying turn context to be canceled")
	}
}

func TestHandleEngineCommandRotatesTopicSession(t *testing.T) {
	a := newTestApp(t, Config{})
	a.Registry.Register(&stubDriver{
		name: "eng-a",
		runTurnFn: func(_ context.Context, _ driver.SpawnRequest, _ driver.AbsorbSink) (*driver.TurnEvent, error) {
			return &driver.TurnEvent{Type: driver.EventTurnResult, Text: "from-a"}, nil
		},
	})
	a.Registry.Register(&stubDriver{
		name: "eng-b",
		runTurnFn: func(_ context.Context, _ driver.SpawnRequest, _ driver.AbsorbSink) (*driver.TurnEvent, error) {
			return &driver.TurnEvent{Type: driver.EventTurnResult, Text: "from-b"}, nil
		},
	})

	key := telegram.TopicKey{ChatID: 777, ThreadID: 1}
	if _, err := a.HandleEngineCommand(context.Background(), key, "eng-a", "hello"); err != nil {
		t.Fatalf("engine-a command: %v", err)
	}
	a.mu.RLock()
	sidA := a.topicSessions[key]
	a.mu.RUnlock()
	if sidA == "" {
		t.Fatal("expected session created for eng-a")
	}

	reply, err := a.HandleEngineCommand(context.Background(), key, "eng-b", "hello")
	if err != nil {
		t.Fatalf("engine-b command: %v", err)
	}
	if reply != "from-b" {
		t.Fatalf("expected reply from eng-b, got %q", reply)
	}
	a.mu.RLock()
	sidB := a.topicSessions[key]
	a.mu.RUnlock()
	if sidB == "" || sidB == sidA {
		t.Fatalf("expected topic session rotated from %s to new session, got %s", sidA, sidB)
	}
}

func TestHandleUICallbackStaleStopRejected(t *testing.T) {
	a := newTestApp(t, Config{})
	key := telegram.TopicKey{ChatID: 888, ThreadID: 2}
	_, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := &cancellableHandle{sessionID: "active-sid", cancel: cancel, done: make(chan struct{})}

	a.mu.Lock()
	a.activeHandles[key] = h
	a.mu.Unlock()

	cqStale := &telegram.CallbackQuery{
		ID:      "cq-stale",
		Data:    "ui:stop:old-sid",
		Message: &telegram.Message{Chat: telegram.Chat{ID: key.ChatID}, MessageThreadID: key.ThreadID, MessageID: 10},
	}
	handled, err := a.HandleUICallback(context.Background(), cqStale)
	if !handled || err != nil {
		t.Fatalf("expected handled=true err=nil for stale stop, got %v %v", handled, err)
	}
	select {
	case <-h.done:
		t.Fatal("stale ui:stop button must not cancel active turn")
	default:
	}

	cqLive := &telegram.CallbackQuery{
		ID:      "cq-live",
		Data:    "ui:stop:active-sid",
		Message: &telegram.Message{Chat: telegram.Chat{ID: key.ChatID}, MessageThreadID: key.ThreadID, MessageID: 10},
	}
	handled, err = a.HandleUICallback(context.Background(), cqLive)
	if !handled || err != nil {
		t.Fatalf("expected handled=true err=nil for active stop, got %v %v", handled, err)
	}
	select {
	case <-h.done:
	default:
		t.Fatal("matching ui:stop button should cancel active turn")
	}
}

func TestResumeTopicSessionRejectsAbsorbingAndUnknownEngineMeta(t *testing.T) {
	ctx := context.Background()
	a := newTestApp(t, Config{})
	key := telegram.TopicKey{ChatID: 555, ThreadID: 0}

	if err := a.SwitchEngine(ctx, "agy"); err != nil {
		t.Fatal(err)
	}

	absSess := &store.Session{ID: "abs-1", Engine: "agy", Project: "demo", Status: store.SessionStatusAbsorbing}
	if err := a.Daemon.DB.CreateSession(ctx, absSess); err != nil {
		t.Fatal(err)
	}
	if _, err := a.resumeTopicSession(ctx, key, "abs-1"); err == nil {
		t.Fatal("expected error when resuming absorbing session")
	}

	unkSess := &store.Session{ID: "unk-1", Engine: "nonexistent-engine", Project: "demo", Status: store.SessionStatusIdleReaped}
	if err := a.Daemon.DB.CreateSession(ctx, unkSess); err != nil {
		t.Fatal(err)
	}
	if _, err := a.resumeTopicSession(ctx, key, "unk-1"); err != nil {
		t.Fatalf("resumeTopicSession unk-1: %v", err)
	}
	saved, ok, err := a.Daemon.DB.GetMeta(ctx, metaActiveEng)
	if err != nil || !ok || saved != "agy" {
		t.Fatalf("expected metaActiveEng to remain agy, got %q (ok=%v err=%v)", saved, ok, err)
	}
}

func TestOnForumTopicEventPreservesExistingTopicDir(t *testing.T) {
	ctx := context.Background()
	a := newTestApp(t, Config{})
	key := telegram.TopicKey{ChatID: 321, ThreadID: 9}
	chat, thread := chatThreadStrings(key)
	wantDir := "/custom/existing/project"
	if err := a.Daemon.DB.SetMeta(ctx, topicDirMetaKey(chat, thread), wantDir); err != nil {
		t.Fatal(err)
	}

	a.OnForumTopicEvent(ctx, key, "some-matching-title")
	got, ok, err := a.Daemon.DB.GetMeta(ctx, topicDirMetaKey(chat, thread))
	if err != nil || !ok || got != wantDir {
		t.Fatalf("expected existing topic_dir %q preserved, got %q (ok=%v err=%v)", wantDir, got, ok, err)
	}
}

func TestHandleResetDeletesSessionSeq(t *testing.T) {
	ctx := context.Background()
	a := newTestApp(t, Config{})
	key := telegram.TopicKey{ChatID: 444, ThreadID: 3}
	sess, err := a.createTopicSession(ctx, key, "agy")
	if err != nil {
		t.Fatal(err)
	}
	a.appendMessage(ctx, sess.ID, "user", "hi")
	a.seqMu.Lock()
	_, existed := a.sessionSeq[sess.ID]
	a.seqMu.Unlock()
	if !existed {
		t.Fatal("expected sessionSeq entry before reset")
	}

	if _, err := a.HandleReset(ctx, key); err != nil {
		t.Fatalf("HandleReset: %v", err)
	}
	a.seqMu.Lock()
	_, stillExists := a.sessionSeq[sess.ID]
	a.seqMu.Unlock()
	if stillExists {
		t.Fatal("expected sessionSeq entry deleted after HandleReset")
	}
}
