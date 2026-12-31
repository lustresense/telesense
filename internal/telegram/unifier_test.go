package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestMarkdownToTelegramHTMLUnified(t *testing.T) {
	md := strings.Join([]string{
		"# **Heading** Title",
		"Check `*.go dan *.md` and plain *.go dan *.md plus *italic* and **bold** and ~~strike~~.",
		"Link with parens: [`docs`](https://example.com/wiki/Go_(programming_language)).",
		"> quoted line 1",
		"> quoted line 2",
		"````md",
		"```go",
		"fmt.Println(\"<hi>\")",
		"```",
		"````",
	}, "\n")

	got := MarkdownToTelegramHTML(md)

	// No nested <b><b> from heading with bold inside.
	if strings.Contains(got, "<b><b>") {
		t.Fatalf("unexpected nested <b><b> in %q", got)
	}
	if !strings.Contains(got, "<b>Heading Title</b>") {
		t.Fatalf("expected heading bold without nesting in %q", got)
	}
	// Globs preserved, true italics converted.
	if !strings.Contains(got, "plain *.go dan *.md") {
		t.Fatalf("glob corrupted by italic parser in %q", got)
	}
	if !strings.Contains(got, "<i>italic</i>") || !strings.Contains(got, "<b>bold</b>") || !strings.Contains(got, "<s>strike</s>") {
		t.Fatalf("missing inline formatting in %q", got)
	}
	// Link processed before inline code: no nested <code><code>.
	if strings.Contains(got, "<code><code>") {
		t.Fatalf("unexpected nested <code><code> in %q", got)
	}
	if !strings.Contains(got, `<a href="https://example.com/wiki/Go_(programming_language)">docs</a>`) {
		t.Fatalf("balanced-paren link broken in %q", got)
	}
	// Blockquotes.
	if !strings.Contains(got, "<blockquote>quoted line 1\nquoted line 2</blockquote>") {
		t.Fatalf("blockquote missing in %q", got)
	}
	// 4-backtick fence wraps inner 3-backtick fence.
	if !strings.Contains(got, `<pre><code class="language-md">`) || !strings.Contains(got, "&lt;hi&gt;") {
		t.Fatalf("4-backtick fence broken in %q", got)
	}
}

func TestOutboundMediaAndExpandPath(t *testing.T) {
	home := t.TempDir()
	safeRoot := filepath.Join(home, "cache")
	if err := os.MkdirAll(safeRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	allowedFile := filepath.Join(safeRoot, "report.pdf")
	if err := os.WriteFile(allowedFile, []byte("pdf-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	badExt := filepath.Join(safeRoot, "evil.exe")
	if err := os.WriteFile(badExt, []byte("mz"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(home, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(safeRoot, "escape.txt")
	_ = os.Symlink(outsideFile, escapeLink)

	text := strings.Join([]string{
		"Here is the report:",
		"MEDIA:" + allowedFile,
		"MEDIA:~/cache/report.pdf", // duplicate should be deduped
		"MEDIA:" + badExt,
		"MEDIA:" + escapeLink,
		"Done.",
	}, "\n")

	cleaned, atts := ExtractOutboundAttachmentsWithHome(text, safeRoot, home, DefaultMaxMediaBytes)
	if len(atts) != 1 || filepath.Base(atts[0]) != "report.pdf" {
		t.Fatalf("expected only report.pdf, got %v", atts)
	}
	if strings.Contains(cleaned, "MEDIA:"+allowedFile) {
		t.Fatalf("valid MEDIA line should be stripped: %q", cleaned)
	}
	if !strings.Contains(cleaned, "Here is the report:") || !strings.Contains(cleaned, "Done.") {
		t.Fatalf("surrounding text lost: %q", cleaned)
	}

	// Oversized file rejected.
	if _, bigAtts := ExtractOutboundAttachmentsWithHome("MEDIA:"+allowedFile, safeRoot, home, 2); len(bigAtts) != 0 {
		t.Fatalf("expected oversized attachment rejected, got %v", bigAtts)
	}

	// expandMediaPath edge cases (Windows + file:// + %20 + ~/ + ~\).
	if got := expandMediaPath(`C:\Users\me\a.png`, home); got == "" {
		t.Fatalf("expected C:\\ path accepted")
	}
	if got := expandMediaPath(`file://C:\Users\me\my%20file.png`, home); !strings.Contains(got, "my file.png") {
		t.Fatalf("expected file://C:\\ with %%20 decoded, got %q", got)
	}
	if got := expandMediaPath(`file:///C:/Users/me/doc%201.pdf`, home); !strings.Contains(got, "doc 1.pdf") {
		t.Fatalf("expected file:///C:/ with %%20 decoded, got %q", got)
	}
	if got := expandMediaPath(`~/cache/x.txt`, home); got != filepath.Join(home, "cache", "x.txt") {
		t.Fatalf("unexpected ~/ expansion: %q", got)
	}
	if got := expandMediaPath(`~\cache\x.txt`, home); got != filepath.Join(home, "cache", "x.txt") {
		t.Fatalf("unexpected ~\\ expansion: %q", got)
	}
	if got := FormatInboundAttachmentLine("/tmp/a.png", "image/png"); got != "[Attachment cached at: /tmp/a.png (image/png)]" {
		t.Fatalf("unexpected attachment line: %q", got)
	}
}

func TestMessageMediaHelpersAndExplicitReply(t *testing.T) {
	msg := &Message{
		MessageID:       200,
		MessageThreadID: 55,
		Video:           &MediaFile{FileID: "vid1", FileName: "clip.mp4", MimeType: "video/mp4", FileSize: 123},
		ReplyToMessage: &Message{
			MessageID:         55, // synthetic forum topic root reply
			ForumTopicCreated: &ForumTopicEvent{Name: "Dev Topic"},
		},
	}
	if !msg.HasMedia() {
		t.Fatalf("expected HasMedia true for video")
	}
	if msg.TopicTitle() != "Dev Topic" {
		t.Fatalf("unexpected TopicTitle: %q", msg.TopicTitle())
	}
	if msg.HasExplicitReply() {
		t.Fatalf("synthetic reply to MessageThreadID must not count as explicit reply")
	}
	msg.ReplyToMessage.MessageID = 99
	if !msg.HasExplicitReply() {
		t.Fatalf("reply to distinct message must count as explicit reply")
	}
	im := ExtractInboundMedia(msg)
	if im == nil || im.Kind != "video" || im.FileID != "vid1" {
		t.Fatalf("unexpected video extraction: %+v", im)
	}
	anim := ExtractInboundMedia(&Message{Animation: &MediaFile{FileID: "anim1"}})
	if anim == nil || anim.Kind != "animation" || anim.FileName != "animation.mp4" {
		t.Fatalf("unexpected animation extraction: %+v", anim)
	}
	vn := ExtractInboundMedia(&Message{VideoNote: &MediaFile{FileID: "vn1"}})
	if vn == nil || vn.Kind != "video_note" || vn.FileName != "videonote.mp4" {
		t.Fatalf("unexpected video_note extraction: %+v", vn)
	}
}

func TestClientRetriesThreadFallbackStreamingAndScrub(t *testing.T) {
	var sendAttempts atomic.Int32
	var threadIDs []int64
	var setCmdCalls atomic.Int32
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			var req SendMessageRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			threadIDs = append(threadIDs, req.MessageThreadID)
			mu.Unlock()
			n := sendAttempts.Add(1)
			if n == 1 {
				// Simulate 500 transient error.
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 500, "description": "internal"})
				return
			}
			if req.MessageThreadID == 77 {
				// Simulate 400 message thread not found.
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error_code": 400, "description": "Bad Request: message thread not found"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": Message{MessageID: 42, Chat: Chat{ID: req.ChatID}}})
		case strings.HasSuffix(r.URL.Path, "/setMyCommands"):
			setCmdCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
		case strings.HasSuffix(r.URL.Path, "/editMessageText"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": Message{MessageID: 42}})
		case strings.HasSuffix(r.URL.Path, "/sendDocument"):
			_ = r.ParseMultipartForm(4 << 20)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": Message{MessageID: 43}})
		case strings.HasSuffix(r.URL.Path, "/getFile"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": File{FileID: "f1", FilePath: "docs/test.txt", FileSize: 5}})
		case strings.Contains(r.URL.Path, "/file/bot"):
			_, _ = w.Write([]byte("hello"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := NewClient("SUPER_SECRET_BOT_TOKEN", WithBaseURL(srv.URL))
	defer c.CloseIdleConnections()

	// Empty SetMyCommands must be a no-op.
	if err := c.SetMyCommands(context.Background(), nil); err != nil {
		t.Fatalf("empty SetMyCommands failed: %v", err)
	}
	if setCmdCalls.Load() != 0 {
		t.Fatalf("expected 0 setMyCommands HTTP calls for empty slice")
	}

	// SendMessage retries on 500 AND falls back without thread_id on 400 thread not found.
	msg, err := c.SendMessage(context.Background(), SendMessageRequest{ChatID: 1, MessageThreadID: 77, Text: "hi"})
	if err != nil || msg.MessageID != 42 {
		t.Fatalf("SendMessage retry/fallback failed: msg=%+v err=%v", msg, err)
	}
	mu.Lock()
	if len(threadIDs) < 3 || threadIDs[len(threadIDs)-1] != 0 {
		mu.Unlock()
		t.Fatalf("expected final retry with thread_id=0, got %v", threadIDs)
	}
	mu.Unlock()

	// EditMessageRaw with EmptyInlineMarkup.
	if _, err := c.EditMessageRaw(context.Background(), 1, 42, "cleared", "", EmptyInlineMarkup()); err != nil {
		t.Fatalf("EditMessageRaw failed: %v", err)
	}

	// SendDocumentFile streaming upload.
	tmpDir := t.TempDir()
	upPath := filepath.Join(tmpDir, "upload.txt")
	if err := os.WriteFile(upPath, []byte("streaming payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SendDocumentFile(context.Background(), 1, 0, upPath, "cap", false); err != nil {
		t.Fatalf("SendDocumentFile failed: %v", err)
	}

	// DownloadMedia succeeds and enforces 0o600.
	dlPath, err := c.DownloadMedia(context.Background(), "f1", tmpDir, "p1", "test.txt", 1024)
	if err != nil {
		t.Fatalf("DownloadMedia failed: %v", err)
	}
	data, err := os.ReadFile(dlPath)
	if err != nil || string(data) != "hello" {
		t.Fatalf("unexpected downloaded content: %q err=%v", string(data), err)
	}

	// DownloadMedia rejects overflow and cleans up temp file.
	if _, err := c.DownloadMedia(context.Background(), "f1", tmpDir, "p2", "big.txt", 2); err == nil {
		t.Fatalf("expected overflow error")
	}
	if _, statErr := os.Stat(filepath.Join(tmpDir, "p2_big.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("expected overflowed temp file to be removed")
	}

	// Token scrub.
	scrubbed := c.scrub(errors.New("Get https://api.telegram.org/botSUPER_SECRET_BOT_TOKEN/getUpdates: dial error"))
	if strings.Contains(scrubbed.Error(), "SUPER_SECRET_BOT_TOKEN") || !strings.Contains(scrubbed.Error(), "[BOT_TOKEN]") {
		t.Fatalf("token leaked in scrubbed error: %v", scrubbed)
	}
}

func TestToolProgressBubbleStopReasoningDedupAndSplit(t *testing.T) {
	mock := newMockBotAPI(t)
	client := NewClient("test-token", WithBaseURL(mock.server.URL))
	b := NewToolProgressBubble(client, nil, NewTopicKey(42, 0))
	b.SetStopCallback("ui:stop:42")
	b.SetShowReasoning(true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.StartTyping(ctx)
	b.UpdateThinking(ctx, "Thinking step 1")
	b.UpdateThinking(ctx, "Thinking step 1 updated")
	b.Record("read", "done", "a.go")
	b.Record("read", "done", "a.go")
	b.Record("read", "done", "a.go")
	if err := b.Flush(ctx, true); err != nil {
		t.Fatalf("flush failed: %v", err)
	}
	b.Finalize(ctx)

	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.sentMessages) == 0 {
		t.Fatalf("expected sent progress message")
	}
	first := mock.sentMessages[0]
	if first.ReplyMarkup == nil || len(first.ReplyMarkup.InlineKeyboard) != 1 {
		t.Fatalf("expected live Stop button on initial bubble")
	}
	if len(mock.editedMsgs) == 0 {
		t.Fatalf("expected Finalize to edit bubble and clear Stop button")
	}
	lastEdit := mock.editedMsgs[len(mock.editedMsgs)-1]
	if lastEdit.ParseMode != ParseModeHTML {
		t.Fatalf("expected ParseMode HTML, got %q", lastEdit.ParseMode)
	}
	if !strings.Contains(lastEdit.Text, "<i>Thinking step 1 updated</i>") {
		t.Fatalf("expected italic thinking line in final edit, got %q", lastEdit.Text)
	}
	if !strings.Contains(lastEdit.Text, "📖 read\n<pre><code>a.go</code></pre>\n(×3)") {
		t.Fatalf("expected Hermes grouped HTML read block with (×3) after </pre>, got %q", lastEdit.Text)
	}
	if lastEdit.ReplyMarkup == nil || len(lastEdit.ReplyMarkup.InlineKeyboard) != 0 {
		t.Fatalf("expected Finalize to clear inline_keyboard to empty slice, got %+v", lastEdit.ReplyMarkup)
	}
}

func TestHermesToolProgressMetaGroupingWindowAndFallback(t *testing.T) {
	// 1. Exact Hermes tool display meta mappings.
	cases := []struct {
		name  string
		emoji string
		label string
		lang  string
	}{
		{"terminal", "💻", "terminal", "shell"},
		{"bash", "💻", "terminal", "shell"},
		{"run_command", "💻", "terminal", "shell"},
		{"powershell", "💻", "terminal", "shell"},
		{"view_file", "📖", "read", ""},
		{"grep_search", "🔍", "search", ""},
		{"find_by_name", "🔍", "search", ""},
		{"write_to_file", "✍️", "write", ""},
		{"replace_file_content", "🔧", "patch", ""},
		{"memory_search", "🧠", "memory", ""},
		{"skills_list", "📚", "skills_list", ""},
		{"skill_view", "📚", "skill_view", ""},
		{"skill_manage", "📝", "skill_manage", ""},
		{"delegate_task", "🔀", "delegate", ""},
		{"cronjob_manage", "⏰", "cron", ""},
		{"web_search", "🌐", "web", ""},
		{"execute_code", "🐍", "code", "python"},
		{"todo", "📋", "todo", ""},
		{"custom_tool", "⚙️", "custom_tool", ""},
	}
	for _, tc := range cases {
		e, l, lang := ToolDisplayMeta(tc.name)
		if e != tc.emoji || l != tc.label || lang != tc.lang {
			t.Errorf("ToolDisplayMeta(%q) = (%q, %q, %q), want (%q, %q, %q)",
				tc.name, e, l, lang, tc.emoji, tc.label, tc.lang)
		}
	}

	// 2. ExtractToolPreview.
	if got := ExtractToolPreview("bash", map[string]any{"command": "echo hi"}, "fb"); got != "echo hi" {
		t.Fatalf("terminal preview mismatch: %q", got)
	}
	if got := ExtractToolPreview("view_file", map[string]any{"AbsolutePath": "/a/b.go", "StartLine": 10, "EndLine": 40}, "fb"); got != "/a/b.go:10-40" {
		t.Fatalf("read preview mismatch: %q", got)
	}
	if got := ExtractToolPreview("replace_file_content", map[string]any{"TargetFile": "/a/c.go", "StartLine": 5}, "fb"); got != "/a/c.go:5" {
		t.Fatalf("patch preview mismatch: %q", got)
	}
	if got := ExtractToolPreview("grep", map[string]any{"Query": "TODO"}, "fb"); got != "TODO" {
		t.Fatalf("search preview mismatch: %q", got)
	}
	if got := ExtractToolPreview("web_fetch", map[string]any{"URL": "https://example.com"}, "fb"); got != "https://example.com" {
		t.Fatalf("web preview mismatch: %q", got)
	}
	if got := ExtractToolPreview("custom", nil, "fallback-val"); got != "fallback-val" {
		t.Fatalf("fallback preview mismatch: %q", got)
	}

	// 3. Consecutive grouping, HTML escaping, terminal 1-line 60-rune truncation, error badge.
	b := NewToolProgressBubble(nil, nil, NewTopicKey(1, 0))
	b.Record("bash", "done", "echo <tag> & line1\nline2")
	b.Record("run_command", "error", strings.Repeat("x", 75))
	b.Record("read_file", "done", "main.go")
	b.Record("view_file", "done", "app.go")
	got := b.renderLocked()
	if strings.Count(got, "💻 terminal") != 1 {
		t.Fatalf("expected single grouped terminal header, got %q", got)
	}
	if strings.Count(got, "📖 read") != 1 {
		t.Fatalf("expected single grouped read header, got %q", got)
	}
	if !strings.Contains(got, "&lt;tag&gt; &amp; line1 ...") {
		t.Fatalf("expected escaped multiline terminal preview with ' ...', got %q", got)
	}
	if !strings.Contains(got, `<pre><code class="language-shell">`+strings.Repeat("x", 60)+` ...</code></pre>`) {
		t.Fatalf("expected 60-rune truncated terminal preview, got %q", got)
	}
	if !strings.Contains(got, "⚠️") {
		t.Fatalf("expected error badge ⚠️, got %q", got)
	}

	// 4. Windowing (>8 tool calls) & total counter.
	bw := NewToolProgressBubble(nil, nil, NewTopicKey(2, 0))
	for i := 1; i <= 10; i++ {
		bw.Record("bash", "done", "cmd "+string(rune('0'+i)))
	}
	win := bw.renderLocked()
	if !strings.Contains(win, "<i>(+2 earlier tool calls)</i>") {
		t.Fatalf("expected earlier tool calls header, got %q", win)
	}
	if !strings.Contains(win, "(×10 total)") {
		t.Fatalf("expected total counter footer, got %q", win)
	}

	// 5. HTML parse error falls back to plain text without ParseMode.
	var mu sync.Mutex
	var reqs []SendMessageRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var req SendMessageRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		reqs = append(reqs, req)
		n := len(reqs)
		mu.Unlock()
		if n == 1 {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":          false,
				"error_code":  400,
				"description": "Bad Request: can't parse entities: unsupported start tag",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": Message{MessageID: 99, Chat: Chat{ID: req.ChatID}}})
	}))
	defer srv.Close()

	fb := NewToolProgressBubble(NewClient("tok", WithBaseURL(srv.URL)), nil, NewTopicKey(7, 0))
	fb.Record("bash", "done", "ls")
	if err := fb.Flush(context.Background(), true); err != nil {
		t.Fatalf("expected HTML fallback send to succeed, got %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(reqs) != 2 {
		t.Fatalf("expected 2 send attempts (HTML + plain fallback), got %d", len(reqs))
	}
	if reqs[0].ParseMode != ParseModeHTML || reqs[1].ParseMode != ParseModePlain {
		t.Fatalf("unexpected parse modes: first=%q second=%q", reqs[0].ParseMode, reqs[1].ParseMode)
	}
	if strings.Contains(reqs[1].Text, "<pre>") {
		t.Fatalf("expected stripped plain text on fallback, got %q", reqs[1].Text)
	}
}

func TestParseCommandRejectsLinuxPathsAndGatewayGuards(t *testing.T) {
	// Linux paths MUST NOT be parsed as Telegram slash commands.
	for _, path := range []string{"/home/user/project/main.go", "/etc/hosts", "/var/log/syslog", "/a/b"} {
		if cmd, ok := ParseCommand(path); ok {
			t.Fatalf("expected path %q rejected as command, got %+v", path, cmd)
		}
	}
	// Valid Telegram slash commands must still parse.
	cmd, ok := ParseCommand("/status@TeleSenseBot arg1 arg2")
	if !ok || cmd.Name != "status" || cmd.BotName != "TeleSenseBot" || cmd.Args != "arg1 arg2" {
		t.Fatalf("unexpected ParseCommand result: %+v ok=%v", cmd, ok)
	}

	// Owner-only guards: reject IsBot, SenderChat, ForwardOrigin, ForwardDate.
	mock := newMockBotAPI(t)
	client := NewClient("test-token", WithBaseURL(mock.server.URL))
	var routed atomic.Int32
	gw := NewGateway(GatewayConfig{
		Client:    client,
		Admission: NewAdmission(42),
		Router: routerFunc(func(_ context.Context, _ TopicKey, _ *Message, _ *InboundMedia) (string, error) {
			routed.Add(1)
			return "ok", nil
		}),
	})
	ctx := context.Background()
	gw.ProcessUpdate(ctx, Update{UpdateID: 1, Message: &Message{MessageID: 1, From: &User{ID: 42, IsBot: true}, Chat: Chat{ID: 42}, Text: "hi"}})
	gw.ProcessUpdate(ctx, Update{UpdateID: 2, Message: &Message{MessageID: 2, From: &User{ID: 42}, SenderChat: &Chat{ID: -100}, Chat: Chat{ID: 42}, Text: "hi"}})
	gw.ProcessUpdate(ctx, Update{UpdateID: 3, Message: &Message{MessageID: 3, From: &User{ID: 42}, ForwardDate: 12345, Chat: Chat{ID: 42}, Text: "hi"}})
	gw.ProcessUpdate(ctx, Update{UpdateID: 4, Message: &Message{MessageID: 4, From: &User{ID: 42}, ForwardOrigin: json.RawMessage(`{"type":"user"}`), Chat: Chat{ID: 42}, Text: "hi"}})
	if routed.Load() != 0 {
		t.Fatalf("expected bot/sender_chat/forwarded messages rejected, got %d routed", routed.Load())
	}

	// M1: baseCtx cancelled must suppress "Turn stopped.".
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	gwCancel := NewGateway(GatewayConfig{
		Client:    client,
		Admission: NewAdmission(42),
		Router: routerFunc(func(_ context.Context, _ TopicKey, _ *Message, _ *InboundMedia) (string, error) {
			return "", context.Canceled
		}),
	})
	gwCancel.ProcessUpdate(cancelCtx, Update{UpdateID: 5, Message: &Message{MessageID: 5, From: &User{ID: 42}, Chat: Chat{ID: 42}, Text: "work"}})
	mock.mu.Lock()
	for _, sm := range mock.sentMessages {
		if strings.Contains(sm.Text, "Turn stopped.") {
			mock.mu.Unlock()
			t.Fatalf("expected 'Turn stopped.' suppressed on daemon baseCtx cancel")
		}
	}
	mock.mu.Unlock()

	// ui:* callback routes to UICallbackHandler.
	var uiCalled atomic.Int32
	gwUI := NewGateway(GatewayConfig{
		Client:    client,
		Admission: NewAdmission(42),
		UICallbackHandler: uiCBFunc(func(_ context.Context, cq *CallbackQuery) (bool, error) {
			uiCalled.Add(1)
			return cq.Data == "ui:menu", nil
		}),
	})
	gwUI.ProcessUpdate(ctx, Update{UpdateID: 6, CallbackQuery: &CallbackQuery{ID: "cb-ui", From: User{ID: 42}, Data: "ui:menu"}})
	if uiCalled.Load() != 1 {
		t.Fatalf("expected UICallbackHandler invoked once, got %d", uiCalled.Load())
	}
}

type routerFunc func(ctx context.Context, key TopicKey, msg *Message, media *InboundMedia) (string, error)

func (f routerFunc) HandleMessage(ctx context.Context, key TopicKey, msg *Message, media *InboundMedia) (string, error) {
	return f(ctx, key, msg, media)
}

type uiCBFunc func(ctx context.Context, cq *CallbackQuery) (bool, error)

func (f uiCBFunc) HandleUICallback(ctx context.Context, cq *CallbackQuery) (bool, error) {
	return f(ctx, cq)
}

func TestToolProgressRegressionsP1(t *testing.T) {
	// 1. command_execution maps to terminal/shell with 60-rune truncation.
	emoji, label, lang := ToolDisplayMeta("command_execution")
	if emoji != "💻" || label != "terminal" || lang != "shell" {
		t.Fatalf("ToolDisplayMeta(command_execution) = (%q, %q, %q), want (💻, terminal, shell)", emoji, label, lang)
	}
	bMeta := NewToolProgressBubble(nil, nil, NewTopicKey(1, 0))
	bMeta.Record("command_execution", "done", strings.Repeat("a", 75))
	renderedMeta := bMeta.renderLocked()
	wantMeta := `<pre><code class="language-shell">` + strings.Repeat("a", 60) + ` ...</code></pre>`
	if !strings.Contains(renderedMeta, wantMeta) {
		t.Fatalf("expected language-shell 60-rune truncated block, got %q", renderedMeta)
	}

	// 2a. wouldExceedLimitLocked measures UTF-16 code units, not runes (😀 = 1 rune, 2 UTF-16 units).
	bUTF := NewToolProgressBubble(nil, nil, NewTopicKey(2, 0))
	bUTF.charLimit = 30
	// "<i>" (3) + 5*😀 (10) + "</i>" (4) = 17 UTF-16 units (12 runes).
	bUTF.lines = []ToolProgressLine{{Status: "thinking", RawText: strings.Repeat("😀", 5)}}
	// Next: "<i>" (3) + 5*😀 (10) + "</i>" (4) = 17 UTF-16 units.
	// Combined: 17 + 1 + 17 = 35 UTF-16 (> 30), whereas rune count is 12 + 1 + 12 = 25 (<= 30).
	if !bUTF.wouldExceedLimitLocked(ToolProgressLine{Status: "thinking", RawText: strings.Repeat("😀", 5)}) {
		t.Fatalf("expected wouldExceedLimitLocked to overflow by UTF-16 units")
	}

	// 2b. renderLocked drops oldest thinking lines or truncates RawText before HTML escaping so tags stay balanced.
	bDrop := NewToolProgressBubble(nil, nil, NewTopicKey(3, 0))
	bDrop.charLimit = 25
	bDrop.lines = []ToolProgressLine{
		{Status: "thinking", RawText: "first thinking line"},
		{Status: "thinking", RawText: "second <tag> & 😀"},
	}
	gotDrop := bDrop.renderLocked()
	if UTF16Len(gotDrop) > 25 {
		t.Fatalf("expected rendered UTF16Len <= 25, got %d (%q)", UTF16Len(gotDrop), gotDrop)
	}
	if strings.Contains(gotDrop, "first thinking line") {
		t.Fatalf("expected oldest thinking line dropped, got %q", gotDrop)
	}
	if strings.Count(gotDrop, "<i>") != strings.Count(gotDrop, "</i>") || !strings.HasPrefix(gotDrop, "<i>") || !strings.HasSuffix(gotDrop, "</i>") {
		t.Fatalf("expected balanced <i>...</i> HTML, got %q", gotDrop)
	}

	bSingle := NewToolProgressBubble(nil, nil, NewTopicKey(4, 0))
	bSingle.charLimit = 20
	bSingle.lines = []ToolProgressLine{
		{Status: "thinking", RawText: strings.Repeat("<", 10) + "😀😀"},
	}
	gotSingle := bSingle.renderLocked()
	if UTF16Len(gotSingle) > 20 {
		t.Fatalf("expected single thinking line UTF16Len <= 20, got %d (%q)", UTF16Len(gotSingle), gotSingle)
	}
	if !strings.HasPrefix(gotSingle, "<i>") || !strings.HasSuffix(gotSingle, "</i>") {
		t.Fatalf("expected balanced <i>...</i> wrapper on truncated thinking line, got %q", gotSingle)
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(gotSingle, "<i>"), "</i>")
	if strings.Contains(inner, "<") {
		t.Fatalf("expected escaped inner HTML without raw '<', got %q", gotSingle)
	}

	// 2c. UpdateThinking uses UTF-16 length when checking in-place update vs rollover split.
	// 3a. Rollover split in UpdateThinking clears Stop button on oldID != 0.
	mockUT := newMockBotAPI(t)
	clientUT := NewClient("tok-ut", WithBaseURL(mockUT.server.URL))
	bUT := NewToolProgressBubble(clientUT, nil, NewTopicKey(10, 0))
	bUT.charLimit = 30
	bUT.SetStopCallback("ui:stop:10")
	ctx := context.Background()
	bUT.UpdateThinking(ctx, strings.Repeat("😀", 6)) // <i> (3) + 12 + </i> (4) = 19 UTF-16
	if bUT.MessageID() == 0 {
		t.Fatalf("expected initial message sent")
	}
	oldID := bUT.MessageID()
	// Update with text exceeding UTF-16 limit (3 + 24 + 4 = 31 > 30) though rune count is 3+12+4 = 19 <= 30.
	bUT.UpdateThinking(ctx, strings.Repeat("😀", 12))
	bUT.Flush(ctx, true)

	mockUT.mu.Lock()
	var clearedOld bool
	for _, ed := range mockUT.editedMsgs {
		if ed.MessageID == oldID && ed.ReplyMarkup != nil && len(ed.ReplyMarkup.InlineKeyboard) == 0 {
			clearedOld = true
		}
	}
	mockUT.mu.Unlock()
	if !clearedOld {
		t.Fatalf("expected UpdateThinking rollover split to clear Stop button on oldID=%d", oldID)
	}

	// 3b. Rollover split in splitAndFlush clears Stop button on oldID != 0.
	mockSF := newMockBotAPI(t)
	clientSF := NewClient("tok-sf", WithBaseURL(mockSF.server.URL))
	bSF := NewToolProgressBubble(clientSF, nil, NewTopicKey(11, 0))
	bSF.charLimit = 30
	bSF.SetStopCallback("ui:stop:11")
	bSF.AddThinking(ctx, strings.Repeat("a", 18)) // 3 + 18 + 4 = 25 UTF-16
	if bSF.MessageID() == 0 {
		t.Fatalf("expected initial message sent before splitAndFlush")
	}
	oldSFID := bSF.MessageID()
	bSF.AddThinking(ctx, strings.Repeat("b", 10)) // triggers splitAndFlush rollover

	mockSF.mu.Lock()
	var clearedOldSF bool
	for _, ed := range mockSF.editedMsgs {
		if ed.MessageID == oldSFID && ed.ReplyMarkup != nil && len(ed.ReplyMarkup.InlineKeyboard) == 0 {
			clearedOldSF = true
		}
	}
	mockSF.mu.Unlock()
	if !clearedOldSF {
		t.Fatalf("expected splitAndFlush rollover split to clear Stop button on oldID=%d", oldSFID)
	}

	// 3c. Rollover split when oldID == 0 sends closed bubble with nil markup (no Stop button).
	mockZero := newMockBotAPI(t)
	clientZero := NewClient("tok-z", WithBaseURL(mockZero.server.URL))
	bZero := NewToolProgressBubble(clientZero, nil, NewTopicKey(12, 0))
	bZero.charLimit = 30
	bZero.SetStopCallback("ui:stop:12")
	bZero.lines = []ToolProgressLine{{Status: "thinking", RawText: strings.Repeat("a", 18)}}
	bZero.splitAndFlush(ctx, ToolProgressLine{Status: "thinking", RawText: strings.Repeat("b", 10)}, "b", true)

	mockZero.mu.Lock()
	if len(mockZero.sentMessages) == 0 {
		mockZero.mu.Unlock()
		t.Fatalf("expected sent message on splitAndFlush with oldID == 0")
	}
	if mockZero.sentMessages[0].ReplyMarkup != nil {
		mockZero.mu.Unlock()
		t.Fatalf("expected nil ReplyMarkup when closing unsent oldID==0 bubble, got %+v", mockZero.sentMessages[0].ReplyMarkup)
	}
	mockZero.mu.Unlock()
}

type fakeExtCmdHandler struct {
	gotCmd  string
	gotArgs string
}

func (f *fakeExtCmdHandler) HandleExtendedCommand(_ context.Context, _ TopicKey, name, args string) (CommandResponse, bool, error) {
	f.gotCmd = name
	f.gotArgs = args
	return CommandResponse{Text: "agents ok"}, true, nil
}

func (f *fakeExtCmdHandler) OnForumTopicEvent(_ context.Context, _ TopicKey, _ string) {}

func TestAgentsCommandRegisteredAndDispatched(t *testing.T) {
	found := false
	for _, cmd := range DefaultBotCommands() {
		if cmd.Command == "agents" {
			found = true
			if cmd.Description != "Show active agents, subagents & background jobs" {
				t.Fatalf("unexpected /agents description: %q", cmd.Description)
			}
			break
		}
	}
	if !found {
		t.Fatal("expected /agents in DefaultBotCommands()")
	}

	parsed, ok := ParseCommand("/agents --verbose")
	if !ok || parsed.Name != "agents" || parsed.Args != "--verbose" {
		t.Fatalf("unexpected ParseCommand(/agents): %+v ok=%v", parsed, ok)
	}

	ext := &fakeExtCmdHandler{}
	disp := NewCommandDispatcher(nil, nil, nil)
	disp.SetExtendedHandler(ext)
	resp, err := disp.Dispatch(context.Background(), NewTopicKey(1, 0), 42, parsed)
	if err != nil {
		t.Fatalf("Dispatch(/agents) failed: %v", err)
	}
	if !resp.Handled || resp.Text != "agents ok" {
		t.Fatalf("unexpected Dispatch(/agents) response: %+v", resp)
	}
	if ext.gotCmd != "agents" || ext.gotArgs != "--verbose" {
		t.Fatalf("expected extended handler called with (agents, --verbose), got (%q, %q)", ext.gotCmd, ext.gotArgs)
	}
}
