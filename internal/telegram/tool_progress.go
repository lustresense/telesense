package telegram

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultProgressEditInterval = 500 * time.Millisecond
	defaultProgressCharLimit    = 3500
	defaultProgressTypingEvery  = 4500 * time.Millisecond
	defaultMaxVisibleTools      = 8
	maxTerminalPreviewRunes     = 60
	maxGenericPreviewRunes      = 120
)

// ToolDisplayMeta maps a tool name to its exact Hermes Telegram UI emoji, canonical display label,
// and optional fenced code block language.
func ToolDisplayMeta(toolName string) (emoji, label, codeLang string) {
	trimmed := strings.TrimSpace(toolName)
	switch strings.ToLower(trimmed) {
	case "terminal", "bash", "shell", "run_command", "exec", "command", "command_execution", "powershell", "cmd":
		return "💻", "terminal", "shell"
	case "read", "read_file", "view_file", "cat":
		return "📖", "read", ""
	case "search", "search_files", "grep", "grep_search", "find_by_name", "glob", "sessions_search", "find", "ripgrep":
		return "🔍", "search", ""
	case "write", "write_file", "write_to_file", "create_file":
		return "✍️", "write", ""
	case "patch", "edit", "edit_file", "replace_file_content", "multi_replace_file_content":
		return "🔧", "patch", ""
	case "memory", "memory_manage", "memory_search":
		return "🧠", "memory", ""
	case "skills_list", "skill_view":
		return "📚", trimmed, ""
	case "skill_manage":
		return "📝", "skill_manage", ""
	case "delegate_task", "subagent":
		return "🔀", "delegate", ""
	case "cron", "cronjob_manage":
		return "⏰", "cron", ""
	case "web", "web_search", "web_fetch", "browser", "fetch":
		return "🌐", "web", ""
	case "execute_code", "python":
		return "🐍", "code", "python"
	case "todo":
		return "📋", "todo", ""
	default:
		return "⚙️", trimmed, ""
	}
}

// ExtractToolPreview extracts a concise human-readable preview string from tool input arguments,
// falling back to fallback when no relevant key is populated.
func ExtractToolPreview(toolName string, input map[string]any, fallback string) string {
	fb := strings.TrimSpace(fallback)
	if len(input) == 0 {
		return fb
	}

	_, label, _ := ToolDisplayMeta(toolName)
	switch label {
	case "terminal":
		if cmd := firstStringValue(input, "command", "cmd", "CommandLine", "toolSummary"); cmd != "" {
			return cmd
		}
	case "read", "write", "patch":
		if p := firstStringValue(input, "path", "Path", "file_path", "AbsolutePath", "absolute_path", "TargetFile", "target_file", "file", "SearchPath", "DirectoryPath", "toolSummary"); p != "" {
			startLine, hasStart := firstPositiveInt(input, "StartLine", "start_line", "startLine")
			endLine, hasEnd := firstPositiveInt(input, "EndLine", "end_line", "endLine")
			if hasStart && hasEnd {
				return fmt.Sprintf("%s:%d-%d", p, startLine, endLine)
			}
			if hasStart {
				return fmt.Sprintf("%s:%d", p, startLine)
			}
			return p
		}
	case "search":
		if q := firstStringValue(input, "pattern", "query", "Query", "Pattern", "SearchPath", "DirectoryPath", "toolSummary"); q != "" {
			return q
		}
	case "web":
		if u := firstStringValue(input, "url", "URL", "Url", "query", "Query", "toolSummary"); u != "" {
			return u
		}
	case "code":
		if code := firstStringValue(input, "code", "script", "command", "toolSummary"); code != "" {
			return code
		}
	case "delegate":
		if task := firstStringValue(input, "task", "prompt", "Prompt", "goal", "objective", "Description", "toolSummary"); task != "" {
			return task
		}
	}

	if fb != "" {
		return fb
	}
	return firstStringValue(input, "toolSummary", "command", "cmd", "CommandLine", "path", "Path", "file_path", "TargetFile", "AbsolutePath", "pattern", "query", "url", "Description")
}

func firstStringValue(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					return trimmed
				}
			}
		}
	}
	// Case-insensitive fallback so keys like "Path" / "TargetFile" / "FilePath" always resolve.
	for _, k := range keys {
		for mk, v := range m {
			if strings.EqualFold(mk, k) {
				if s, ok := v.(string); ok {
					if trimmed := strings.TrimSpace(s); trimmed != "" {
						return trimmed
					}
				}
			}
		}
	}
	return ""
}

func firstPositiveInt(m map[string]any, keys ...string) (int, bool) {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch n := v.(type) {
		case int:
			if n > 0 {
				return n, true
			}
		case int64:
			if n > 0 {
				return int(n), true
			}
		case float64:
			if n > 0 {
				return int(n), true
			}
		case json.Number:
			if parsed, err := n.Int64(); err == nil && parsed > 0 {
				return int(parsed), true
			}
		case string:
			if parsed, err := strconv.Atoi(strings.TrimSpace(n)); err == nil && parsed > 0 {
				return parsed, true
			}
		}
	}
	return 0, false
}

// ToolProgressLine represents a single coalesced tool step in the live progress bubble.
type ToolProgressLine struct {
	Name        string
	Status      string // e.g., "running", "done", "error", "thinking"
	Detail      string
	RawText     string // populated for thinking/free-form lines
	RepeatCount int
}

// ToolProgressBubble coalesces rapid tool execution and reasoning updates into a single
// editable Telegram message, obeying the RateBudget.
// HTTP send/edit operations are serialized with sendMu (always acquired BEFORE mu)
// so rapid sub-millisecond events can never emit duplicate bubbles or race with Finalize.
type ToolProgressBubble struct {
	sendMu sync.Mutex
	mu     sync.Mutex

	client           *Client
	budget           *RateBudget
	key              TopicKey
	messageID        int64
	lines            []ToolProgressLine
	maxLines         int
	maxVisibleTools  int
	totalCalls       int
	droppedCalls     int
	charLimit        int
	lastRender       string
	lastRaw          string
	repeatCount      int
	thinkingLineIdx  int
	heartbeatText    string
	showReasoning    bool
	stopCallbackData string
	minInterval      time.Duration
	typingEvery      time.Duration
	lastUpdateAt     time.Time
	flushTimer       *time.Timer
	typingCancel     context.CancelFunc
	dirty            bool
	closed           bool
}

// NewToolProgressBubble constructs a live tool progress bubble updater for key.
func NewToolProgressBubble(client *Client, budget *RateBudget, key TopicKey) *ToolProgressBubble {
	return &ToolProgressBubble{
		client:          client,
		budget:          budget,
		key:             key,
		maxLines:        40,
		maxVisibleTools: defaultMaxVisibleTools,
		charLimit:       defaultProgressCharLimit,
		minInterval:     defaultProgressEditInterval,
		typingEvery:     defaultProgressTypingEvery,
		thinkingLineIdx: -1,
		showReasoning:   true,
	}
}

// SetShowReasoning controls whether thinking/narration lines render inside the bubble.
func (b *ToolProgressBubble) SetShowReasoning(show bool) {
	b.mu.Lock()
	b.showReasoning = show
	b.mu.Unlock()
}

// SetStopCallback sets an optional inline `[ 🛑 Stop ]` button shown while running.
func (b *ToolProgressBubble) SetStopCallback(cb string) {
	b.mu.Lock()
	b.stopCallbackData = strings.TrimSpace(cb)
	b.mu.Unlock()
}

// StartTyping begins the periodic typing indicator loop.
func (b *ToolProgressBubble) StartTyping(parent context.Context) {
	b.mu.Lock()
	if b.typingCancel != nil || b.closed || b.client == nil {
		b.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(parent)
	b.typingCancel = cancel
	key := b.key
	every := b.typingEvery
	b.mu.Unlock()

	go func() {
		_ = b.client.SendChatAction(ctx, key.ChatID, key.ThreadID, "typing")
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = b.client.SendChatAction(ctx, key.ChatID, key.ThreadID, "typing")
			}
		}
	}()
}

// StopTyping halts the typing indicator loop.
func (b *ToolProgressBubble) StopTyping() {
	b.mu.Lock()
	cancel := b.typingCancel
	b.typingCancel = nil
	b.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func truncateProgressRunes(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	if maxRunes <= 1 {
		return "…"
	}
	return strings.TrimSpace(string(r[:maxRunes-1])) + "…"
}

func formatPreviewForBlock(detail, codeLang string) string {
	detail = strings.TrimSpace(detail)
	if detail == "" {
		return ""
	}
	if codeLang != "" {
		truncated := false
		if idx := strings.IndexAny(detail, "\r\n"); idx >= 0 {
			detail = strings.TrimSpace(detail[:idx])
			truncated = true
		}
		r := []rune(detail)
		if len(r) > maxTerminalPreviewRunes {
			detail = strings.TrimSpace(string(r[:maxTerminalPreviewRunes]))
			truncated = true
		}
		if truncated {
			return detail + " ..."
		}
		return detail
	}
	r := []rune(detail)
	if len(r) > maxGenericPreviewRunes {
		return strings.TrimSpace(string(r[:maxGenericPreviewRunes])) + " ..."
	}
	return detail
}

// AddThinking appends a finalized reasoning/thinking note when reasoning display is enabled.
func (b *ToolProgressBubble) AddThinking(ctx context.Context, text string) {
	text = truncateProgressRunes(text, 320)
	if text == "" {
		return
	}
	b.mu.Lock()
	if b.closed || !b.showReasoning {
		b.mu.Unlock()
		return
	}
	b.thinkingLineIdx = -1
	line := ToolProgressLine{Status: "thinking", RawText: text}
	wouldOverflow := b.wouldExceedLimitLocked(line)
	if !wouldOverflow {
		b.appendRawLineLocked(text, line)
		b.mu.Unlock()
		_ = b.Flush(ctx, false)
		return
	}
	b.mu.Unlock()

	b.splitAndFlush(ctx, line, text, false)
}

// UpdateThinking updates the active in-place streaming reasoning line instead of appending dozens of lines.
func (b *ToolProgressBubble) UpdateThinking(ctx context.Context, text string) {
	text = truncateProgressRunes(text, 320)
	if text == "" {
		return
	}

	b.sendMu.Lock()
	b.mu.Lock()
	if b.closed || !b.showReasoning {
		b.mu.Unlock()
		b.sendMu.Unlock()
		return
	}
	if b.thinkingLineIdx >= 0 && b.thinkingLineIdx < len(b.lines) {
		prevLen := UTF16Len(b.lines[b.thinkingLineIdx].RawText)
		nextLen := UTF16Len(text)
		orig := b.lines[b.thinkingLineIdx].RawText
		b.lines[b.thinkingLineIdx].RawText = text
		totalLen := UTF16Len(renderLinesHTML(b.lines, b.droppedCalls, b.totalCalls))
		if totalLen <= b.charLimit || nextLen <= prevLen {
			b.lastRaw = ""
			b.repeatCount = 0
			b.dirty = true
			b.mu.Unlock()
			b.sendMu.Unlock()
			_ = b.Flush(ctx, false)
			return
		}
		b.lines[b.thinkingLineIdx].RawText = orig
	}

	line := ToolProgressLine{Status: "thinking", RawText: text}
	if b.wouldExceedLimitLocked(line) {
		b.stopTimerLocked()
		body := b.renderLocked()
		oldID := b.messageID
		var markup *InlineKeyboardMarkup
		if oldID != 0 && b.stopCallbackData != "" {
			markup = EmptyInlineMarkup()
		}
		b.messageID = 0
		b.lines = []ToolProgressLine{line}
		b.thinkingLineIdx = 0
		b.totalCalls = 0
		b.droppedCalls = 0
		b.lastRender = ""
		b.lastRaw = ""
		b.repeatCount = 0
		b.dirty = true
		b.mu.Unlock()

		b.deliverLiveLocked(ctx, oldID, body, markup)
		b.sendMu.Unlock()
		_ = b.Flush(ctx, false)
		return
	}

	b.lines = append(b.lines, line)
	if len(b.lines) > b.maxLines {
		b.lines = b.lines[len(b.lines)-b.maxLines:]
	}
	b.thinkingLineIdx = len(b.lines) - 1
	b.lastRaw = ""
	b.repeatCount = 0
	b.dirty = true
	b.mu.Unlock()
	b.sendMu.Unlock()

	_ = b.Flush(ctx, false)
}

// UpdateHeartbeat updates the live progress heartbeat line (e.g. "⏳ Working · 2 min · 3 tools")
// regardless of showReasoning, so long-running turns remain visibly alive in Telegram.
func (b *ToolProgressBubble) UpdateHeartbeat(ctx context.Context, text string) {
	text = truncateProgressRunes(text, 320)
	if text == "" {
		return
	}

	b.sendMu.Lock()
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		b.sendMu.Unlock()
		return
	}
	b.heartbeatText = text
	b.dirty = true
	b.mu.Unlock()
	b.sendMu.Unlock()

	_ = b.Flush(ctx, false)
}

// Record appends or updates a tool progress line (matched by Name when running),
// deduplicating consecutive identical non-running repeats with (×N).
func (b *ToolProgressBubble) Record(name, status, detail string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}

	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	detail = strings.TrimSpace(detail)
	if len([]rune(detail)) > maxGenericPreviewRunes {
		detail = strings.TrimSpace(string([]rune(detail)[:maxGenericPreviewRunes-1])) + "…"
	}

	b.thinkingLineIdx = -1

	// Match an existing running step with the same name and update it in place.
	for i := len(b.lines) - 1; i >= 0; i-- {
		if b.lines[i].Name == name && b.lines[i].Status == "running" {
			b.lines[i].Status = status
			if detail != "" {
				b.lines[i].Detail = detail
			}
			b.lines[i].RepeatCount = 0
			if i == len(b.lines)-1 {
				b.lastRaw = toolLineDedupKey(b.lines[i])
			} else {
				b.lastRaw = ""
			}
			b.repeatCount = 0
			b.dirty = true
			return
		}
	}

	line := ToolProgressLine{
		Name:   name,
		Status: status,
		Detail: detail,
	}
	rawKey := toolLineDedupKey(line)

	// Consecutive repeat deduplication as (×N).
	if rawKey == b.lastRaw && len(b.lines) > 0 {
		b.repeatCount++
		b.lines[len(b.lines)-1].RepeatCount = b.repeatCount + 1
		b.totalCalls++
		b.dirty = true
		return
	}

	b.appendRawLineLocked(rawKey, line)
}

func isToolLine(line ToolProgressLine) bool {
	return line.Status != "thinking" && line.Name != ""
}

func toolLineCallCount(line ToolProgressLine) int {
	if line.RepeatCount > 1 {
		return line.RepeatCount
	}
	return 1
}

func (b *ToolProgressBubble) appendRawLineLocked(rawKey string, line ToolProgressLine) {
	b.lastRaw = rawKey
	b.repeatCount = 0
	b.lines = append(b.lines, line)
	if isToolLine(line) {
		b.totalCalls++
		b.enforceToolWindowLocked()
	}
	if len(b.lines) > b.maxLines {
		excess := len(b.lines) - b.maxLines
		for i := 0; i < excess; i++ {
			if isToolLine(b.lines[i]) {
				b.droppedCalls += toolLineCallCount(b.lines[i])
			}
		}
		b.lines = b.lines[excess:]
	}
	b.dirty = true
}

func (b *ToolProgressBubble) enforceToolWindowLocked() {
	limit := b.maxVisibleTools
	if limit <= 0 {
		return
	}
	toolCount := 0
	for _, l := range b.lines {
		if isToolLine(l) {
			toolCount++
		}
	}
	if toolCount <= limit {
		return
	}
	toDrop := toolCount - limit
	kept := make([]ToolProgressLine, 0, len(b.lines)-toDrop)
	for _, l := range b.lines {
		if toDrop > 0 && isToolLine(l) {
			b.droppedCalls += toolLineCallCount(l)
			toDrop--
			continue
		}
		kept = append(kept, l)
	}
	b.lines = kept
}

func (b *ToolProgressBubble) splitAndFlush(ctx context.Context, line ToolProgressLine, rawKey string, isThinking bool) {
	b.sendMu.Lock()
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		b.sendMu.Unlock()
		return
	}
	if b.wouldExceedLimitLocked(line) {
		b.stopTimerLocked()
		body := b.renderLocked()
		oldID := b.messageID
		var markup *InlineKeyboardMarkup
		if oldID != 0 && b.stopCallbackData != "" {
			markup = EmptyInlineMarkup()
		}
		b.messageID = 0
		b.lines = []ToolProgressLine{line}
		if isThinking {
			b.thinkingLineIdx = 0
			b.totalCalls = 0
		} else {
			b.thinkingLineIdx = -1
			b.totalCalls = 1
		}
		b.droppedCalls = 0
		b.lastRender = ""
		b.lastRaw = rawKey
		b.repeatCount = 0
		b.dirty = true
		b.mu.Unlock()

		b.deliverLiveLocked(ctx, oldID, body, markup)
		b.sendMu.Unlock()
		_ = b.Flush(ctx, false)
		return
	}
	b.appendRawLineLocked(rawKey, line)
	if isThinking {
		b.thinkingLineIdx = len(b.lines) - 1
	}
	b.mu.Unlock()
	b.sendMu.Unlock()

	_ = b.Flush(ctx, false)
}

func (b *ToolProgressBubble) wouldExceedLimitLocked(next ToolProgressLine) bool {
	if len(b.lines) == 0 || b.charLimit <= 0 {
		return false
	}
	cur := b.renderLocked()
	nextStr := formatToolProgressLine(next)
	return UTF16Len(cur)+1+UTF16Len(nextStr) > b.charLimit
}

// Flush pushes the coalesced progress bubble to Telegram if dirty and rate-budget permits.
// If called within minInterval without force=true, schedules a trailing flushTimer so the
// final update is never dropped.
func (b *ToolProgressBubble) Flush(ctx context.Context, force bool) error {
	return b.flushInternal(ctx, force, false)
}

func (b *ToolProgressBubble) flushInternal(ctx context.Context, force, fromTimer bool) error {
	b.sendMu.Lock()
	defer b.sendMu.Unlock()

	b.mu.Lock()
	if b.closed && (fromTimer || !force) {
		b.mu.Unlock()
		return nil
	}
	if !b.dirty && !force {
		b.mu.Unlock()
		return nil
	}
	rendered := b.renderLocked()
	if rendered == "" || (rendered == b.lastRender && !force) {
		b.dirty = false
		b.mu.Unlock()
		return nil
	}

	remaining := b.minInterval - time.Since(b.lastUpdateAt)
	if !force && !b.lastUpdateAt.IsZero() && remaining > 0 {
		if b.flushTimer == nil {
			b.flushTimer = time.AfterFunc(remaining, func() {
				b.mu.Lock()
				b.flushTimer = nil
				closed := b.closed
				b.mu.Unlock()
				if !closed {
					_ = b.flushInternal(ctx, true, true)
				}
			})
		}
		b.mu.Unlock()
		return nil
	}

	msgID := b.messageID
	markup := activeStopMarkup(b.stopCallbackData)
	b.mu.Unlock()

	deliverCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	newID, err := b.deliverSerializedLocked(deliverCtx, msgID, rendered, markup)
	cancel()
	if err != nil {
		return err
	}
	b.mu.Lock()
	if newID > 0 && b.messageID == 0 {
		b.messageID = newID
	}
	b.lastRender = rendered
	b.lastUpdateAt = time.Now()
	b.dirty = false
	b.mu.Unlock()
	return nil
}

// Finalize stops typing/timers, flushes pending lines, and clears any active Stop button.
func (b *ToolProgressBubble) Finalize(ctx context.Context) {
	b.StopTyping()
	b.mu.Lock()
	b.closed = true
	b.stopTimerLocked()
	b.mu.Unlock()

	b.sendMu.Lock()
	defer b.sendMu.Unlock()

	b.mu.Lock()
	body := b.renderLocked()
	stopCB := b.stopCallbackData
	msgID := b.messageID
	hadStopMarkup := stopCB != "" && msgID != 0
	needFlush := (len(b.lines) > 0 || b.heartbeatText != "") && (msgID == 0 || body != b.lastRender || hadStopMarkup)
	b.mu.Unlock()

	if needFlush {
		var finalMarkup *InlineKeyboardMarkup
		if hadStopMarkup {
			finalMarkup = EmptyInlineMarkup()
		}
		newID, err := b.deliverSerializedLocked(ctx, msgID, body, finalMarkup)
		if err == nil {
			b.mu.Lock()
			if newID > 0 && b.messageID == 0 {
				b.messageID = newID
			}
			b.lastRender = body
			b.lastUpdateAt = time.Now()
			b.dirty = false
			b.mu.Unlock()
		}
	}
}

func (b *ToolProgressBubble) stopTimerLocked() {
	if b.flushTimer != nil {
		b.flushTimer.Stop()
		b.flushTimer = nil
	}
}

func activeStopMarkup(callbackData string) *InlineKeyboardMarkup {
	if callbackData == "" {
		return nil
	}
	return &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{{Text: "🛑 Stop", CallbackData: callbackData}},
		},
	}
}

func (b *ToolProgressBubble) deliverLiveLocked(ctx context.Context, msgID int64, body string, markup *InlineKeyboardMarkup) {
	liveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, _ = b.deliverSerializedLocked(liveCtx, msgID, body, markup)
}

func (b *ToolProgressBubble) deliverSerializedLocked(ctx context.Context, msgID int64, body string, markup *InlineKeyboardMarkup) (int64, error) {
	if strings.TrimSpace(body) == "" || b.client == nil {
		return msgID, nil
	}
	if b.budget != nil {
		if err := b.budget.Acquire(ctx, b.key.ChatID, b.key.String()); err != nil {
			return msgID, err
		}
	}
	if msgID == 0 {
		msg, err := b.client.SendMessage(ctx, SendMessageRequest{
			ChatID:              b.key.ChatID,
			MessageThreadID:     b.key.ThreadID,
			Text:                body,
			ParseMode:           ParseModeHTML,
			DisableNotification: true,
			ReplyMarkup:         markup,
		})
		if err != nil && IsParseEntityError(err) {
			msg, err = b.client.SendMessage(ctx, SendMessageRequest{
				ChatID:              b.key.ChatID,
				MessageThreadID:     b.key.ThreadID,
				Text:                StripHTMLToPlain(body),
				ParseMode:           ParseModePlain,
				DisableNotification: true,
				ReplyMarkup:         markup,
			})
		}
		if err != nil {
			return 0, err
		}
		return msg.MessageID, nil
	}
	_, err := b.client.EditMessageText(ctx, EditMessageTextRequest{
		ChatID:      b.key.ChatID,
		MessageID:   msgID,
		Text:        body,
		ParseMode:   ParseModeHTML,
		ReplyMarkup: markup,
	})
	if err != nil && IsParseEntityError(err) {
		_, err = b.client.EditMessageText(ctx, EditMessageTextRequest{
			ChatID:      b.key.ChatID,
			MessageID:   msgID,
			Text:        StripHTMLToPlain(body),
			ParseMode:   ParseModePlain,
			ReplyMarkup: markup,
		})
	}
	if err != nil && !IsMessageNotModified(err) {
		return msgID, err
	}
	return msgID, nil
}

// MessageID returns the Telegram message ID of the live bubble (0 if not yet sent).
func (b *ToolProgressBubble) MessageID() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.messageID
}

func toolLineDedupKey(line ToolProgressLine) string {
	if !isToolLine(line) {
		return line.RawText
	}
	emoji, label, codeLang := ToolDisplayMeta(line.Name)
	preview := formatPreviewForBlock(line.Detail, codeLang)
	return fmt.Sprintf("%s|%s|%s|%s", emoji, label, line.Status, preview)
}

func formatToolProgressLine(line ToolProgressLine) string {
	if !isToolLine(line) {
		out := "<i>" + html.EscapeString(line.RawText) + "</i>"
		if line.RepeatCount > 1 {
			return fmt.Sprintf("%s\n(×%d)", out, line.RepeatCount)
		}
		return out
	}
	emoji, label, codeLang := ToolDisplayMeta(line.Name)
	var sb strings.Builder
	sb.WriteString(emoji)
	sb.WriteByte(' ')
	sb.WriteString(html.EscapeString(label))
	if line.Status == "error" {
		sb.WriteString(" ⚠️")
	}
	if line.Detail != "" {
		preview := formatPreviewForBlock(line.Detail, codeLang)
		sb.WriteByte('\n')
		if codeLang != "" {
			sb.WriteString(`<pre><code class="language-`)
			sb.WriteString(codeLang)
			sb.WriteString(`">`)
		} else {
			sb.WriteString("<pre><code>")
		}
		sb.WriteString(html.EscapeString(preview))
		sb.WriteString("</code></pre>")
	}
	if line.RepeatCount > 1 {
		sb.WriteString(fmt.Sprintf("\n(×%d)", line.RepeatCount))
	}
	return sb.String()
}

func renderLinesHTML(lines []ToolProgressLine, droppedCalls, totalCalls int) string {
	if len(lines) == 0 && droppedCalls == 0 {
		return ""
	}
	var sb strings.Builder
	wroteAny := false

	if droppedCalls > 0 {
		sb.WriteString(fmt.Sprintf("<i>(+%d earlier tool calls)</i>", droppedCalls))
		wroteAny = true
	}

	lastEmoji := ""
	lastLabel := ""
	for _, line := range lines {
		if !isToolLine(line) {
			lastEmoji = ""
			lastLabel = ""
			if wroteAny {
				sb.WriteByte('\n')
			}
			sb.WriteString("<i>")
			sb.WriteString(html.EscapeString(line.RawText))
			sb.WriteString("</i>")
			if line.RepeatCount > 1 {
				sb.WriteString(fmt.Sprintf("\n(×%d)", line.RepeatCount))
			}
			wroteAny = true
			continue
		}

		emoji, label, codeLang := ToolDisplayMeta(line.Name)
		grouped := emoji == lastEmoji && label == lastLabel
		if wroteAny {
			sb.WriteByte('\n')
		}
		if !grouped {
			sb.WriteString(emoji)
			sb.WriteByte(' ')
			sb.WriteString(html.EscapeString(label))
			if line.Status == "error" {
				sb.WriteString(" ⚠️")
			}
			lastEmoji = emoji
			lastLabel = label
			if line.Detail != "" {
				sb.WriteByte('\n')
			}
		} else if line.Status == "error" && line.Detail == "" {
			sb.WriteString("⚠️")
		}

		if line.Detail != "" {
			preview := formatPreviewForBlock(line.Detail, codeLang)
			if codeLang != "" {
				sb.WriteString(`<pre><code class="language-`)
				sb.WriteString(codeLang)
				sb.WriteString(`">`)
			} else {
				sb.WriteString("<pre><code>")
			}
			sb.WriteString(html.EscapeString(preview))
			sb.WriteString("</code></pre>")
			if grouped && line.Status == "error" {
				sb.WriteString("\n⚠️")
			}
		}

		if line.RepeatCount > 1 {
			sb.WriteString(fmt.Sprintf("\n(×%d)", line.RepeatCount))
		}
		wroteAny = true
	}

	if droppedCalls > 0 && totalCalls > 0 {
		if wroteAny {
			sb.WriteByte('\n')
		}
		sb.WriteString(fmt.Sprintf("(×%d total)", totalCalls))
	}

	return sb.String()
}

func (b *ToolProgressBubble) renderLocked() string {
	if len(b.lines) == 0 && b.heartbeatText == "" {
		return ""
	}
	lines := b.lines
	if b.heartbeatText != "" {
		hbLine := ToolProgressLine{Status: "heartbeat", RawText: b.heartbeatText}
		withHB := make([]ToolProgressLine, len(lines)+1)
		copy(withHB, lines)
		withHB[len(lines)] = hbLine
		lines = withHB
	}
	dropped := b.droppedCalls
	out := renderLinesHTML(lines, dropped, b.totalCalls)

	maxUTF16 := MaxMessageUTF16Len
	if b.charLimit > 0 && b.charLimit < maxUTF16 {
		maxUTF16 = b.charLimit
	}

	// Safely drop oldest tool lines if the HTML exceeds the limit, never cutting inside tags.
	for UTF16Len(out) > maxUTF16 {
		dropIdx := -1
		for i, l := range lines {
			if isToolLine(l) {
				dropIdx = i
				break
			}
		}
		if dropIdx < 0 {
			if len(lines) > 1 {
				lines = lines[1:]
				out = renderLinesHTML(lines, dropped, b.totalCalls)
				continue
			}
			if len(lines) == 0 {
				return ""
			}
			trimmed := truncateThinkingLineToUTF16(lines[0], dropped, b.totalCalls, maxUTF16)
			out = renderLinesHTML([]ToolProgressLine{trimmed}, dropped, b.totalCalls)
			if UTF16Len(out) <= maxUTF16 {
				return out
			}
			return ""
		}
		dropped += toolLineCallCount(lines[dropIdx])
		next := make([]ToolProgressLine, 0, len(lines)-1)
		next = append(next, lines[:dropIdx]...)
		next = append(next, lines[dropIdx+1:]...)
		lines = next
		out = renderLinesHTML(lines, dropped, b.totalCalls)
	}
	return out
}

func truncateThinkingLineToUTF16(line ToolProgressLine, dropped, totalCalls, maxUTF16 int) ToolProgressLine {
	if maxUTF16 <= 0 {
		line.RawText = ""
		return line
	}
	raw := line.RawText
	lo, hi := 0, UTF16Len(raw)
	best := ""
	for lo <= hi {
		mid := lo + (hi-lo)/2
		cand := TruncateUTF16(raw, mid)
		line.RawText = cand
		if UTF16Len(renderLinesHTML([]ToolProgressLine{line}, dropped, totalCalls)) <= maxUTF16 {
			best = cand
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	line.RawText = best
	return line
}
