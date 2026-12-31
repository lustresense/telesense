package app

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lustresense/telesense/internal/store"
	"github.com/lustresense/telesense/internal/telegram"
)

const (
	liveUsageKVKey          = "live_usage_targets_v1"
	defaultUsagePollPeriod  = 10 * time.Second
	defaultUsageIdleTimeout = 30 * time.Minute
	telegramEditMaxAge      = 47*time.Hour + 50*time.Minute
)

// LiveUsageSender abstracts the Telegram send/edit operations needed by LiveUsageManager.
type LiveUsageSender interface {
	SendMessage(ctx context.Context, chatID, threadID int64, text string) (int64, error)
	EditMessage(ctx context.Context, chatID, messageID int64, text string) error
}

type tgLiveUsageSender struct {
	cli *telegram.Client
}

// NewTelegramLiveUsageSender wraps a *telegram.Client as a LiveUsageSender.
func NewTelegramLiveUsageSender(cli *telegram.Client) LiveUsageSender {
	if cli == nil {
		return nil
	}
	return &tgLiveUsageSender{cli: cli}
}

func (s *tgLiveUsageSender) SendMessage(ctx context.Context, chatID, threadID int64, text string) (int64, error) {
	msg, err := s.cli.SendMessage(ctx, telegram.SendMessageRequest{
		ChatID:              chatID,
		MessageThreadID:     threadID,
		Text:                text,
		ParseMode:           telegram.ParseModeHTML,
		DisableNotification: true,
	})
	if err != nil && telegram.IsParseEntityError(err) {
		msg, err = s.cli.SendMessage(ctx, telegram.SendMessageRequest{
			ChatID:              chatID,
			MessageThreadID:     threadID,
			Text:                telegram.StripHTMLToPlain(text),
			DisableNotification: true,
		})
	}
	if err != nil {
		return 0, err
	}
	return msg.MessageID, nil
}

func (s *tgLiveUsageSender) EditMessage(ctx context.Context, chatID, messageID int64, text string) error {
	_, err := s.cli.EditMessageText(ctx, telegram.EditMessageTextRequest{
		ChatID:    chatID,
		MessageID: messageID,
		Text:      text,
		ParseMode: telegram.ParseModeHTML,
	})
	if err != nil && telegram.IsParseEntityError(err) {
		_, err = s.cli.EditMessageText(ctx, telegram.EditMessageTextRequest{
			ChatID:    chatID,
			MessageID: messageID,
			Text:      telegram.StripHTMLToPlain(text),
		})
	}
	return err
}

type liveUsageTarget struct {
	Chat            string `json:"chat"`
	Thread          string `json:"thread"`
	MessageID       int64  `json:"message_id"`
	CreatedUnix     int64  `json:"created_unix"`
	LastActiveUnix  int64  `json:"last_active_unix"`
	LastRaw         string `json:"last_raw,omitempty"`
	LastFingerprint string `json:"last_fp,omitempty"`
	LastText        string `json:"last_text,omitempty"`
}

func usageTargetKey(chat, thread string) string {
	return chat + ":" + thread
}

func parseChatThreadIDs(chat, thread string) (int64, int64, error) {
	chatID, err := strconv.ParseInt(strings.TrimSpace(chat), 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid chat id %q: %w", chat, err)
	}
	var threadID int64
	if strings.TrimSpace(thread) != "" {
		tid, err := strconv.ParseInt(strings.TrimSpace(thread), 10, 64)
		if err == nil && tid > 0 {
			threadID = tid
		}
	}
	return chatID, threadID, nil
}

// LiveUsageManager maintains auto-refreshing diff-only `/usage` bubbles in Telegram,
// persisted via store.DB's kv_meta table under `live_usage_targets_v1`.
type LiveUsageManager struct {
	agyBin       string
	homeDir      string
	db           *store.DB
	sender       LiveUsageSender
	fetchFn      func(ctx context.Context) ([]byte, error)
	pollInterval time.Duration
	idleTTL      time.Duration
	maxMsgAge    time.Duration
	nowFn        func() time.Time
	busyFn       func() bool

	mu      sync.Mutex
	targets map[string]*liveUsageTarget
	wakeCh  chan struct{}
}

func envDurationSeconds(name string, fallback time.Duration) time.Duration {
	if raw := strings.TrimSpace(os.Getenv(name)); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return fallback
}

func envDurationMinutes(name string, fallback time.Duration) time.Duration {
	if raw := strings.TrimSpace(os.Getenv(name)); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return time.Duration(n) * time.Minute
		}
	}
	return fallback
}

// NewLiveUsageManager initializes a LiveUsageManager and restores persisted targets from store.DB.
func NewLiveUsageManager(agyBin, homeDir string, db *store.DB, cli *telegram.Client) *LiveUsageManager {
	m := &LiveUsageManager{
		agyBin:       agyBin,
		homeDir:      homeDir,
		db:           db,
		sender:       NewTelegramLiveUsageSender(cli),
		pollInterval: envDurationSeconds("AGY_TG_USAGE_POLL_SEC", defaultUsagePollPeriod),
		idleTTL:      envDurationMinutes("AGY_TG_USAGE_IDLE_MIN", defaultUsageIdleTimeout),
		maxMsgAge:    telegramEditMaxAge,
		nowFn:        time.Now,
		targets:      make(map[string]*liveUsageTarget),
		wakeCh:       make(chan struct{}, 1),
	}
	m.fetchFn = func(ctx context.Context) ([]byte, error) {
		return FetchUsageRaw(ctx, m.agyBin, m.homeDir)
	}
	m.load(context.Background())
	return m
}

// SetBusyFn configures an optional predicate that pauses polling edits while a turn streams.
func (m *LiveUsageManager) SetBusyFn(fn func() bool) {
	m.mu.Lock()
	m.busyFn = fn
	m.mu.Unlock()
}

// SetSender updates the LiveUsageSender used for live usage updates.
func (m *LiveUsageManager) SetSender(s LiveUsageSender) {
	m.mu.Lock()
	m.sender = s
	m.mu.Unlock()
}

// SetFetchFn overrides the usage fetch function (intended for tests).
func (m *LiveUsageManager) SetFetchFn(fn func(ctx context.Context) ([]byte, error)) {
	m.mu.Lock()
	m.fetchFn = fn
	m.mu.Unlock()
}

// SetTestControls overrides poll interval, idle timeout, and clock function in unit tests.
func (m *LiveUsageManager) SetTestControls(pollInterval, idleTTL time.Duration, nowFn func() time.Time) {
	m.mu.Lock()
	if pollInterval > 0 {
		m.pollInterval = pollInterval
	}
	if idleTTL > 0 {
		m.idleTTL = idleTTL
	}
	if nowFn != nil {
		m.nowFn = nowFn
	}
	m.mu.Unlock()
}

func (m *LiveUsageManager) load(ctx context.Context) {
	if m.db == nil {
		return
	}
	raw, ok, err := m.db.GetMeta(ctx, liveUsageKVKey)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return
	}
	var saved []*liveUsageTarget
	if err := json.Unmarshal([]byte(raw), &saved); err != nil {
		return
	}
	now := m.nowFn()
	for _, t := range saved {
		if t == nil || t.Chat == "" || t.MessageID <= 0 {
			continue
		}
		if now.Sub(time.Unix(t.CreatedUnix, 0)) >= m.maxMsgAge {
			continue
		}
		k := usageTargetKey(t.Chat, t.Thread)
		m.targets[k] = t
	}
}

// snapshotTargetsLocked marshals a snapshot of m.targets while holding m.mu so SQLite
// writes can execute outside the mutex.
func (m *LiveUsageManager) snapshotTargetsLocked() string {
	if m.db == nil {
		return ""
	}
	list := make([]*liveUsageTarget, 0, len(m.targets))
	for _, t := range m.targets {
		copyVal := *t
		list = append(list, &copyVal)
	}
	b, err := json.Marshal(list)
	if err != nil {
		return ""
	}
	return string(b)
}

func (m *LiveUsageManager) persistSnapshot(ctx context.Context, raw string) {
	if m.db == nil || raw == "" {
		return
	}
	_ = m.db.SetMeta(ctx, liveUsageKVKey, raw)
}

func (m *LiveUsageManager) currentSender() LiveUsageSender {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sender
}

func (m *LiveUsageManager) currentFetchFn() func(context.Context) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.fetchFn
}

// HasTargets reports whether any topic currently has an active live usage bubble.
func (m *LiveUsageManager) HasTargets() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.targets) > 0
}

func (m *LiveUsageManager) activeFooter(now time.Time) string {
	return fmt.Sprintf("🟢 <i>Live · %s</i>", FormatWIBClockSec(now))
}

func (m *LiveUsageManager) retiredFooter(reason string, now time.Time) string {
	return fmt.Sprintf("⚪ <i>%s · %s</i>", reason, FormatWIBClock(now))
}

func formatUsageSnapshotBestEffort(raw string, now time.Time, footer string) string {
	if strings.TrimSpace(raw) != "" {
		if txt, err := FormatLiveUsageOutput([]byte(raw), now, footer); err == nil {
			return txt
		}
	}
	return ""
}

func isPermanentEditErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	for _, marker := range []string{
		"message to edit not found",
		"message_id_invalid",
		"message can't be edited",
		"chat not found",
		"message identifier is not specified",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

// Trigger handles `/usage` and `/usage off`.
// When handledDirectly is true, the manager already sent the live Telegram bubble directly.
func (m *LiveUsageManager) Trigger(ctx context.Context, chat, thread, arg string) (handledDirectly bool, replyText string, err error) {
	trimmed := strings.ToLower(strings.TrimSpace(arg))
	if trimmed == "off" || trimmed == "stop" {
		m.stopTopic(ctx, chat, thread)
		return false, "Live /usage dihentikan di topic ini.", nil
	}
	if trimmed != "" && trimmed != "on" && trimmed != "live" {
		return false, "Pakai `/usage` untuk mulai live atau `/usage off` untuk berhenti.", nil
	}

	fetchFn := m.currentFetchFn()
	if fetchFn == nil {
		return false, "", fmt.Errorf("usage fetcher not configured")
	}
	rawBytes, err := fetchFn(ctx)
	if err != nil {
		return false, "", err
	}

	m.mu.Lock()
	now := m.nowFn()
	sender := m.sender
	m.mu.Unlock()
	if sender == nil {
		txt, fmtErr := FormatUsageOutput(rawBytes, now)
		return false, txt, fmtErr
	}

	chatID, threadID, idErr := parseChatThreadIDs(chat, thread)
	if idErr != nil {
		plain, pErr := FormatUsageOutput(rawBytes, now)
		if pErr != nil {
			return false, "", pErr
		}
		return false, plain, nil
	}

	footer := m.activeFooter(now)
	liveText, fmtErr := FormatLiveUsageOutput(rawBytes, now, footer)
	if fmtErr != nil {
		return false, "", fmtErr
	}

	msgID, sendErr := sender.SendMessage(ctx, chatID, threadID, liveText)
	if sendErr != nil || msgID <= 0 {
		log.Printf("live_usage direct send failed (%v); falling back to plain text", sendErr)
		plain, pErr := FormatUsageOutput(rawBytes, now)
		if pErr != nil {
			return false, "", pErr
		}
		return false, plain, nil
	}

	key := usageTargetKey(chat, thread)
	var oldTarget *liveUsageTarget

	m.mu.Lock()
	if prev, ok := m.targets[key]; ok && prev != nil && prev.MessageID != msgID {
		copyOld := *prev
		oldTarget = &copyOld
	}
	m.targets[key] = &liveUsageTarget{
		Chat:            chat,
		Thread:          thread,
		MessageID:       msgID,
		CreatedUnix:     now.Unix(),
		LastActiveUnix:  now.Unix(),
		LastRaw:         string(rawBytes),
		LastFingerprint: UsageFingerprint(rawBytes),
		LastText:        liveText,
	}
	snapRaw := m.snapshotTargetsLocked()
	m.mu.Unlock()
	m.persistSnapshot(ctx, snapRaw)

	if oldTarget != nil {
		if oldChatID, _, err := parseChatThreadIDs(oldTarget.Chat, oldTarget.Thread); err == nil {
			if snap := formatUsageSnapshotBestEffort(oldTarget.LastRaw, now, m.retiredFooter("Snapshot digantikan", now)); snap != "" {
				ectx, cancel := context.WithTimeout(ctx, 10*time.Second)
				_ = sender.EditMessage(ectx, oldChatID, oldTarget.MessageID, snap)
				cancel()
			}
		}
	}

	log.Printf("live_usage started chat=%s thread=%s msg_id=%d", chat, thread, msgID)
	return true, "", nil
}

func (m *LiveUsageManager) stopTopic(ctx context.Context, chat, thread string) {
	key := usageTargetKey(chat, thread)
	var snapRaw string
	m.mu.Lock()
	old := m.targets[key]
	if old != nil {
		delete(m.targets, key)
		snapRaw = m.snapshotTargetsLocked()
	}
	sender := m.sender
	now := m.nowFn()
	m.mu.Unlock()
	if old != nil {
		m.persistSnapshot(ctx, snapRaw)
	}

	if old != nil && sender != nil {
		if oldChatID, _, err := parseChatThreadIDs(old.Chat, old.Thread); err == nil {
			if snap := formatUsageSnapshotBestEffort(old.LastRaw, now, m.retiredFooter("Live dimatikan", now)); snap != "" {
				ectx, cancel := context.WithTimeout(ctx, 10*time.Second)
				_ = sender.EditMessage(ectx, oldChatID, old.MessageID, snap)
				cancel()
			}
		}
	}
}

// RecordActivityAndWake extends the idle window of an active topic usage bubble and optionally
// wakes the background fetcher immediately.
func (m *LiveUsageManager) RecordActivityAndWake(chat, thread string, wake bool) {
	key := usageTargetKey(chat, thread)

	var snapRaw string
	m.mu.Lock()
	now := m.nowFn().Unix()
	if t, ok := m.targets[key]; ok && t != nil {
		if now-t.LastActiveUnix >= 5 {
			t.LastActiveUnix = now
			snapRaw = m.snapshotTargetsLocked()
		}
	}
	hasAny := len(m.targets) > 0
	m.mu.Unlock()
	m.persistSnapshot(context.Background(), snapRaw)

	if wake && hasAny {
		select {
		case m.wakeCh <- struct{}{}:
		default:
		}
	}
}

// RunLoop polls active live usage targets until ctx is canceled.
func (m *LiveUsageManager) RunLoop(ctx context.Context) {
	m.mu.Lock()
	period := m.pollInterval
	m.mu.Unlock()
	if period <= 0 {
		period = defaultUsagePollPeriod
	}
	ticker := time.NewTicker(period)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.mu.Lock()
			busyFn := m.busyFn
			m.mu.Unlock()
			if busyFn != nil && busyFn() {
				continue
			}
			m.TickOnce(ctx)
		case <-m.wakeCh:
			m.TickOnce(ctx)
		}
	}
}

// TickOnce evaluates expiry/idle states and refreshes changed live usage bubbles once.
func (m *LiveUsageManager) TickOnce(ctx context.Context) {
	sender := m.currentSender()
	if sender == nil || !m.HasTargets() || ctx.Err() != nil {
		return
	}

	m.mu.Lock()
	now := m.nowFn()
	idleTTL := m.idleTTL
	maxMsgAge := m.maxMsgAge
	type retiredItem struct {
		target liveUsageTarget
		footer string
	}
	var retired []retiredItem
	var active []liveUsageTarget

	changed := false
	for k, t := range m.targets {
		if t == nil {
			delete(m.targets, k)
			changed = true
			continue
		}
		createdAt := time.Unix(t.CreatedUnix, 0)
		lastActive := time.Unix(t.LastActiveUnix, 0)
		switch {
		case now.Sub(createdAt) >= maxMsgAge:
			retired = append(retired, retiredItem{
				target: *t,
				footer: fmt.Sprintf("⏹ *Live selesai (batas edit 48 jam) · %s*", FormatWIBClock(now)),
			})
			delete(m.targets, k)
			changed = true
		case now.Sub(lastActive) >= idleTTL:
			mins := int(idleTTL.Minutes())
			retired = append(retired, retiredItem{
				target: *t,
				footer: fmt.Sprintf("⏸ *Live dijeda (idle %d mnt · ketik /usage untuk lanjut) · %s*", mins, FormatWIBClock(now)),
			})
			delete(m.targets, k)
			changed = true
		default:
			active = append(active, *t)
		}
	}
	var retiredSnap string
	if changed {
		retiredSnap = m.snapshotTargetsLocked()
	}
	m.mu.Unlock()
	m.persistSnapshot(ctx, retiredSnap)

	for _, item := range retired {
		if ctx.Err() != nil {
			return
		}
		if oldChatID, _, err := parseChatThreadIDs(item.target.Chat, item.target.Thread); err == nil {
			if snap := formatUsageSnapshotBestEffort(item.target.LastRaw, now, item.footer); snap != "" {
				ectx, cancel := context.WithTimeout(ctx, 10*time.Second)
				_ = sender.EditMessage(ectx, oldChatID, item.target.MessageID, snap)
				cancel()
			}
		}
	}

	if len(active) == 0 || ctx.Err() != nil {
		return
	}

	fetchFn := m.currentFetchFn()
	if fetchFn == nil {
		return
	}
	rawBytes, err := fetchFn(ctx)
	if err != nil {
		log.Printf("live_usage refresh skipped: %v", err)
		return
	}

	m.mu.Lock()
	fetchNow := m.nowFn()
	m.mu.Unlock()
	fp := UsageFingerprint(rawBytes)
	if strings.TrimSpace(fp) == "" {
		return
	}
	newText, err := FormatLiveUsageOutput(rawBytes, fetchNow, m.activeFooter(fetchNow))
	if err != nil {
		return
	}

	rawStr := string(rawBytes)
	for _, snap := range active {
		if ctx.Err() != nil {
			return
		}
		key := usageTargetKey(snap.Chat, snap.Thread)

		var fpSnap string
		m.mu.Lock()
		cur := m.targets[key]
		if cur == nil || cur.MessageID != snap.MessageID {
			m.mu.Unlock()
			continue
		}
		if fp != "" && fp != cur.LastFingerprint {
			cur.LastActiveUnix = fetchNow.Unix()
			fpSnap = m.snapshotTargetsLocked()
		}
		needEdit := newText != cur.LastText
		m.mu.Unlock()
		m.persistSnapshot(ctx, fpSnap)

		if !needEdit {
			continue
		}

		chatID, _, idErr := parseChatThreadIDs(snap.Chat, snap.Thread)
		if idErr != nil {
			continue
		}

		ectx, cancel := context.WithTimeout(ctx, 10*time.Second)
		editErr := sender.EditMessage(ectx, chatID, snap.MessageID, newText)
		cancel()

		if isPermanentEditErr(editErr) {
			log.Printf("live_usage dropping uneditable bubble chat=%s thread=%s msg_id=%d err=%v", snap.Chat, snap.Thread, snap.MessageID, editErr)
			var dropSnap string
			m.mu.Lock()
			if cur2 := m.targets[key]; cur2 != nil && cur2.MessageID == snap.MessageID {
				delete(m.targets, key)
				dropSnap = m.snapshotTargetsLocked()
			}
			m.mu.Unlock()
			m.persistSnapshot(ctx, dropSnap)
			continue
		}
		if editErr != nil {
			log.Printf("live_usage edit failed chat=%s thread=%s msg_id=%d err=%v", snap.Chat, snap.Thread, snap.MessageID, editErr)
			continue
		}

		var updSnap string
		m.mu.Lock()
		if cur2 := m.targets[key]; cur2 != nil && cur2.MessageID == snap.MessageID {
			cur2.LastRaw = rawStr
			cur2.LastFingerprint = fp
			cur2.LastText = newText
			updSnap = m.snapshotTargetsLocked()
		}
		m.mu.Unlock()
		m.persistSnapshot(ctx, updSnap)
	}
}
