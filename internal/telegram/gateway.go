package telegram

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

const (
	offsetKVKey             = "telegram_update_offset"
	DefaultTopicIdleTimeout = 10 * time.Minute
)

// offsetTracker tracks in-flight Telegram update IDs and computes the highest
// safe contiguous offset (update_id + 1) to persist across restarts.
type offsetTracker struct {
	mu            sync.Mutex
	inFlight      map[int64]struct{}
	maxSeenOffset int64
	committed     int64
}

func newOffsetTracker(initial int64) *offsetTracker {
	return &offsetTracker{
		inFlight:      make(map[int64]struct{}),
		maxSeenOffset: initial,
		committed:     initial,
	}
}

func (t *offsetTracker) setInitial(initial int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if initial > t.committed {
		t.committed = initial
	}
	if initial > t.maxSeenOffset {
		t.maxSeenOffset = initial
	}
}

func (t *offsetTracker) add(updateID int64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if updateID < t.committed {
		return false
	}
	t.inFlight[updateID] = struct{}{}
	if updateID+1 > t.maxSeenOffset {
		t.maxSeenOffset = updateID + 1
	}
	return true
}

func (t *offsetTracker) markDone(updateID int64) (int64, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.inFlight, updateID)
	var safe int64
	if len(t.inFlight) == 0 {
		safe = t.maxSeenOffset
	} else {
		first := true
		for id := range t.inFlight {
			if first || id < safe {
				safe = id
				first = false
			}
		}
	}
	if safe > t.committed {
		t.committed = safe
		return t.committed, true
	}
	return t.committed, false
}

// OffsetStore persists Telegram long-poll update offsets across restarts.
type OffsetStore interface {
	GetKV(key string) (string, error)
	SetKV(key, val string) error
}

// Router handles regular (non-command) inbound messages and optional media attachments.
type Router interface {
	HandleMessage(ctx context.Context, key TopicKey, msg *Message, media *InboundMedia) (string, error)
}

// ApprovalHandler receives finalized user decisions from inline approval/clarify keyboards.
type ApprovalHandler interface {
	OnApprovalDecision(ctx context.Context, pending *PendingApproval, choice ApprovalChoice) error
	OnClarifyChoice(ctx context.Context, pending *PendingClarify, index int, option string) error
}

// PairingHandler is notified when a user completes /start <code> pairing or is rejected.
type PairingHandler interface {
	OnPaired(ctx context.Context, userID int64, chatID int64) error
	OnRejected(ctx context.Context, userID int64, chatID int64, reason error) error
}

// CommandHandler executes slash commands dispatched by the Telegram gateway.
type CommandHandler interface {
	// HandleNewSession starts a new session on the CURRENTLY active engine without prompting.
	HandleNewSession(ctx context.Context, key TopicKey, args string) (string, error)
	// HandleEngineCommand switches to or prompts an engine (omp, agy, claude, codex, gemini).
	HandleEngineCommand(ctx context.Context, key TopicKey, engine string, args string) (string, error)
	// HandleCommand runs built-in commands: calibrate, status, doctor, memory, skills, cron, mode.
	HandleCommand(ctx context.Context, key TopicKey, command string, args string) (string, error)
	// HandleReset executes a confirmed /reset action after the user presses sc:confirm:<id>.
	HandleReset(ctx context.Context, key TopicKey) (string, error)
	// HandleStop notifies the runtime to abort the active turn for key.
	HandleStop(ctx context.Context, key TopicKey) (string, error)
	// HandleDynamicCommand handles /<dynamic-cli> commands.
	HandleDynamicCommand(ctx context.Context, key TopicKey, command string, args string) (string, bool, error)
}

// ExtendedCommandHandler is an optional interface for rich UI/control commands
// (/menu, /project, /cd, /workspace, /sessions, /resume, /model, /usage, /reasoning, /thinking, /rules, /rule, /skill)
// and forum topic creation/rename events.
type ExtendedCommandHandler interface {
	HandleExtendedCommand(ctx context.Context, key TopicKey, command string, args string) (CommandResponse, bool, error)
	OnForumTopicEvent(ctx context.Context, key TopicKey, title string)
}

// UICallbackHandler is an optional interface for `ui:*` and `ts:*` inline keyboard callbacks.
type UICallbackHandler interface {
	HandleUICallback(ctx context.Context, cq *CallbackQuery) (bool, error)
}

// GatewayConfig configures a Telegram Gateway.
type GatewayConfig struct {
	Client                 *Client
	Admission              *Admission
	Budget                 *RateBudget
	Approvals              *ApprovalRegistry
	Clarifies              *ClarifyRegistry
	Confirms               *SlashConfirmRegistry
	Busy                   *BusyTracker
	Router                 Router
	ApprovalHandler        ApprovalHandler
	PairingHandler         PairingHandler
	CommandHandler         CommandHandler
	ExtendedCommandHandler ExtendedCommandHandler
	UICallbackHandler      UICallbackHandler
	OffsetStore            OffsetStore
	PollTimeoutSec         int
	PollRetryDelay         time.Duration
	CoalesceDelay          time.Duration
	CoalesceMax            time.Duration
	TopicIdleTimeout       time.Duration
}

type queuedItem struct {
	msg       *Message
	updateIDs []int64
}

type mediaGroupEntry struct {
	key       string
	topicKey  TopicKey
	msgs      []*Message
	updateIDs []int64
	timer     *time.Timer
	firstSeen time.Time
}

type topicQueue struct {
	mu     sync.Mutex
	items  []queuedItem
	signal chan struct{}
	done   chan struct{}
}

func newTopicQueue() *topicQueue {
	return &topicQueue{
		signal: make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
}

func (q *topicQueue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	select {
	case <-q.done:
	default:
		close(q.done)
	}
}

func (q *topicQueue) isEmpty() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items) == 0
}

func (q *topicQueue) push(item queuedItem) []int64 {
	var dropped []int64
	q.mu.Lock()
	if len(q.items) >= 512 {
		// Bound per-topic queue memory under extreme bursts without blocking other topics.
		dropped = q.items[0].updateIDs
		copy(q.items, q.items[1:])
		q.items[len(q.items)-1] = item
		log.Printf("telegram topicQueue overflow (>512); dropped oldest buffered message")
	} else {
		q.items = append(q.items, item)
	}
	q.mu.Unlock()
	select {
	case q.signal <- struct{}{}:
	default:
	}
	return dropped
}

func (q *topicQueue) pop() (queuedItem, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return queuedItem{}, false
	}
	item := q.items[0]
	copy(q.items, q.items[1:])
	q.items[len(q.items)-1] = queuedItem{}
	q.items = q.items[:len(q.items)-1]
	return item, true
}

// Gateway implements the full Hermes-parity Telegram Bot API spine with
// per-topic ordered queues, media-group coalescing, offset persistence,
// and clean shutdown draining.
type Gateway struct {
	client           *Client
	admission        *Admission
	budget           *RateBudget
	approvals        *ApprovalRegistry
	clarifies        *ClarifyRegistry
	confirms         *SlashConfirmRegistry
	busy             *BusyTracker
	commands         *CommandDispatcher
	router           Router
	approvalHandler  ApprovalHandler
	pairingHandler   PairingHandler
	commandHandler   CommandHandler
	extendedHandler  ExtendedCommandHandler
	uiCBHandler      UICallbackHandler
	offsetStore      OffsetStore
	pollTimeoutSec   int
	pollRetryDelay   time.Duration
	coalesceDelay    time.Duration
	coalesceMax      time.Duration
	topicIdleTimeout time.Duration

	offset    atomic.Int64
	offsets   *offsetTracker
	persistMu sync.Mutex
	deadMu    sync.Mutex
	deadLane  map[TopicKey]bool

	queueMu     sync.Mutex
	stopping    bool
	topicQueues map[TopicKey]*topicQueue
	mediaGroups map[string]*mediaGroupEntry
	preAuthSem  chan struct{}
	preAuthSeen map[int64]time.Time
	wg          sync.WaitGroup
}

// NewGateway constructs a Telegram Gateway with safe Hermes defaults.
func NewGateway(cfg GatewayConfig) *Gateway {
	admission := cfg.Admission
	if admission == nil {
		admission = NewAdmission(0)
	}
	budget := cfg.Budget
	if budget == nil {
		budget = NewRateBudget()
	}
	approvals := cfg.Approvals
	if approvals == nil {
		approvals = NewApprovalRegistry(DefaultApprovalTTL)
	}
	clarifies := cfg.Clarifies
	if clarifies == nil {
		clarifies = NewClarifyRegistry(DefaultApprovalTTL)
	}
	confirms := cfg.Confirms
	if confirms == nil {
		confirms = NewSlashConfirmRegistry(DefaultApprovalTTL)
	}
	busy := cfg.Busy
	if busy == nil {
		busy = NewBusyTracker()
	}
	pollTimeout := cfg.PollTimeoutSec
	if pollTimeout <= 0 {
		pollTimeout = DefaultPollTimeoutSeconds
	}
	retryDelay := cfg.PollRetryDelay
	if retryDelay <= 0 {
		retryDelay = time.Second
	}
	coalesceDelay := cfg.CoalesceDelay
	if coalesceDelay <= 0 {
		coalesceDelay = 650 * time.Millisecond
	}
	coalesceMax := cfg.CoalesceMax
	if coalesceMax <= 0 {
		coalesceMax = 2500 * time.Millisecond
	}
	topicIdleTimeout := cfg.TopicIdleTimeout
	if topicIdleTimeout <= 0 {
		topicIdleTimeout = DefaultTopicIdleTimeout
	}

	extHandler := cfg.ExtendedCommandHandler
	if extHandler == nil {
		if h, ok := cfg.CommandHandler.(ExtendedCommandHandler); ok {
			extHandler = h
		}
	}
	commands := NewCommandDispatcher(cfg.CommandHandler, confirms, busy)
	if extHandler != nil {
		commands.SetExtendedHandler(extHandler)
	}

	return &Gateway{
		client:           cfg.Client,
		admission:        admission,
		budget:           budget,
		approvals:        approvals,
		clarifies:        clarifies,
		confirms:         confirms,
		busy:             busy,
		commands:         commands,
		router:           cfg.Router,
		approvalHandler:  cfg.ApprovalHandler,
		pairingHandler:   cfg.PairingHandler,
		commandHandler:   cfg.CommandHandler,
		extendedHandler:  extHandler,
		uiCBHandler:      cfg.UICallbackHandler,
		offsetStore:      cfg.OffsetStore,
		pollTimeoutSec:   pollTimeout,
		pollRetryDelay:   retryDelay,
		coalesceDelay:    coalesceDelay,
		coalesceMax:      coalesceMax,
		topicIdleTimeout: topicIdleTimeout,
		offsets:          newOffsetTracker(0),
		deadLane:         make(map[TopicKey]bool),
		topicQueues:      make(map[TopicKey]*topicQueue),
		mediaGroups:      make(map[string]*mediaGroupEntry),
	}
}

// Client returns the underlying Bot API client.
func (g *Gateway) Client() *Client { return g.client }

// Admission returns the admission controller.
func (g *Gateway) Admission() *Admission { return g.admission }

// Approvals returns the pending approval registry.
func (g *Gateway) Approvals() *ApprovalRegistry { return g.approvals }

// Clarifies returns the pending clarify registry.
func (g *Gateway) Clarifies() *ClarifyRegistry { return g.clarifies }

// Confirms returns the pending slash confirm registry.
func (g *Gateway) Confirms() *SlashConfirmRegistry { return g.confirms }

// IsTopicDead reports whether key previously returned a dead-topic error.
func (g *Gateway) IsTopicDead(key TopicKey) bool {
	g.deadMu.Lock()
	defer g.deadMu.Unlock()
	return g.deadLane[key]
}

// MarkTopicDead marks key as closed/deleted so future sends fall back or stop.
// Also evicts the topic's queue entry if it is empty.
func (g *Gateway) MarkTopicDead(key TopicKey) {
	g.deadMu.Lock()
	g.deadLane[key] = true
	g.deadMu.Unlock()

	g.queueMu.Lock()
	if q, ok := g.topicQueues[key]; ok && q.isEmpty() {
		delete(g.topicQueues, key)
		q.close()
	}
	g.queueMu.Unlock()
}

// Run executes the long-poll loop until ctx is cancelled or a fatal 409 Conflict occurs.
// Supports sleep/wake CloseIdleConnections, exponential backoff (1s -> 15s cap),
// OffsetStore persistence, media-group coalescing, per-topic queues, and clean shutdown drain.
func (g *Gateway) Run(ctx context.Context) error {
	if g.client == nil {
		return errors.New("telegram: gateway client is nil")
	}
	if g.offsetStore != nil {
		if raw, err := g.offsetStore.GetKV(offsetKVKey); err == nil && raw != "" {
			if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n > 0 {
				g.offset.Store(n)
				g.offsets.setInitial(n)
			}
		}
	}

	g.queueMu.Lock()
	g.stopping = false
	g.queueMu.Unlock()

	backoff := g.pollRetryDelay
	if backoff <= 0 {
		backoff = time.Second
	}
	if backoff > 15*time.Second {
		backoff = 15 * time.Second
	}

	var runErr error
pollLoop:
	for {
		if err := ctx.Err(); err != nil {
			runErr = err
			break
		}

		updates, err := g.client.GetUpdates(ctx, GetUpdatesRequest{
			Offset:         g.offset.Load(),
			Timeout:        g.pollTimeoutSec,
			AllowedUpdates: []string{"message", "callback_query"},
		})
		if err != nil {
			if ctx.Err() != nil {
				runErr = ctx.Err()
				break
			}
			// 409 Conflict means another poller owns this bot token; fail fast so supervisor can act.
			if IsConflict409(err) {
				runErr = fmt.Errorf("%w: %v", ErrConflict409, err)
				break
			}
			g.client.CloseIdleConnections()
			if retry, ok := RetryAfterDuration(err); ok {
				if waitErr := sleepWithContext(ctx, retry); waitErr != nil {
					runErr = waitErr
					break
				}
				continue
			}
			log.Printf("telegram getUpdates error: %v (retry in %s)", err, backoff)
			if waitErr := sleepWithContext(ctx, backoff); waitErr != nil {
				runErr = waitErr
				break pollLoop
			}
			backoff *= 2
			if backoff > 15*time.Second {
				backoff = 15 * time.Second
			}
			continue
		}
		backoff = g.pollRetryDelay
		if backoff <= 0 {
			backoff = time.Second
		}

		var maxSeen int64
		curOffset := g.offset.Load()
		for _, upd := range updates {
			if upd.UpdateID >= curOffset && upd.UpdateID+1 > maxSeen {
				maxSeen = upd.UpdateID + 1
			}
			tracked := g.offsets.add(upd.UpdateID)
			hasCQ := upd.CallbackQuery != nil
			hasMsg := upd.Message != nil
			if !hasCQ && !hasMsg {
				if tracked {
					g.markUpdatesDone(upd.UpdateID)
				}
				continue
			}

			var remaining atomic.Int32
			if hasCQ {
				remaining.Add(1)
			}
			if hasMsg {
				remaining.Add(1)
			}
			doneOne := func() {
				if tracked && remaining.Add(-1) == 0 {
					g.markUpdatesDone(upd.UpdateID)
				}
			}

			if hasCQ {
				cq := upd.CallbackQuery
				started := g.goWait(func() {
					defer doneOne()
					g.handleCallbackQuery(ctx, cq)
				})
				if !started {
					doneOne()
				}
			}
			if hasMsg {
				if !hasCQ && tracked {
					g.enqueueMessageWithIDs(ctx, upd.Message, []int64{upd.UpdateID})
				} else {
					g.enqueueMessageWithIDs(ctx, upd.Message, nil)
					if hasCQ {
						doneOne()
					}
				}
			}
		}
		// Advance only the in-memory poll cursor so the next getUpdates does not re-fetch
		// in-flight updates. Persistent offsetStore is updated strictly after processing completes.
		if maxSeen > curOffset {
			g.offset.Store(maxSeen)
		}
	}

	g.stopMediaGroups(ctx)

	done := make(chan struct{})
	go func() {
		g.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
	}
	return runErr
}

func (g *Gateway) markUpdatesDone(ids ...int64) {
	if len(ids) == 0 || g.offsets == nil {
		return
	}
	var advanced bool
	var safe int64
	for _, id := range ids {
		next, adv := g.offsets.markDone(id)
		if adv {
			advanced = true
			if next > safe {
				safe = next
			}
		}
	}
	if !advanced || g.offsetStore == nil {
		return
	}
	g.persistMu.Lock()
	defer g.persistMu.Unlock()
	g.offsets.mu.Lock()
	latest := g.offsets.committed
	g.offsets.mu.Unlock()
	if latest > safe {
		safe = latest
	}
	if err := g.offsetStore.SetKV(offsetKVKey, strconv.FormatInt(safe, 10)); err != nil {
		log.Printf("telegram offsetStore.SetKV(%s=%d) error: %v", offsetKVKey, safe, err)
	}
}

func (g *Gateway) goWait(fn func()) bool {
	g.queueMu.Lock()
	if g.stopping {
		g.queueMu.Unlock()
		return false
	}
	g.wg.Add(1)
	g.queueMu.Unlock()
	go func() {
		defer g.wg.Done()
		fn()
	}()
	return true
}

func isFastStopMessage(msg *Message) bool {
	if msg == nil {
		return false
	}
	text := strings.TrimSpace(msg.Text)
	if text == "" {
		text = strings.TrimSpace(msg.Caption)
	}
	cmd, ok := ParseCommand(text)
	return ok && cmd.Name == "stop"
}

func isFastControlMessage(msg *Message) bool {
	if msg == nil {
		return false
	}
	text := strings.TrimSpace(msg.Text)
	if text == "" {
		text = strings.TrimSpace(msg.Caption)
	}
	cmd, ok := ParseCommand(text)
	if !ok {
		return false
	}
	switch cmd.Name {
	case "stop", "agents", "status", "menu", "help", "doctor", "usage",
		"reasoning", "thinking", "model", "sessions", "project", "rules",
		"skills", "memory", "cron", "mode", "calibrate":
		return true
	case "omp", "agy", "agi", "claude", "codex", "gemini":
		return strings.TrimSpace(cmd.Args) == "" && !msg.HasMedia() && !msg.HasExplicitReply()
	default:
		return false
	}
}

func (g *Gateway) enqueueMessage(ctx context.Context, msg *Message) {
	g.enqueueMessageWithIDs(ctx, msg, nil)
}

func (g *Gateway) enqueueMessageWithIDs(ctx context.Context, msg *Message, updateIDs []int64) {
	if msg == nil || msg.From == nil || msg.From.IsBot || msg.SenderChat != nil ||
		(len(msg.ForwardOrigin) > 0 && string(msg.ForwardOrigin) != "null") || msg.ForwardDate > 0 {
		if len(updateIDs) > 0 {
			g.markUpdatesDone(updateIDs...)
		}
		return
	}
	// Pre-auth guard: reject unauthorized non-/start messages before buffering media or spawning topic workers.
	// Unauthorized /start bypasses mediaGroups and topicQueues so unauthenticated callers can never starve owner quotas.
	if g.admission != nil && !g.admission.IsAuthorized(msg.From.ID) {
		txt := strings.TrimSpace(msg.Text)
		if txt == "" {
			txt = strings.TrimSpace(msg.Caption)
		}
		cmd, isCmd := ParseCommand(txt)
		if !isCmd || cmd.Name != "start" {
			if len(updateIDs) > 0 {
				g.markUpdatesDone(updateIDs...)
			}
			return
		}
		// Bounded concurrency + 3s per-user cooldown on pre-auth /start to prevent goroutine/429 flood.
		g.queueMu.Lock()
		if g.preAuthSem == nil {
			g.preAuthSem = make(chan struct{}, 4)
		}
		if g.preAuthSeen == nil {
			g.preAuthSeen = make(map[int64]time.Time)
		}
		now := time.Now()
		if len(g.preAuthSeen) > 256 {
			for uid, ts := range g.preAuthSeen {
				if now.Sub(ts) > 10*time.Second {
					delete(g.preAuthSeen, uid)
				}
			}
		}
		if last, ok := g.preAuthSeen[msg.From.ID]; ok && now.Sub(last) < 3*time.Second {
			g.queueMu.Unlock()
			if len(updateIDs) > 0 {
				g.markUpdatesDone(updateIDs...)
			}
			return
		}
		g.preAuthSeen[msg.From.ID] = now
		sem := g.preAuthSem
		g.queueMu.Unlock()

		select {
		case sem <- struct{}{}:
			g.goWait(func() {
				defer func() { <-sem }()
				defer g.markUpdatesDone(updateIDs...)
				g.handleMessage(ctx, msg)
			})
		default:
			if len(updateIDs) > 0 {
				g.markUpdatesDone(updateIDs...)
			}
		}
		return
	}
	g.queueMu.Lock()
	stopping := g.stopping
	g.queueMu.Unlock()
	if stopping {
		return
	}

	// Fast control and bare engine-switch commands bypass per-topic queue so they respond immediately.
	if isFastControlMessage(msg) {
		g.goWait(func() {
			defer g.markUpdatesDone(updateIDs...)
			g.handleMessage(ctx, msg)
		})
		return
	}

	key := TopicKeyFromMessage(msg)
	if msg.MediaGroupID != "" && msg.HasMedia() {
		g.bufferMediaGroupWithIDs(ctx, key, msg, updateIDs)
		return
	}
	g.pushToTopicQueueWithIDs(ctx, key, msg, updateIDs)
}

func (g *Gateway) bufferMediaGroup(ctx context.Context, key TopicKey, msg *Message) {
	g.bufferMediaGroupWithIDs(ctx, key, msg, nil)
}

func (g *Gateway) bufferMediaGroupWithIDs(ctx context.Context, key TopicKey, msg *Message, updateIDs []int64) {
	mgKey := fmt.Sprintf("%s:%s", key.String(), msg.MediaGroupID)
	g.queueMu.Lock()
	if g.stopping {
		g.queueMu.Unlock()
		return
	}

	entry, ok := g.mediaGroups[mgKey]
	if !ok {
		if len(g.mediaGroups) >= 64 {
			g.queueMu.Unlock()
			if len(updateIDs) > 0 {
				g.markUpdatesDone(updateIDs...)
			}
			return
		}
		entry = &mediaGroupEntry{
			key:       mgKey,
			topicKey:  key,
			firstSeen: time.Now(),
		}
		g.mediaGroups[mgKey] = entry
	}
	if len(entry.msgs) < 32 {
		entry.msgs = append(entry.msgs, msg)
	}
	if len(updateIDs) > 0 {
		entry.updateIDs = append(entry.updateIDs, updateIDs...)
	}
	if entry.timer != nil {
		entry.timer.Stop()
	}

	delay := g.coalesceDelay
	elapsed := time.Since(entry.firstSeen)
	if elapsed >= g.coalesceMax {
		delete(g.mediaGroups, mgKey)
		merged := mergeMediaGroup(entry.msgs)
		ids := entry.updateIDs
		g.queueMu.Unlock()
		g.pushToTopicQueueWithIDs(ctx, key, merged, ids)
		return
	}
	if elapsed+delay > g.coalesceMax {
		delay = g.coalesceMax - elapsed
	}
	entry.timer = time.AfterFunc(delay, func() {
		g.flushMediaGroup(ctx, mgKey)
	})
	g.queueMu.Unlock()
}

func (g *Gateway) flushMediaGroup(ctx context.Context, mgKey string) {
	g.queueMu.Lock()
	if g.stopping {
		g.queueMu.Unlock()
		return
	}
	entry, ok := g.mediaGroups[mgKey]
	if ok {
		delete(g.mediaGroups, mgKey)
		if entry.timer != nil {
			entry.timer.Stop()
		}
	}
	g.queueMu.Unlock()
	if !ok || len(entry.msgs) == 0 {
		return
	}
	g.pushToTopicQueueWithIDs(ctx, entry.topicKey, mergeMediaGroup(entry.msgs), entry.updateIDs)
}

func (g *Gateway) stopMediaGroups(ctx context.Context) {
	type pendingFlush struct {
		key       TopicKey
		msg       *Message
		updateIDs []int64
	}
	var toFlush []pendingFlush

	g.queueMu.Lock()
	g.stopping = true
	for k, e := range g.mediaGroups {
		if e.timer != nil {
			e.timer.Stop()
		}
		if len(e.msgs) > 0 {
			toFlush = append(toFlush, pendingFlush{
				key:       e.topicKey,
				msg:       mergeMediaGroup(e.msgs),
				updateIDs: e.updateIDs,
			})
		}
		delete(g.mediaGroups, k)
	}
	// Wake up idle topic workers so wg.Wait() returns promptly on shutdown.
	for _, q := range g.topicQueues {
		q.close()
	}
	g.queueMu.Unlock()

	if len(toFlush) == 0 {
		return
	}

	flushCtx := ctx
	var cancel context.CancelFunc
	if flushCtx == nil || flushCtx.Err() != nil {
		flushCtx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
	}

	for _, pf := range toFlush {
		g.handleMessage(flushCtx, pf.msg)
		g.markUpdatesDone(pf.updateIDs...)
	}
}

func mergeMediaGroup(msgs []*Message) *Message {
	if len(msgs) == 1 {
		return msgs[0]
	}
	base := *msgs[0]
	var media []InboundMedia
	var extraIDs []int64
	for i, m := range msgs {
		if im := ExtractInboundMedia(m); im != nil {
			media = append(media, *im)
		}
		if i > 0 {
			extraIDs = append(extraIDs, m.MessageID)
		}
		if base.Caption == "" && m.Caption != "" {
			base.Caption = m.Caption
		}
		if base.Text == "" && m.Text != "" {
			base.Text = m.Text
		}
		if base.ReplyToMessage == nil && m.ReplyToMessage != nil {
			base.ReplyToMessage = m.ReplyToMessage
		}
		if base.ForumTopicCreated == nil && m.ForumTopicCreated != nil {
			base.ForumTopicCreated = m.ForumTopicCreated
		}
		if base.ForumTopicEdited == nil && m.ForumTopicEdited != nil {
			base.ForumTopicEdited = m.ForumTopicEdited
		}
	}
	base.ExtraMedia = media
	base.ExtraMessageIDs = extraIDs
	return &base
}

func (g *Gateway) pushToTopicQueue(ctx context.Context, key TopicKey, msg *Message) {
	g.pushToTopicQueueWithIDs(ctx, key, msg, nil)
}

func (g *Gateway) pushToTopicQueueWithIDs(ctx context.Context, key TopicKey, msg *Message, updateIDs []int64) {
	g.queueMu.Lock()
	if g.stopping {
		g.queueMu.Unlock()
		return
	}
	q, ok := g.topicQueues[key]
	if !ok {
		q = newTopicQueue()
		g.topicQueues[key] = q
		g.wg.Add(1)
		go g.runTopicWorker(ctx, key, q)
	}
	dropped := q.push(queuedItem{msg: msg, updateIDs: updateIDs})
	g.queueMu.Unlock()

	if len(dropped) > 0 {
		g.markUpdatesDone(dropped...)
	}
}

func (g *Gateway) runTopicWorker(ctx context.Context, key TopicKey, tq *topicQueue) {
	defer g.wg.Done()
	idleTimeout := g.topicIdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = DefaultTopicIdleTimeout
	}
	timer := time.NewTimer(idleTimeout)
	defer timer.Stop()

	resetTimer := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(idleTimeout)
	}

	for {
		item, has := tq.pop()
		if has {
			if ctx.Err() != nil {
				return
			}
			g.handleMessage(ctx, item.msg)
			g.markUpdatesDone(item.updateIDs...)
			resetTimer()
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-tq.done:
			return
		case <-tq.signal:
			resetTimer()
		case <-timer.C:
			g.queueMu.Lock()
			if tq.isEmpty() {
				if cur, ok := g.topicQueues[key]; ok && cur == tq {
					delete(g.topicQueues, key)
				}
				g.queueMu.Unlock()
				return
			}
			g.queueMu.Unlock()
			resetTimer()
		}
	}
}

// ProcessUpdate handles a single Telegram Update (message or callback_query).
func (g *Gateway) ProcessUpdate(ctx context.Context, upd Update) {
	if upd.CallbackQuery != nil {
		g.handleCallbackQuery(ctx, upd.CallbackQuery)
		return
	}
	if upd.Message != nil {
		g.handleMessage(ctx, upd.Message)
	}
}

func (g *Gateway) handleMessage(ctx context.Context, msg *Message) {
	if msg == nil || msg.From == nil {
		return
	}
	// Owner-only parity: reject bots, channel/sender_chat impersonators, and forwarded messages.
	if msg.From.IsBot || msg.SenderChat != nil {
		return
	}
	if (len(msg.ForwardOrigin) > 0 && string(msg.ForwardOrigin) != "null") || msg.ForwardDate > 0 {
		return
	}

	userID := msg.From.ID
	chatID := msg.Chat.ID
	key := TopicKeyFromMessage(msg)

	text := strings.TrimSpace(msg.Text)
	if text == "" {
		text = strings.TrimSpace(msg.Caption)
	}
	cmd, isCmd := ParseCommand(text)

	// /start <code> pairing flow works before authorization.
	if isCmd && cmd.Name == "start" {
		if g.admission.IsAuthorized(userID) {
			_, _ = g.sendTextWithFallback(ctx, key, "TeleSense is ready.", nil)
			return
		}
		if cmd.Args != "" {
			if err := g.admission.TryPair(userID, cmd.Args); err != nil {
				if g.pairingHandler != nil {
					_ = g.pairingHandler.OnRejected(ctx, userID, chatID, err)
				}
				_, _ = g.sendTextWithFallback(ctx, key, "Pairing failed: invalid or expired code.", nil)
				return
			}
			if g.pairingHandler != nil {
				_ = g.pairingHandler.OnPaired(ctx, userID, chatID)
			}
			_, _ = g.sendTextWithFallback(ctx, key, "Paired successfully. TeleSense is locked to your account.", nil)
			return
		}
		if g.pairingHandler != nil {
			_ = g.pairingHandler.OnRejected(ctx, userID, chatID, ErrUnauthorizedUser)
		}
		_, _ = g.sendTextWithFallback(ctx, key, "Unauthorized. Send /start <6-digit-code> to pair.", nil)
		return
	}

	// Single-owner allowlist check for all other messages.
	if !g.admission.IsAuthorized(userID) {
		if g.pairingHandler != nil {
			_ = g.pairingHandler.OnRejected(ctx, userID, chatID, ErrUnauthorizedUser)
		}
		_, _ = g.sendTextWithFallback(ctx, key, "Unauthorized.", nil)
		return
	}

	// Track forum supergroups so SendChatAction targets the General topic (thread_id=1)
	// instead of rendering "typing..." on the outer group header.
	if g.client != nil && (msg.Chat.IsForum || msg.IsTopicMessage) {
		g.client.MarkForumChat(msg.Chat.ID, true)
	}

	// Forum topic creation/rename events.
	if title := msg.TopicTitle(); title != "" && g.extendedHandler != nil {
		g.extendedHandler.OnForumTopicEvent(ctx, key, title)
		if text == "" && !msg.HasMedia() {
			return
		}
	}

	// H5 fix: a bare slash command paired with media or an explicit reply is treated as a prompt,
	// except built-in control and engine switching commands.
	routeBareCmdAsPrompt := isCmd && cmd.Args == "" && (msg.HasMedia() || msg.HasExplicitReply()) && !isBareControlCommand(cmd.Name)

	if isCmd && !routeBareCmdAsPrompt {
		resp, err := g.commands.Dispatch(ctx, key, userID, cmd)
		if err != nil {
			_, _ = g.sendTextWithFallback(ctx, key, fmt.Sprintf("Command failed: %v", err), nil)
			return
		}
		if resp.Handled {
			if resp.Text != "" {
				var sendErr error
				if resp.RawHTML {
					_, sendErr = g.sendRawHTMLWithFallback(ctx, key, resp.Text, resp.ReplyMarkup)
				} else {
					sendErr = g.SendReply(ctx, key, resp.Text, resp.ReplyMarkup)
				}
				if sendErr != nil {
					log.Printf("telegram command SendReply error (chat=%d thread=%d cmd=%s): %s", key.ChatID, key.ThreadID, cmd.Name, g.redactError(sendErr))
				}
			}
			return
		}
	}

	if g.router == nil {
		return
	}

	turnCtx, release, acquired := g.busy.TryAcquire(ctx, key)
	if !acquired {
		_, _ = g.sendRawHTMLWithFallback(ctx, key, "⏳ <b>Turn aktif sedang berjalan</b>.\n<i>Tunggu sampai selesai, atau kirim <code>/stop</code> untuk menghentikan · cek <code>/busy</code>.</i>", nil)
		return
	}
	defer release()

	media := ExtractInboundMedia(msg)
	reply, err := g.router.HandleMessage(turnCtx, key, msg, media)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			// M1 fix: suppress "Turn stopped." when the daemon baseCtx itself is shutting down.
			if ctx.Err() != nil {
				return
			}
			_, _ = g.sendTextWithFallback(ctx, key, "Turn stopped.", nil)
			return
		}
		_, _ = g.sendTextWithFallback(ctx, key, fmt.Sprintf("Error: %v", err), nil)
		return
	}
	if strings.TrimSpace(reply) != "" {
		if err := g.SendReply(ctx, key, reply, nil); err != nil {
			log.Printf("telegram reply SendReply error (chat=%d thread=%d): %s", key.ChatID, key.ThreadID, g.redactError(err))
		}
	}
}

func (g *Gateway) clearCallbackMarkup(ctx context.Context, cq *CallbackQuery, suffix string) {
	if g.client == nil || cq == nil || cq.Message == nil || cq.Message.MessageID == 0 {
		return
	}
	msg := cq.Message
	if msg.HasMedia() || (strings.TrimSpace(msg.Text) == "" && strings.TrimSpace(msg.Caption) != "") {
		if suffix != "" {
			caption := msg.Caption
			if strings.TrimSpace(caption) != "" {
				caption = caption + "\n\n" + suffix
			} else {
				caption = suffix
			}
			_, err := g.client.EditMessageCaption(ctx, msg.Chat.ID, msg.MessageID, caption, "", EmptyInlineMarkup())
			if err != nil {
				_, _ = g.client.EditMessageReplyMarkup(ctx, msg.Chat.ID, msg.MessageID, EmptyInlineMarkup())
			}
			return
		}
		_, _ = g.client.EditMessageReplyMarkup(ctx, msg.Chat.ID, msg.MessageID, EmptyInlineMarkup())
		return
	}
	text := msg.Text
	if suffix != "" {
		if strings.TrimSpace(text) != "" {
			text = text + "\n\n" + suffix
		} else {
			text = suffix
		}
	}
	if strings.TrimSpace(text) == "" {
		text = suffix
	}
	_, _ = g.client.EditMessageRaw(ctx, msg.Chat.ID, msg.MessageID, text, "", EmptyInlineMarkup())
}

func isBareControlCommand(name string) bool {
	switch name {
	case "stop", "reset", "new", "status", "doctor", "menu", "help",
		"model", "usage", "sessions", "project", "cd", "workspace",
		"reasoning", "thinking", "calibrate", "memory", "skills", "skill",
		"rules", "rule", "cron", "mode", "busy", "omp", "agy", "agi", "claude", "codex", "gemini":
		return true
	default:
		return false
	}
}

func callbackMatchesOwner(cq *CallbackQuery, chatID, ownerUserID, callerUserID int64) bool {
	if cq == nil {
		return false
	}
	if cq.Message != nil && chatID != 0 && cq.Message.Chat.ID != chatID {
		return false
	}
	if ownerUserID != 0 && ownerUserID != callerUserID {
		return false
	}
	return true
}

func (g *Gateway) handleCallbackQuery(ctx context.Context, cq *CallbackQuery) {
	if cq == nil {
		return
	}
	userID := cq.From.ID
	if !g.admission.IsAuthorized(userID) {
		_ = g.client.AnswerCallbackQuery(ctx, AnswerCallbackQueryRequest{
			CallbackQueryID: cq.ID,
			Text:            "Unauthorized.",
			ShowAlert:       true,
		})
		return
	}

	// 1. Exec approval callbacks: ea:{once|session|deny|detail}:{id}
	if choice, id, ok := DecodeApprovalCallback(cq.Data); ok {
		if existing, found := g.approvals.Get(id); found && !callbackMatchesOwner(cq, existing.ChatID, existing.UserID, userID) {
			_ = g.client.AnswerCallbackQuery(ctx, AnswerCallbackQueryRequest{
				CallbackQueryID: cq.ID,
				Text:            "Unauthorized for this approval.",
				ShowAlert:       true,
			})
			return
		}
		pending, err := g.approvals.Resolve(id, choice)
		if err != nil {
			msg := "Approval expired or unavailable."
			if errors.Is(err, ErrApprovalDecided) {
				msg = "Already decided."
			} else if errors.Is(err, ErrApprovalExpired) {
				msg = "Approval expired (denied)."
			}
			_ = g.client.AnswerCallbackQuery(ctx, AnswerCallbackQueryRequest{
				CallbackQueryID: cq.ID,
				Text:            msg,
				ShowAlert:       true,
			})
			return
		}
		if choice == ApprovalDetail {
			detailText := pending.Detail
			if detailText == "" {
				detailText = pending.Summary
			}
			_ = g.client.AnswerCallbackQuery(ctx, AnswerCallbackQueryRequest{
				CallbackQueryID: cq.ID,
				Text:            "Showing details.",
			})
			_ = g.SendReply(ctx, NewTopicKey(pending.ChatID, pending.ThreadID), detailText, nil)
			return
		}
		g.clearCallbackMarkup(ctx, cq, fmt.Sprintf("Decision: %s", choice))
		_ = g.client.AnswerCallbackQuery(ctx, AnswerCallbackQueryRequest{
			CallbackQueryID: cq.ID,
			Text:            fmt.Sprintf("Recorded: %s", choice),
		})
		if g.approvalHandler != nil {
			_ = g.approvalHandler.OnApprovalDecision(ctx, pending, choice)
		}
		return
	}

	// 2. Slash confirmation callbacks: sc:{confirm|cancel}:{id}
	if choice, id, ok := DecodeSlashConfirmCallback(cq.Data); ok {
		if existing, found := g.confirms.Get(id); found && !callbackMatchesOwner(cq, existing.ChatID, existing.UserID, userID) {
			_ = g.client.AnswerCallbackQuery(ctx, AnswerCallbackQueryRequest{
				CallbackQueryID: cq.ID,
				Text:            "Unauthorized for this confirmation.",
				ShowAlert:       true,
			})
			return
		}
		pending, err := g.confirms.Consume(id)
		if err != nil {
			_ = g.client.AnswerCallbackQuery(ctx, AnswerCallbackQueryRequest{
				CallbackQueryID: cq.ID,
				Text:            "Confirmation expired or already used.",
				ShowAlert:       true,
			})
			return
		}
		key := NewTopicKey(pending.ChatID, pending.ThreadID)
		if choice == SlashConfirmNo {
			g.clearCallbackMarkup(ctx, cq, fmt.Sprintf("/%s cancelled.", pending.Command))
			_ = g.client.AnswerCallbackQuery(ctx, AnswerCallbackQueryRequest{
				CallbackQueryID: cq.ID,
				Text:            "Cancelled.",
			})
			_, _ = g.sendTextWithFallback(ctx, key, fmt.Sprintf("/%s cancelled.", pending.Command), nil)
			return
		}
		g.clearCallbackMarkup(ctx, cq, fmt.Sprintf("/%s confirmed.", pending.Command))
		_ = g.client.AnswerCallbackQuery(ctx, AnswerCallbackQueryRequest{
			CallbackQueryID: cq.ID,
			Text:            "Confirmed.",
		})
		if pending.Command == "reset" && g.commandHandler != nil {
			reply, err := g.commandHandler.HandleReset(ctx, key)
			if err != nil {
				_, _ = g.sendTextWithFallback(ctx, key, fmt.Sprintf("Reset failed: %v", err), nil)
				return
			}
			if reply == "" {
				reply = "Session reset."
			}
			_, _ = g.sendTextWithFallback(ctx, key, reply, nil)
		}
		return
	}

	// 3. Clarify callbacks: cl:{id}:{idx}
	if id, idx, ok := DecodeClarifyCallback(cq.Data); ok {
		if existing, found := g.clarifies.Get(id); found && !callbackMatchesOwner(cq, existing.ChatID, existing.UserID, userID) {
			_ = g.client.AnswerCallbackQuery(ctx, AnswerCallbackQueryRequest{
				CallbackQueryID: cq.ID,
				Text:            "Unauthorized for this prompt.",
				ShowAlert:       true,
			})
			return
		}
		pending, opt, err := g.clarifies.Resolve(id, idx)
		if err != nil {
			_ = g.client.AnswerCallbackQuery(ctx, AnswerCallbackQueryRequest{
				CallbackQueryID: cq.ID,
				Text:            "Prompt expired or already answered.",
				ShowAlert:       true,
			})
			return
		}
		g.clearCallbackMarkup(ctx, cq, fmt.Sprintf("Selected: %s", opt))
		_ = g.client.AnswerCallbackQuery(ctx, AnswerCallbackQueryRequest{
			CallbackQueryID: cq.ID,
			Text:            fmt.Sprintf("Selected: %s", opt),
		})
		if g.approvalHandler != nil {
			_ = g.approvalHandler.OnClarifyChoice(ctx, pending, idx, opt)
		}
		return
	}

	// 4. Optional UI/control callbacks: ui:* / ts:*
	if (strings.HasPrefix(cq.Data, "ui:") || strings.HasPrefix(cq.Data, "ts:")) && g.uiCBHandler != nil {
		handled, err := g.uiCBHandler.HandleUICallback(ctx, cq)
		if err != nil {
			_ = g.client.AnswerCallbackQuery(ctx, AnswerCallbackQueryRequest{
				CallbackQueryID: cq.ID,
				Text:            fmt.Sprintf("Error: %v", err),
				ShowAlert:       true,
			})
			return
		}
		if handled {
			return
		}
	}

	_ = g.client.AnswerCallbackQuery(ctx, AnswerCallbackQueryRequest{
		CallbackQueryID: cq.ID,
		Text:            "Unknown action.",
	})
}

func (g *Gateway) redactError(err error) string {
	if err == nil {
		return ""
	}
	if g.client != nil {
		return g.client.scrubString(err.Error())
	}
	out := reClientBotToken.ReplaceAllString(err.Error(), "/bot[REDACTED_TOKEN]")
	return reClientBotTokenEnc.ReplaceAllString(out, "/bot[REDACTED_TOKEN]")
}

// SendReply scrubs <think> blocks, splits by UTF-16 4096 limits, and uploads reply-<id>.md
// when the output exceeds MaxSplitMessages (8).
func (g *Gateway) SendReply(ctx context.Context, key TopicKey, text string, markup *InlineKeyboardMarkup) error {
	cleaned := ScrubThink(text)
	if cleaned == "" {
		return nil
	}

	split := SplitMessage(cleaned, MaxMessageUTF16Len)
	if split.UseFileAttachment {
		shortID := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
		filename := BuildReplyMarkdownFilename(shortID)
		_, err := g.client.SendDocument(ctx, SendDocumentRequest{
			ChatID:          key.ChatID,
			MessageThreadID: key.ThreadID,
			Filename:        filename,
			Content:         []byte(cleaned),
			Caption:         fmt.Sprintf("Reply attached (%d UTF-16 units).", split.TotalUTF16Len),
		})
		if err != nil {
			if IsDeadTopicError(err) {
				g.MarkTopicDead(key)
				return err
			}
			errSummary := g.redactError(err)
			if r := []rune(errSummary); len(r) > 200 {
				errSummary = string(r[:200]) + "…"
			}
			header := fmt.Sprintf("[Reply attachment %s failed: %s]\n\n", filename, errSummary)
			footer := "\n\n[...truncated]"
			budget := MaxMessageUTF16Len - UTF16Len(header) - UTF16Len(footer)
			if budget < 0 {
				budget = 0
			}
			fallback := header + TruncateUTF16(cleaned, budget) + footer
			if _, fbErr := g.sendTextWithFallback(ctx, key, fallback, markup); fbErr != nil {
				return fmt.Errorf("send document %s: %w (fallback text failed: %v)", filename, err, fbErr)
			}
			return err
		}
		return nil
	}

	for i, chunk := range split.Chunks {
		var kb *InlineKeyboardMarkup
		if i == len(split.Chunks)-1 {
			kb = markup
		}
		if _, err := g.sendTextWithFallback(ctx, key, chunk, kb); err != nil {
			return err
		}
	}
	return nil
}

// SendApprovalPrompt registers a PendingApproval (220s TTL) and sends its inline keyboard.
func (g *Gateway) SendApprovalPrompt(ctx context.Context, key TopicKey, summary, detail string) (*PendingApproval, error) {
	pending := g.approvals.Register(key.ChatID, key.ThreadID, summary, detail)
	kb, err := BuildApprovalKeyboard(pending.ID)
	if err != nil {
		return nil, err
	}
	msg, err := g.sendTextWithFallback(ctx, key, summary, kb)
	if err != nil {
		return nil, err
	}
	pending.MessageID = msg.MessageID
	return pending, nil
}

func (g *Gateway) sendRawHTMLWithFallback(ctx context.Context, key TopicKey, htmlText string, markup *InlineKeyboardMarkup) (*Message, error) {
	msg, err := g.client.SendMessage(ctx, SendMessageRequest{
		ChatID:          key.ChatID,
		MessageThreadID: key.ThreadID,
		Text:            htmlText,
		ParseMode:       ParseModeHTML,
		ReplyMarkup:     markup,
	})
	if err != nil {
		if IsDeadTopicError(err) {
			g.MarkTopicDead(key)
			return nil, err
		}
		if IsParseEntityError(err) {
			msg, err = g.client.SendMessage(ctx, SendMessageRequest{
				ChatID:          key.ChatID,
				MessageThreadID: key.ThreadID,
				Text:            StripHTMLToPlain(htmlText),
				ReplyMarkup:     markup,
			})
			if err != nil {
				return nil, err
			}
			return msg, nil
		}
		return nil, err
	}
	return msg, nil
}

func (g *Gateway) sendTextWithFallback(ctx context.Context, key TopicKey, text string, markup *InlineKeyboardMarkup) (*Message, error) {
	chunks := splitOversizedHTMLChunks([]string{text})
	var lastMsg *Message
	for i, chunk := range chunks {
		var kb *InlineKeyboardMarkup
		if i == len(chunks)-1 {
			kb = markup
		}
		htmlText := MarkdownToTelegramHTML(chunk)
		msg, err := g.client.SendMessage(ctx, SendMessageRequest{
			ChatID:          key.ChatID,
			MessageThreadID: key.ThreadID,
			Text:            htmlText,
			ParseMode:       ParseModeHTML,
			ReplyMarkup:     kb,
		})
		if err != nil {
			if IsDeadTopicError(err) {
				g.MarkTopicDead(key)
				return nil, err
			}
			if IsParseEntityError(err) {
				// Graceful plain-text fallback on HTML/entity parse failure.
				msg, err = g.client.SendMessage(ctx, SendMessageRequest{
					ChatID:          key.ChatID,
					MessageThreadID: key.ThreadID,
					Text:            StripHTMLToPlain(htmlText),
					ReplyMarkup:     kb,
				})
				if err != nil {
					return nil, err
				}
				lastMsg = msg
				continue
			}
			return nil, err
		}
		lastMsg = msg
	}
	return lastMsg, nil
}
