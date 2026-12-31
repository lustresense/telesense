package telegram

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Exact Hermes draft/action rate limiter parameters.
const (
	DraftShortWindow       = 5 * time.Second
	DraftShortWindowLimit  = 20
	DraftLongWindow        = 30 * time.Second
	DraftLongWindowLimit   = 40
	DraftMinChatSpacing    = 1 * time.Second
	DraftMaxInlineRetrySec = 5
	DraftMaxInlineRetry    = DraftMaxInlineRetrySec * time.Second
)

// RateBudget enforces Hermes sliding-window draft/action rate limits per peer
// and 1.0s minimum spacing per chat.
type RateBudget struct {
	mu           sync.Mutex
	nowFn        func() time.Time
	sleepFn      func(ctx context.Context, d time.Duration) error
	shortWindow  time.Duration
	shortLimit   int
	longWindow   time.Duration
	longLimit    int
	chatSpacing  time.Duration
	maxInline    time.Duration
	peerCalls    map[string][]time.Time
	lastChatCall map[int64]time.Time
}

// RateBudgetOption customizes a RateBudget (primarily for deterministic tests).
type RateBudgetOption func(*RateBudget)

// WithBudgetClock overrides the clock and sleeper used by RateBudget.
func WithBudgetClock(nowFn func() time.Time, sleepFn func(ctx context.Context, d time.Duration) error) RateBudgetOption {
	return func(b *RateBudget) {
		if nowFn != nil {
			b.nowFn = nowFn
		}
		if sleepFn != nil {
			b.sleepFn = sleepFn
		}
	}
}

// NewRateBudget constructs a RateBudget with exact Hermes defaults:
// 20 calls / 5s, 40 calls / 30s per peer, 1.0s per-chat spacing, RetryAfter <= 5s inline wait.
func NewRateBudget(opts ...RateBudgetOption) *RateBudget {
	b := &RateBudget{
		nowFn:        time.Now,
		sleepFn:      sleepWithContext,
		shortWindow:  DraftShortWindow,
		shortLimit:   DraftShortWindowLimit,
		longWindow:   DraftLongWindow,
		longLimit:    DraftLongWindowLimit,
		chatSpacing:  DraftMinChatSpacing,
		maxInline:    DraftMaxInlineRetry,
		peerCalls:    make(map[string][]time.Time),
		lastChatCall: make(map[int64]time.Time),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(b)
		}
	}
	return b
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Acquire checks and reserves a slot for a draft/action call to chatID / peerKey.
// If waiting is required and exceeds the inline cap, it returns a *FloodError.
func (b *RateBudget) Acquire(ctx context.Context, chatID int64, peerKey string) error {
	if peerKey == "" {
		peerKey = fmt.Sprintf("chat:%d", chatID)
	}

	for {
		wait, err := b.reserveOrWait(chatID, peerKey)
		if err != nil {
			return err
		}
		if wait <= 0 {
			return nil
		}
		if wait > b.maxInline {
			return &FloodError{
				PeerKey:    peerKey,
				RetryAfter: wait,
			}
		}
		if err := b.sleepFn(ctx, wait); err != nil {
			return err
		}
	}
}

// CheckOnly reports whether a call is currently allowed without sleeping or recording a hit.
// If throttled, it returns the required wait duration.
func (b *RateBudget) CheckOnly(chatID int64, peerKey string) time.Duration {
	if peerKey == "" {
		peerKey = fmt.Sprintf("chat:%d", chatID)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.nowFn()
	return b.requiredWaitLocked(now, chatID, peerKey)
}

func (b *RateBudget) reserveOrWait(chatID int64, peerKey string) (time.Duration, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.nowFn()
	wait := b.requiredWaitLocked(now, chatID, peerKey)
	if wait > 0 {
		return wait, nil
	}

	// Reserve slot.
	b.peerCalls[peerKey] = append(b.peerCalls[peerKey], now)
	b.lastChatCall[chatID] = now
	return 0, nil
}

func (b *RateBudget) requiredWaitLocked(now time.Time, chatID int64, peerKey string) time.Duration {
	// Prune peer history outside the long window.
	longCutoff := now.Add(-b.longWindow)
	calls := b.peerCalls[peerKey]
	keep := 0
	for _, ts := range calls {
		if ts.After(longCutoff) {
			calls[keep] = ts
			keep++
		}
	}
	calls = calls[:keep]
	b.peerCalls[peerKey] = calls

	var maxWait time.Duration

	// 1.0s minimum per-chat spacing.
	if last, ok := b.lastChatCall[chatID]; ok {
		elapsed := now.Sub(last)
		if elapsed < b.chatSpacing {
			if w := b.chatSpacing - elapsed; w > maxWait {
				maxWait = w
			}
		}
	}

	// Long window: 40 calls / 30s.
	if len(calls) >= b.longLimit {
		oldest := calls[len(calls)-b.longLimit]
		w := oldest.Add(b.longWindow).Sub(now)
		if w > maxWait {
			maxWait = w
		}
	}

	// Short window: 20 calls / 5s.
	shortCutoff := now.Add(-b.shortWindow)
	shortStart := -1
	shortCount := 0
	for i, ts := range calls {
		if ts.After(shortCutoff) {
			if shortStart == -1 {
				shortStart = i
			}
			shortCount++
		}
	}
	if shortCount >= b.shortLimit && shortStart >= 0 {
		oldestShort := calls[len(calls)-b.shortLimit]
		w := oldestShort.Add(b.shortWindow).Sub(now)
		if w > maxWait {
			maxWait = w
		}
	}

	return maxWait
}

// HandleRetryAfter waits inline when retryAfter <= 5s, otherwise returns a typed *FloodError.
func (b *RateBudget) HandleRetryAfter(ctx context.Context, peerKey, method string, retryAfter time.Duration, cause error) error {
	if retryAfter <= 0 {
		return cause
	}
	if retryAfter > b.maxInline {
		return &FloodError{
			PeerKey:    peerKey,
			RetryAfter: retryAfter,
			Method:     method,
			Cause:      cause,
		}
	}
	return b.sleepFn(ctx, retryAfter)
}
