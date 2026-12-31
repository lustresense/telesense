package telegram

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// EncodeClarifyCallback encodes cl:{id}:{idx} ensuring the result fits within 64 bytes.
func EncodeClarifyCallback(id string, idx int) (string, error) {
	id = strings.TrimSpace(id)
	if id == "" || strings.Contains(id, ":") {
		return "", fmt.Errorf("telegram: invalid clarify id %q", id)
	}
	if idx < 0 {
		return "", fmt.Errorf("telegram: invalid clarify index %d", idx)
	}
	data := fmt.Sprintf("cl:%s:%d", id, idx)
	if len(data) > MaxCallbackDataBytes {
		return "", fmt.Errorf("telegram: clarify callback_data exceeds %d bytes (%d)", MaxCallbackDataBytes, len(data))
	}
	return data, nil
}

// DecodeClarifyCallback parses cl:{id}:{idx}.
func DecodeClarifyCallback(data string) (string, int, bool) {
	if len(data) > MaxCallbackDataBytes || !strings.HasPrefix(data, "cl:") {
		return "", 0, false
	}
	parts := strings.SplitN(data, ":", 3)
	if len(parts) != 3 || parts[1] == "" {
		return "", 0, false
	}
	idx, err := strconv.Atoi(parts[2])
	if err != nil || idx < 0 {
		return "", 0, false
	}
	return parts[1], idx, true
}

// BuildClarifyKeyboard builds a vertical inline keyboard for clarification options.
func BuildClarifyKeyboard(id string, options []string) (*InlineKeyboardMarkup, error) {
	rows := make([][]InlineKeyboardButton, 0, len(options))
	for i, opt := range options {
		cb, err := EncodeClarifyCallback(id, i)
		if err != nil {
			return nil, err
		}
		rows = append(rows, []InlineKeyboardButton{
			{Text: opt, CallbackData: cb},
		})
	}
	return &InlineKeyboardMarkup{InlineKeyboard: rows}, nil
}

// PendingClarify tracks a clarification prompt awaiting option selection.
type PendingClarify struct {
	ID        string
	ChatID    int64
	ThreadID  int64
	UserID    int64
	Question  string
	Options   []string
	ExpiresAt time.Time
	decided   atomic.Int32
	chosenIdx atomic.Int64
}

// Resolve atomically selects option index idx.
func (p *PendingClarify) Resolve(idx int) (bool, error) {
	if idx < 0 || idx >= len(p.Options) {
		return false, errors.New("telegram: clarify index out of range")
	}
	if !p.decided.CompareAndSwap(0, 1) {
		return false, ErrApprovalDecided
	}
	p.chosenIdx.Store(int64(idx))
	return true, nil
}

// ClarifyRegistry manages pending clarification prompts.
type ClarifyRegistry struct {
	mu      sync.Mutex
	ttl     time.Duration
	nowFn   func() time.Time
	entries map[string]*PendingClarify
}

// NewClarifyRegistry constructs a ClarifyRegistry (defaults to 220s TTL).
func NewClarifyRegistry(ttl time.Duration) *ClarifyRegistry {
	if ttl <= 0 {
		ttl = DefaultApprovalTTL
	}
	return &ClarifyRegistry{
		ttl:     ttl,
		nowFn:   time.Now,
		entries: make(map[string]*PendingClarify),
	}
}

// WithClock overrides the clock for deterministic expiry tests.
func (r *ClarifyRegistry) WithClock(nowFn func() time.Time) *ClarifyRegistry {
	if nowFn != nil {
		r.mu.Lock()
		r.nowFn = nowFn
		r.mu.Unlock()
	}
	return r
}

// Register creates and stores a new PendingClarify, lazily evicting expired/resolved entries.
func (r *ClarifyRegistry) Register(chatID, threadID int64, question string, options []string) *PendingClarify {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.nowFn()
	r.cleanupLocked(now)
	id := shortRandomID(6)
	copied := append([]string(nil), options...)
	p := &PendingClarify{
		ID:        id,
		ChatID:    chatID,
		ThreadID:  threadID,
		Question:  question,
		Options:   copied,
		ExpiresAt: now.Add(r.ttl),
	}
	r.entries[id] = p
	return p
}

// Get retrieves a pending clarification by ID without resolving it.
func (r *ClarifyRegistry) Get(id string) (*PendingClarify, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.entries[id]
	return p, ok
}

// Resolve resolves a pending clarification by ID and option index.
func (r *ClarifyRegistry) Resolve(id string, idx int) (*PendingClarify, string, error) {
	r.mu.Lock()
	p, ok := r.entries[id]
	now := r.nowFn()
	r.mu.Unlock()
	if !ok {
		return nil, "", ErrApprovalNotFound
	}
	if !now.Before(p.ExpiresAt) {
		return p, "", ErrApprovalExpired
	}
	won, err := p.Resolve(idx)
	if err != nil {
		return p, "", err
	}
	if !won {
		return p, "", ErrApprovalDecided
	}
	return p, p.Options[idx], nil
}

// Cleanup removes expired and resolved clarification entries.
func (r *ClarifyRegistry) Cleanup() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cleanupLocked(r.nowFn())
}

func (r *ClarifyRegistry) cleanupLocked(now time.Time) int {
	removed := 0
	for id, p := range r.entries {
		if !now.Before(p.ExpiresAt) || p.decided.Load() != 0 {
			delete(r.entries, id)
			removed++
		}
	}
	return removed
}
