package telegram

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SlashConfirmChoice represents a 2-step slash command confirmation decision.
type SlashConfirmChoice string

const (
	SlashConfirmYes SlashConfirmChoice = "confirm"
	SlashConfirmNo  SlashConfirmChoice = "cancel"
)

// EncodeSlashConfirmCallback encodes sc:{confirm|cancel}:{id} ensuring <= 64 bytes.
func EncodeSlashConfirmCallback(choice SlashConfirmChoice, id string) (string, error) {
	if choice != SlashConfirmYes && choice != SlashConfirmNo {
		return "", fmt.Errorf("telegram: invalid slash confirm choice %q", choice)
	}
	id = strings.TrimSpace(id)
	if id == "" || strings.Contains(id, ":") {
		return "", fmt.Errorf("telegram: invalid slash confirm id %q", id)
	}
	data := fmt.Sprintf("sc:%s:%s", choice, id)
	if len(data) > MaxCallbackDataBytes {
		return "", fmt.Errorf("telegram: slash confirm callback_data exceeds %d bytes (%d)", MaxCallbackDataBytes, len(data))
	}
	return data, nil
}

// DecodeSlashConfirmCallback parses sc:{confirm|cancel}:{id}.
func DecodeSlashConfirmCallback(data string) (SlashConfirmChoice, string, bool) {
	if len(data) > MaxCallbackDataBytes || !strings.HasPrefix(data, "sc:") {
		return "", "", false
	}
	parts := strings.SplitN(data, ":", 3)
	if len(parts) != 3 || parts[2] == "" {
		return "", "", false
	}
	choice := SlashConfirmChoice(parts[1])
	if choice != SlashConfirmYes && choice != SlashConfirmNo {
		return "", "", false
	}
	return choice, parts[2], true
}

// BuildSlashConfirmKeyboard builds a Confirm/Cancel inline keyboard for 2-step commands (e.g. /reset).
func BuildSlashConfirmKeyboard(id string) (*InlineKeyboardMarkup, error) {
	yesData, err := EncodeSlashConfirmCallback(SlashConfirmYes, id)
	if err != nil {
		return nil, err
	}
	noData, err := EncodeSlashConfirmCallback(SlashConfirmNo, id)
	if err != nil {
		return nil, err
	}
	return &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: "Confirm", CallbackData: yesData},
				{Text: "Cancel", CallbackData: noData},
			},
		},
	}, nil
}

// PendingSlashConfirm stores a 2-step slash command confirmation request.
type PendingSlashConfirm struct {
	ID        string
	Command   string
	ChatID    int64
	ThreadID  int64
	UserID    int64
	ExpiresAt time.Time
	decided   atomic.Int32
}

// Resolve atomically marks the confirmation as consumed.
func (p *PendingSlashConfirm) Resolve() bool {
	return p.decided.CompareAndSwap(0, 1)
}

// SlashConfirmRegistry manages pending 2-step slash command confirmations.
type SlashConfirmRegistry struct {
	mu      sync.Mutex
	ttl     time.Duration
	nowFn   func() time.Time
	entries map[string]*PendingSlashConfirm
}

// NewSlashConfirmRegistry creates a registry with the given TTL (defaults to 220s).
func NewSlashConfirmRegistry(ttl time.Duration) *SlashConfirmRegistry {
	if ttl <= 0 {
		ttl = DefaultApprovalTTL
	}
	return &SlashConfirmRegistry{
		ttl:     ttl,
		nowFn:   time.Now,
		entries: make(map[string]*PendingSlashConfirm),
	}
}

// WithClock overrides the clock for deterministic expiry tests.
func (r *SlashConfirmRegistry) WithClock(nowFn func() time.Time) *SlashConfirmRegistry {
	if nowFn != nil {
		r.mu.Lock()
		r.nowFn = nowFn
		r.mu.Unlock()
	}
	return r
}

// Register creates and stores a PendingSlashConfirm for command, lazily evicting expired/resolved entries.
func (r *SlashConfirmRegistry) Register(command string, chatID, threadID, userID int64) *PendingSlashConfirm {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.nowFn()
	r.cleanupLocked(now)
	id := shortRandomID(6)
	p := &PendingSlashConfirm{
		ID:        id,
		Command:   command,
		ChatID:    chatID,
		ThreadID:  threadID,
		UserID:    userID,
		ExpiresAt: now.Add(r.ttl),
	}
	r.entries[id] = p
	return p
}

// Get retrieves a pending slash confirmation by ID without consuming it.
func (r *SlashConfirmRegistry) Get(id string) (*PendingSlashConfirm, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.entries[id]
	return p, ok
}

// Consume validates and atomically consumes a pending slash confirmation.
func (r *SlashConfirmRegistry) Consume(id string) (*PendingSlashConfirm, error) {
	r.mu.Lock()
	p, ok := r.entries[id]
	now := r.nowFn()
	r.mu.Unlock()
	if !ok {
		return nil, ErrApprovalNotFound
	}
	if !now.Before(p.ExpiresAt) {
		return p, ErrApprovalExpired
	}
	if !p.Resolve() {
		return p, ErrApprovalDecided
	}
	return p, nil
}

// Cleanup removes expired and resolved slash confirmation entries.
func (r *SlashConfirmRegistry) Cleanup() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cleanupLocked(r.nowFn())
}

func (r *SlashConfirmRegistry) cleanupLocked(now time.Time) int {
	removed := 0
	for id, p := range r.entries {
		if !now.Before(p.ExpiresAt) || p.decided.Load() != 0 {
			delete(r.entries, id)
			removed++
		}
	}
	return removed
}
