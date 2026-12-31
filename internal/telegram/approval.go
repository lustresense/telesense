package telegram

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// MaxCallbackDataBytes is Telegram's hard limit on callback_data length.
	MaxCallbackDataBytes = 64
	// DefaultApprovalTTL is the exact Hermes approval timeout (220s).
	DefaultApprovalTTL = 220 * time.Second
)

// ApprovalChoice identifies the user's inline button decision on an exec approval.
type ApprovalChoice string

const (
	ApprovalOnce    ApprovalChoice = "once"
	ApprovalSession ApprovalChoice = "session"
	ApprovalDeny    ApprovalChoice = "deny"
	ApprovalDetail  ApprovalChoice = "detail"
)

// EncodeApprovalCallback encodes ea:{choice}:{id} ensuring the result fits within 64 bytes.
func EncodeApprovalCallback(choice ApprovalChoice, id string) (string, error) {
	switch choice {
	case ApprovalOnce, ApprovalSession, ApprovalDeny, ApprovalDetail:
	default:
		return "", fmt.Errorf("telegram: invalid approval choice %q", choice)
	}
	id = strings.TrimSpace(id)
	if id == "" || strings.Contains(id, ":") {
		return "", fmt.Errorf("telegram: invalid approval id %q", id)
	}
	data := fmt.Sprintf("ea:%s:%s", choice, id)
	if len(data) > MaxCallbackDataBytes {
		return "", fmt.Errorf("telegram: callback_data exceeds %d bytes (%d)", MaxCallbackDataBytes, len(data))
	}
	return data, nil
}

// DecodeApprovalCallback parses ea:{choice}:{id}.
func DecodeApprovalCallback(data string) (ApprovalChoice, string, bool) {
	if len(data) > MaxCallbackDataBytes || !strings.HasPrefix(data, "ea:") {
		return "", "", false
	}
	parts := strings.SplitN(data, ":", 3)
	if len(parts) != 3 || parts[2] == "" {
		return "", "", false
	}
	choice := ApprovalChoice(parts[1])
	switch choice {
	case ApprovalOnce, ApprovalSession, ApprovalDeny, ApprovalDetail:
		return choice, parts[2], true
	default:
		return "", "", false
	}
}

// BuildApprovalKeyboard constructs the standard Hermes inline keyboard for an exec approval prompt.
func BuildApprovalKeyboard(id string) (*InlineKeyboardMarkup, error) {
	onceData, err := EncodeApprovalCallback(ApprovalOnce, id)
	if err != nil {
		return nil, err
	}
	sessionData, err := EncodeApprovalCallback(ApprovalSession, id)
	if err != nil {
		return nil, err
	}
	denyData, err := EncodeApprovalCallback(ApprovalDeny, id)
	if err != nil {
		return nil, err
	}
	detailData, err := EncodeApprovalCallback(ApprovalDetail, id)
	if err != nil {
		return nil, err
	}
	return &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: "Allow Once", CallbackData: onceData},
				{Text: "Allow Session", CallbackData: sessionData},
			},
			{
				{Text: "Deny", CallbackData: denyData},
				{Text: "Details", CallbackData: detailData},
			},
		},
	}, nil
}

// PendingApproval tracks a single approval request awaiting a user button click.
type PendingApproval struct {
	ID        string
	ChatID    int64
	ThreadID  int64
	UserID    int64
	MessageID int64
	Summary   string
	Detail    string
	CreatedAt time.Time
	ExpiresAt time.Time

	decided  atomic.Int32 // 0=pending, 1=decided/expired
	decision atomic.Value // stores ApprovalChoice
	done     chan ApprovalChoice
}

// IsExpired reports whether the approval has passed its deadline.
func (p *PendingApproval) IsExpired(now time.Time) bool {
	return !now.Before(p.ExpiresAt)
}

// Decision returns the finalized choice and true if decided.
func (p *PendingApproval) Decision() (ApprovalChoice, bool) {
	v := p.decision.Load()
	if v == nil {
		return "", false
	}
	return v.(ApprovalChoice), true
}

// Resolve atomically records a decision using CompareAndSwap.
// Returns (true, choice) only for the single winning call; subsequent calls return (false, existing).
func (p *PendingApproval) Resolve(choice ApprovalChoice) (bool, ApprovalChoice) {
	if !p.decided.CompareAndSwap(0, 1) {
		existing, _ := p.Decision()
		return false, existing
	}
	p.decision.Store(choice)
	select {
	case p.done <- choice:
	default:
	}
	close(p.done)
	return true, choice
}

// Wait blocks until a decision is made or the approval expires (fail-closed to ApprovalDeny).
func (p *PendingApproval) Wait() ApprovalChoice {
	if choice, ok := p.Decision(); ok {
		return choice
	}
	wait := time.Until(p.ExpiresAt)
	if wait <= 0 {
		p.Resolve(ApprovalDeny)
		choice, _ := p.Decision()
		return choice
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case c, ok := <-p.done:
		if ok && c != "" {
			return c
		}
		if d, has := p.Decision(); has {
			return d
		}
		return ApprovalDeny
	case <-timer.C:
		p.Resolve(ApprovalDeny)
		choice, _ := p.Decision()
		return choice
	}
}

// Errors returned by ApprovalRegistry.
var (
	ErrApprovalNotFound = errors.New("telegram: approval not found")
	ErrApprovalExpired  = errors.New("telegram: approval expired")
	ErrApprovalDecided  = errors.New("telegram: approval already decided")
)

// ApprovalRegistry stores pending approvals with atomic CompareAndSwap resolution and fail-closed TTL expiry.
type ApprovalRegistry struct {
	mu      sync.Mutex
	ttl     time.Duration
	nowFn   func() time.Time
	entries map[string]*PendingApproval
}

// NewApprovalRegistry constructs a registry with the given TTL (defaults to 220s).
func NewApprovalRegistry(ttl time.Duration) *ApprovalRegistry {
	if ttl <= 0 {
		ttl = DefaultApprovalTTL
	}
	return &ApprovalRegistry{
		ttl:     ttl,
		nowFn:   time.Now,
		entries: make(map[string]*PendingApproval),
	}
}

// WithClock overrides the clock for deterministic expiry tests.
func (r *ApprovalRegistry) WithClock(nowFn func() time.Time) *ApprovalRegistry {
	if nowFn != nil {
		r.mu.Lock()
		r.nowFn = nowFn
		r.mu.Unlock()
	}
	return r
}

// Register creates and stores a new PendingApproval with a compact random ID.
func (r *ApprovalRegistry) Register(chatID, threadID int64, summary, detail string) *PendingApproval {
	id := shortRandomID(8) // 16 hex chars -> "ea:session:<16>" = 27 bytes (well under 64)
	return r.RegisterWithID(id, chatID, threadID, summary, detail)
}

// RegisterWithID stores a new PendingApproval using a caller-supplied ID.
func (r *ApprovalRegistry) RegisterWithID(id string, chatID, threadID int64, summary, detail string) *PendingApproval {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.nowFn()
	r.cleanupLocked(now)
	p := &PendingApproval{
		ID:        id,
		ChatID:    chatID,
		ThreadID:  threadID,
		Summary:   summary,
		Detail:    detail,
		CreatedAt: now,
		ExpiresAt: now.Add(r.ttl),
		done:      make(chan ApprovalChoice, 1),
	}
	r.entries[id] = p
	return p
}

// Get retrieves a pending approval by ID without resolving it.
func (r *ApprovalRegistry) Get(id string) (*PendingApproval, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.entries[id]
	return p, ok
}

// Resolve atomically applies choice to the approval with the given ID.
// Expired entries fail closed to ApprovalDeny and return ErrApprovalExpired.
func (r *ApprovalRegistry) Resolve(id string, choice ApprovalChoice) (*PendingApproval, error) {
	r.mu.Lock()
	p, ok := r.entries[id]
	now := r.nowFn()
	r.mu.Unlock()

	if !ok {
		return nil, ErrApprovalNotFound
	}
	if p.IsExpired(now) {
		p.Resolve(ApprovalDeny)
		return p, ErrApprovalExpired
	}
	// Detail view does NOT consume the pending approval.
	if choice == ApprovalDetail {
		if _, decided := p.Decision(); decided {
			return p, ErrApprovalDecided
		}
		return p, nil
	}
	won, _ := p.Resolve(choice)
	if !won {
		return p, ErrApprovalDecided
	}
	return p, nil
}

// Cleanup removes expired and resolved entries after failing expired ones closed.
func (r *ApprovalRegistry) Cleanup() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cleanupLocked(r.nowFn())
}

func (r *ApprovalRegistry) cleanupLocked(now time.Time) int {
	removed := 0
	for id, p := range r.entries {
		_, decided := p.Decision()
		if p.IsExpired(now) {
			p.Resolve(ApprovalDeny)
			delete(r.entries, id)
			removed++
		} else if decided {
			delete(r.entries, id)
			removed++
		}
	}
	return removed
}

func shortRandomID(numBytes int) string {
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
