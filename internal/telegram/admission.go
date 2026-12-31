package telegram

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultPairingCodeTTL is how long a generated 6-digit pairing code remains valid.
	DefaultPairingCodeTTL = 10 * time.Minute
	// DefaultMaxPairingAttempts caps brute-force pairing guesses before invalidating the code.
	DefaultMaxPairingAttempts = 5
)

// Admission errors.
var (
	ErrUnauthorizedUser   = errors.New("telegram: unauthorized user")
	ErrPairingCodeInvalid = errors.New("telegram: invalid pairing code")
	ErrPairingCodeExpired = errors.New("telegram: pairing code expired")
	ErrAlreadyPaired      = errors.New("telegram: owner already paired")
)

// Admission manages single-owner allowlisting and the 6-digit /start <code> pairing flow.
type Admission struct {
	mu            sync.Mutex
	ownerID       int64
	allowlist     map[int64]bool
	pairingCode   string
	pairingExpiry time.Time
	attempts      int
	maxAttempts   int
	codeTTL       time.Duration
	nowFn         func() time.Time
}

// NewAdmission constructs an Admission controller.
// If initialOwnerID > 0, that user is immediately paired as the owner.
func NewAdmission(initialOwnerID int64) *Admission {
	a := &Admission{
		ownerID:     initialOwnerID,
		allowlist:   make(map[int64]bool),
		maxAttempts: DefaultMaxPairingAttempts,
		codeTTL:     DefaultPairingCodeTTL,
		nowFn:       time.Now,
	}
	if initialOwnerID > 0 {
		a.allowlist[initialOwnerID] = true
	}
	return a
}

// GeneratePairingCode creates a cryptographically random 6-digit pairing code.
func (a *Admission) GeneratePairingCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", fmt.Errorf("telegram: generate pairing code: %w", err)
	}
	code := fmt.Sprintf("%06d", n.Int64())
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pairingCode = code
	a.pairingExpiry = a.nowFn().Add(a.codeTTL)
	a.attempts = 0
	return code, nil
}

// SetPairingCode sets an explicit 6-digit pairing code (useful for tests and CLI bootstrap).
func (a *Admission) SetPairingCode(code string, ttl time.Duration) {
	if ttl <= 0 {
		ttl = a.codeTTL
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pairingCode = strings.TrimSpace(code)
	a.pairingExpiry = a.nowFn().Add(ttl)
	a.attempts = 0
}

// OwnerID returns the paired owner's Telegram user ID (0 if unpaired).
func (a *Admission) OwnerID() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ownerID
}

// IsAuthorized reports whether userID is the paired owner or explicitly allowlisted.
func (a *Admission) IsAuthorized(userID int64) bool {
	if userID <= 0 {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ownerID > 0 && userID == a.ownerID {
		return true
	}
	return a.allowlist[userID]
}

// TryPair attempts to pair userID using the supplied 6-digit code.
// Uses constant-time comparison and enforces single-owner semantics.
func (a *Admission) TryPair(userID int64, code string) error {
	if userID <= 0 {
		return ErrUnauthorizedUser
	}
	code = strings.TrimSpace(code)

	a.mu.Lock()
	defer a.mu.Unlock()

	if a.ownerID > 0 {
		if a.ownerID == userID {
			return nil
		}
		return ErrAlreadyPaired
	}
	if a.pairingCode == "" {
		return ErrPairingCodeInvalid
	}
	if !a.nowFn().Before(a.pairingExpiry) {
		a.pairingCode = ""
		return ErrPairingCodeExpired
	}
	if subtle.ConstantTimeCompare([]byte(code), []byte(a.pairingCode)) != 1 {
		a.attempts++
		if a.attempts >= a.maxAttempts {
			a.pairingCode = ""
		}
		return ErrPairingCodeInvalid
	}

	a.ownerID = userID
	a.allowlist[userID] = true
	a.pairingCode = ""
	a.attempts = 0
	return nil
}

// ResetOwner clears the paired owner and allowlist (used on confirmed /reset if desired).
func (a *Admission) ResetOwner() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ownerID = 0
	a.allowlist = make(map[int64]bool)
}
