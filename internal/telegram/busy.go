package telegram

import (
	"context"
	"sync"
)

// BusyTracker tracks an active turn per TopicKey so concurrent turns are serialized
// and /stop can cancel the currently running turn cleanly.
type BusyTracker struct {
	mu     sync.Mutex
	active map[TopicKey]context.CancelFunc
}

// NewBusyTracker constructs a BusyTracker.
func NewBusyTracker() *BusyTracker {
	return &BusyTracker{
		active: make(map[TopicKey]context.CancelFunc),
	}
}

// TryAcquire attempts to mark key as busy.
// Returns (turnCtx, release, true) on success, or (nil, nil, false) if the topic is already busy.
func (b *BusyTracker) TryAcquire(parent context.Context, key TopicKey) (context.Context, func(), bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, exists := b.active[key]; exists {
		return nil, nil, false
	}
	ctx, cancel := context.WithCancel(parent)
	b.active[key] = cancel

	var once sync.Once
	release := func() {
		once.Do(func() {
			cancel()
			b.mu.Lock()
			delete(b.active, key)
			b.mu.Unlock()
		})
	}
	return ctx, release, true
}

// IsBusy reports whether key currently has an active turn.
func (b *BusyTracker) IsBusy(key TopicKey) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, exists := b.active[key]
	return exists
}

// Cancel triggers cancellation of the active turn on key (for /stop).
// Returns true if an active turn was found and cancelled.
func (b *BusyTracker) Cancel(key TopicKey) bool {
	b.mu.Lock()
	cancel, exists := b.active[key]
	b.mu.Unlock()
	if !exists {
		return false
	}
	cancel()
	return true
}

// CancelAll cancels all active turns across all topics.
func (b *BusyTracker) CancelAll() int {
	b.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(b.active))
	for _, fn := range b.active {
		cancels = append(cancels, fn)
	}
	b.mu.Unlock()
	for _, fn := range cancels {
		fn()
	}
	return len(cancels)
}
