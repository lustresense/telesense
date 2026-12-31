package hub

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lustresense/telesense/internal/driver"
	"github.com/lustresense/telesense/internal/store"
)

const (
	// DefaultIdleReapAge is the idle duration after which a live child process is reaped.
	DefaultIdleReapAge = 30 * time.Minute
	// DefaultColdArchiveAge is the age after which an idle session is cold-archived and absorbed.
	DefaultColdArchiveAge = 7 * 24 * time.Hour
)

// TranscriptMessage represents a message harvested from a native harness session at absorb time.
type TranscriptMessage struct {
	Role    string
	Content string
}

// TranscriptLoader reads messages from a session's native storage during FinalizeAndAbsorb.
type TranscriptLoader func(ctx context.Context, sess *store.Session) ([]TranscriptMessage, error)

type liveEntry struct {
	handle     driver.SessionHandle
	binaryPath string
	lastActive time.Time
}

// SessionManager enforces the Zero-Duplication session lifecycle backed by store.DB.
type SessionManager struct {
	db       *store.DB
	registry *driver.Registry
	loader   TranscriptLoader
	nowFn    func() time.Time

	mu          sync.Mutex
	live        map[string]*liveEntry
	activeTurns map[string]int
	acquiring   map[string]int
	stopGen     map[string]uint64
}

// NewSessionManager creates a SessionManager wired to db and registry.
func NewSessionManager(db *store.DB, registry *driver.Registry, loader TranscriptLoader) *SessionManager {
	return &SessionManager{
		db:          db,
		registry:    registry,
		loader:      loader,
		nowFn:       func() time.Time { return time.Now().UTC() },
		live:        make(map[string]*liveEntry),
		activeTurns: make(map[string]int),
		acquiring:   make(map[string]int),
		stopGen:     make(map[string]uint64),
	}
}

// SetClock overrides the clock function (intended for deterministic tests).
func (m *SessionManager) SetClock(fn func() time.Time) {
	if fn != nil {
		m.nowFn = fn
	}
}

// TrackLive records an active session pointer (`status='live'`) in hub.db without
// copying any message history into SQLite.
func (m *SessionManager) TrackLive(ctx context.Context, sess *store.Session, handle driver.SessionHandle, binaryPath string) error {
	sess.Status = store.SessionStatusLive
	if existing, err := m.db.GetSession(ctx, sess.ID); err != nil {
		if err := m.db.CreateSession(ctx, sess); err != nil {
			return fmt.Errorf("create live session: %w", err)
		}
	} else {
		if existing.Status == store.SessionStatusAbsorbing || existing.Status == store.SessionStatusAbsorbed {
			return fmt.Errorf("cannot reactivate %s session %s", existing.Status, sess.ID)
		}
		if err := m.db.UpdateSessionStatus(ctx, sess.ID, store.SessionStatusLive); err != nil {
			return fmt.Errorf("update live session status: %w", err)
		}
	}

	m.mu.Lock()
	var oldHandle driver.SessionHandle
	if old, ok := m.live[sess.ID]; ok && old != nil && old.handle != handle {
		oldHandle = old.handle
	}
	m.live[sess.ID] = &liveEntry{
		handle:     handle,
		binaryPath: binaryPath,
		lastActive: m.nowFn(),
	}
	m.mu.Unlock()
	if oldHandle != nil {
		_ = oldHandle.Close()
	}
	return nil
}

// Touch updates the in-memory last-active timestamp for a live session.
func (m *SessionManager) Touch(sessionID string) {
	m.mu.Lock()
	if entry, ok := m.live[sessionID]; ok {
		entry.lastActive = m.nowFn()
	}
	m.mu.Unlock()
}

// BeginTurn marks a turn as in-flight for sessionID, preventing idle reaping.
func (m *SessionManager) BeginTurn(sessionID string) {
	m.mu.Lock()
	m.activeTurns[sessionID]++
	if entry, ok := m.live[sessionID]; ok {
		entry.lastActive = m.nowFn()
	}
	m.mu.Unlock()
}

// EndTurn marks an in-flight turn as completed for sessionID.
func (m *SessionManager) EndTurn(sessionID string) {
	m.mu.Lock()
	if m.activeTurns[sessionID] <= 1 {
		delete(m.activeTurns, sessionID)
	} else {
		m.activeTurns[sessionID]--
	}
	if entry, ok := m.live[sessionID]; ok {
		entry.lastActive = m.nowFn()
	}
	m.mu.Unlock()
}

// BeginAcquiring marks sessionID as currently being acquired/started, preventing idle reaping.
func (m *SessionManager) BeginAcquiring(sessionID string) {
	m.mu.Lock()
	m.acquiring[sessionID]++
	m.mu.Unlock()
}

// EndAcquiring releases an acquisition guard for sessionID.
func (m *SessionManager) EndAcquiring(sessionID string) {
	m.mu.Lock()
	if m.acquiring[sessionID] <= 1 {
		delete(m.acquiring, sessionID)
	} else {
		m.acquiring[sessionID]--
	}
	m.mu.Unlock()
}

// BumpStopGen increments and returns the stop generation counter for key.
func (m *SessionManager) BumpStopGen(key string) uint64 {
	m.mu.Lock()
	m.stopGen[key]++
	g := m.stopGen[key]
	m.mu.Unlock()
	return g
}

// StopGen returns the current stop generation counter for key.
func (m *SessionManager) StopGen(key string) uint64 {
	m.mu.Lock()
	g := m.stopGen[key]
	m.mu.Unlock()
	return g
}

// HasAnyActiveTurn reports whether any session currently has an in-flight turn.
func (m *SessionManager) HasAnyActiveTurn() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, n := range m.activeTurns {
		if n > 0 {
			return true
		}
	}
	return false
}

// LiveSessionInfo describes a currently running child agent process.
type LiveSessionInfo struct {
	ID      string
	Engine  string
	Working bool
	IdleSec int64
}

// ListLiveSessions returns a snapshot of all live child agent processes.
func (m *SessionManager) ListLiveSessions() []LiveSessionInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowFn()
	out := make([]LiveSessionInfo, 0, len(m.live))
	for id, entry := range m.live {
		eng := strings.TrimSuffix(filepath.Base(entry.binaryPath), filepath.Ext(entry.binaryPath))
		if eng == "" || eng == "." {
			eng = "agent"
		}
		idle := int64(now.Sub(entry.lastActive).Seconds())
		if idle < 0 {
			idle = 0
		}
		out = append(out, LiveSessionInfo{
			ID:      id,
			Engine:  eng,
			Working: m.activeTurns[id] > 0 || m.acquiring[id] > 0,
			IdleSec: idle,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Working != out[j].Working {
			return out[i].Working
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// ReapIdle stops child processes idle on or before cutoff and marks them `idle_reaped`.
// It NEVER reaps a session with an active turn or ongoing acquisition,
// NEVER absorbs messages, and NEVER deletes native files or junctions.
func (m *SessionManager) ReapIdle(ctx context.Context, cutoff time.Time) ([]string, error) {
	m.mu.Lock()
	var toReap []struct {
		id     string
		handle driver.SessionHandle
	}
	for id, entry := range m.live {
		if m.activeTurns[id] > 0 || m.acquiring[id] > 0 {
			continue
		}
		if !entry.lastActive.After(cutoff) {
			toReap = append(toReap, struct {
				id     string
				handle driver.SessionHandle
			}{id: id, handle: entry.handle})
			delete(m.live, id)
		}
	}
	m.mu.Unlock()

	var reaped []string
	var firstErr error
	for _, item := range toReap {
		if item.handle != nil {
			_ = item.handle.Cancel()
			_ = item.handle.Close()
		}
		m.mu.Lock()
		_, liveAgain := m.live[item.id]
		busy := m.activeTurns[item.id] > 0 || m.acquiring[item.id] > 0
		m.mu.Unlock()
		if liveAgain || busy {
			continue
		}
		if err := m.db.UpdateSessionStatus(ctx, item.id, store.SessionStatusIdleReaped); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		reaped = append(reaped, item.id)
	}
	return reaped, firstErr
}

// FinalizeAndAbsorb executes the durable absorb sequence:
// 1. Stop & wait for the child handle (if live).
// 2. Mark session `absorbing`.
// 3. Load transcript (if loader configured) and insert into SQLite in an atomic tx.
// 4. Run CheckpointAndSync (`synchronous=FULL` + `wal_checkpoint(TRUNCATE)`).
// 5. Mark session `absorbed`.
// 6. Trigger driver Cleanup + driver.RemoveJunctionOrSymlink.
func (m *SessionManager) FinalizeAndAbsorb(ctx context.Context, sessionID string) error {
	sess, err := m.db.GetSession(ctx, sessionID)
	if err != nil {
		return fmt.Errorf("get session %s: %w", sessionID, err)
	}
	if sess.Status == store.SessionStatusAbsorbed {
		return nil
	}

	m.mu.Lock()
	entry, wasLive := m.live[sessionID]
	if wasLive {
		delete(m.live, sessionID)
	}
	m.mu.Unlock()

	// 1. Stop & wait child process.
	binaryPath := ""
	if wasLive {
		binaryPath = entry.binaryPath
		if entry.handle != nil {
			_ = entry.handle.Cancel()
			_ = entry.handle.Wait(ctx)
			_ = entry.handle.Close()
		}
	}

	// 2. Mark absorbing.
	if err := m.db.UpdateSessionStatus(ctx, sessionID, store.SessionStatusAbsorbing); err != nil {
		return fmt.Errorf("mark absorbing: %w", err)
	}

	// 3. Harvest transcript & commit atomically.
	var msgs []TranscriptMessage
	if m.loader != nil {
		loaded, err := m.loader(ctx, sess)
		if err != nil {
			return fmt.Errorf("load transcript: %w", err)
		}
		msgs = loaded
	}

	if err := m.commitAbsorbTx(ctx, sessionID, msgs); err != nil {
		return fmt.Errorf("commit absorb tx: %w", err)
	}

	// 4. Durable WAL checkpoint + quick_check.
	if err := m.db.CheckpointAndSync(ctx); err != nil {
		return fmt.Errorf("checkpoint and sync: %w", err)
	}

	// 5. Mark absorbed.
	if err := m.db.UpdateSessionStatus(ctx, sessionID, store.SessionStatusAbsorbed); err != nil {
		return fmt.Errorf("mark absorbed: %w", err)
	}

	// 6. Trigger driver Cleanup + safe junction/symlink removal (never RemoveAll).
	if m.registry != nil {
		if drv, ok := m.registry.Get(sess.Engine); ok && drv.Capabilities().SupportsCleanup {
			cleanupID := sessionID
			if nativeID, hasNative, err := m.db.GetMeta(ctx, "session_native_id:"+sessionID); err == nil && hasNative && strings.TrimSpace(nativeID) != "" {
				cleanupID = strings.TrimSpace(nativeID)
			}
			if err := drv.Cleanup(ctx, binaryPath, cleanupID); err != nil {
				return fmt.Errorf("driver cleanup %s: %w", sess.Engine, err)
			}
			_, _ = m.db.SQL().ExecContext(ctx, `DELETE FROM kv_meta WHERE key = ?`, "session_native_id:"+sessionID)
		}
	}
	if sess.JunctionPath != "" {
		if err := driver.RemoveJunctionOrSymlink(sess.JunctionPath); err != nil {
			return fmt.Errorf("remove junction %s: %w", sess.JunctionPath, err)
		}
	}
	return nil
}

func (m *SessionManager) commitAbsorbTx(ctx context.Context, sessionID string, msgs []TranscriptMessage) error {
	// If no transcript messages were harvested (e.g. loader == nil), preserve
	// existing SQLite messages recorded during the live session instead of wiping them.
	if len(msgs) == 0 {
		return nil
	}
	tx, err := m.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM messages WHERE session_id = ?`, sessionID); err != nil {
		return err
	}
	now := m.nowFn().Format(time.RFC3339Nano)
	for i, msg := range msgs {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO messages(session_id, seq, role, content, created_at) VALUES(?, ?, ?, ?, ?)`,
			sessionID, i+1, msg.Role, msg.Content, now,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RecoverOnBoot sweeps any sessions left stuck in `absorbing` after a crash
// and finishes their absorb/cleanup idempotently.
func (m *SessionManager) RecoverOnBoot(ctx context.Context) ([]string, error) {
	rows, err := m.db.SQL().QueryContext(ctx,
		`SELECT id FROM sessions WHERE status = ? ORDER BY updated_at ASC`,
		store.SessionStatusAbsorbing,
	)
	if err != nil {
		return nil, fmt.Errorf("query stuck absorbing sessions: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	var recovered []string
	var firstErr error
	for _, id := range ids {
		if err := m.FinalizeAndAbsorb(ctx, id); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		recovered = append(recovered, id)
	}
	return recovered, firstErr
}
