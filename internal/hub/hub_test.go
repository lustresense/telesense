package hub

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lustresense/telesense/internal/driver"
	"github.com/lustresense/telesense/internal/store"
)

type fakeHandle struct {
	id        string
	cancelled bool
	waited    bool
	closed    bool
}

func (f *fakeHandle) SessionID() string { return f.id }
func (f *fakeHandle) SendPrompt(_ context.Context, _ string) error {
	return nil
}
func (f *fakeHandle) RespondUI(_ context.Context, _ string, _ map[string]any) error {
	return nil
}
func (f *fakeHandle) Wait(_ context.Context) error { f.waited = true; return nil }
func (f *fakeHandle) Cancel() error                { f.cancelled = true; return nil }
func (f *fakeHandle) Close() error                 { f.closed = true; return nil }

type fakeDriver struct {
	name      string
	cleanedID string
}

func (d *fakeDriver) Name() string { return d.name }
func (d *fakeDriver) Capabilities() driver.Capabilities {
	return driver.Capabilities{Name: d.name, SupportsCleanup: true}
}
func (d *fakeDriver) Start(_ context.Context, _ driver.SpawnRequest, _ driver.AbsorbSink) (driver.SessionHandle, error) {
	return nil, nil
}
func (d *fakeDriver) RunTurn(_ context.Context, _ driver.SpawnRequest, _ driver.AbsorbSink) (*driver.TurnEvent, error) {
	return nil, nil
}
func (d *fakeDriver) Cleanup(_ context.Context, _ string, sessionID string) error {
	d.cleanedID = sessionID
	return nil
}
func (d *fakeDriver) ParseLine(_ []byte) ([]driver.TurnEvent, error) { return nil, nil }

func openTestDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestSessionManager_LifecycleAndZeroDuplication(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	reg := driver.NewRegistry()
	fd := &fakeDriver{name: "claude"}
	if err := reg.Register(fd); err != nil {
		t.Fatal(err)
	}

	targetDir := t.TempDir()
	linkPath := filepath.Join(t.TempDir(), "sess-link")
	if err := driver.CreateJunctionOrSymlink(linkPath, targetDir); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	mgr := NewSessionManager(db, reg, func(_ context.Context, _ *store.Session) ([]TranscriptMessage, error) {
		return []TranscriptMessage{
			{Role: "user", Content: "hello"},
			{Role: "assistant", Content: "world"},
		}, nil
	})
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	mgr.SetClock(func() time.Time { return now })

	handle := &fakeHandle{id: "s1"}
	sess := &store.Session{
		ID:           "s1",
		Engine:       "claude",
		Project:      "demo",
		JunctionPath: linkPath,
	}
	if err := mgr.TrackLive(ctx, sess, handle, "/bin/claude"); err != nil {
		t.Fatal(err)
	}

	// Zero duplication while live: no messages in SQLite yet.
	msgs, err := db.ListMessages(ctx, "s1")
	if err != nil || len(msgs) != 0 {
		t.Fatalf("expected 0 messages while live, got %d (err=%v)", len(msgs), err)
	}

	// Idle reap stops PID only, marks idle_reaped, NO absorb, NO delete.
	now = now.Add(2 * time.Hour)
	reaped, err := mgr.ReapIdle(ctx, now.Add(-DefaultIdleReapAge))
	if err != nil || len(reaped) != 1 || reaped[0] != "s1" {
		t.Fatalf("unexpected reap result: %v, err=%v", reaped, err)
	}
	if !handle.cancelled || !handle.closed {
		t.Fatalf("expected handle cancelled and closed on reap")
	}
	got, _ := db.GetSession(ctx, "s1")
	if got.Status != store.SessionStatusIdleReaped {
		t.Fatalf("expected idle_reaped, got %s", got.Status)
	}
	msgs, _ = db.ListMessages(ctx, "s1")
	if len(msgs) != 0 {
		t.Fatalf("expected 0 messages after idle reap, got %d", len(msgs))
	}
	if _, err := os.Lstat(linkPath); err != nil {
		t.Fatalf("expected symlink to remain after idle reap: %v", err)
	}

	// FinalizeAndAbsorb commits messages, checkpoints, calls Cleanup, removes symlink.
	if err := mgr.FinalizeAndAbsorb(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	got, _ = db.GetSession(ctx, "s1")
	if got.Status != store.SessionStatusAbsorbed {
		t.Fatalf("expected absorbed, got %s", got.Status)
	}
	msgs, _ = db.ListMessages(ctx, "s1")
	if len(msgs) != 2 {
		t.Fatalf("expected 2 absorbed messages, got %d", len(msgs))
	}
	if fd.cleanedID != "s1" {
		t.Fatalf("expected driver cleanup for s1, got %q", fd.cleanedID)
	}
	if _, err := os.Lstat(linkPath); !os.IsNotExist(err) {
		t.Fatalf("expected symlink removed after absorb, err=%v", err)
	}
}

func TestSessionManager_RecoverOnBoot(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	sess := &store.Session{
		ID:      "stuck-1",
		Engine:  "codex",
		Project: "demo",
		Status:  store.SessionStatusAbsorbing,
	}
	if err := db.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	mgr := NewSessionManager(db, nil, func(_ context.Context, _ *store.Session) ([]TranscriptMessage, error) {
		return []TranscriptMessage{{Role: "user", Content: "recovered"}}, nil
	})
	recovered, err := mgr.RecoverOnBoot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 1 || recovered[0] != "stuck-1" {
		t.Fatalf("expected [stuck-1], got %v", recovered)
	}
	got, _ := db.GetSession(ctx, "stuck-1")
	if got.Status != store.SessionStatusAbsorbed {
		t.Fatalf("expected absorbed after recovery, got %s", got.Status)
	}
}

func TestWorkerManager_StatesTokensAndGate(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	if err := db.CreateSession(ctx, &store.Session{ID: "parent-s", Engine: "claude", Project: "demo"}); err != nil {
		t.Fatal(err)
	}

	wmDefault := NewWorkerManager(db, 0)
	if wmDefault.MaxWorkers() != 4 {
		t.Fatalf("expected default 4, got %d", wmDefault.MaxWorkers())
	}
	if NewWorkerManager(db, 1).MaxWorkers() != 2 {
		t.Fatalf("expected clamp min 2")
	}
	if NewWorkerManager(db, 99).MaxWorkers() != 8 {
		t.Fatalf("expected clamp max 8")
	}

	del, err := wmDefault.Plan(ctx, "parent-s", "fix bug", "codex", "{}")
	if err != nil {
		t.Fatal(err)
	}

	// Token issue & validate.
	tok, env, err := wmDefault.IssueToken(del.ID, "parent-s")
	if err != nil {
		t.Fatal(err)
	}
	if len(env) != 2 {
		t.Fatalf("expected 2 worker env vars, got %v", env)
	}
	if _, ok := wmDefault.ValidateWorkerToken(tok.Token); !ok {
		t.Fatalf("expected valid worker token")
	}
	wmDefault.RevokeToken(tok.Token)
	if _, ok := wmDefault.ValidateWorkerToken(tok.Token); ok {
		t.Fatalf("expected revoked token to be invalid")
	}

	// Gate rejects Finalize while PLANNED.
	if err := wmDefault.Finalize(ctx, del.ID, "done"); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("expected ErrNotVerified, got %v", err)
	}

	// Proper 6-state progression: PLANNED -> DELEGATED -> RETURNED -> VERIFIED -> ACCEPTED.
	for _, step := range []string{
		store.DelegationDelegated,
		store.DelegationReturned,
		store.DelegationVerified,
	} {
		if err := wmDefault.Transition(ctx, del.ID, step, "ok"); err != nil {
			t.Fatalf("transition to %s failed: %v", step, err)
		}
	}
	if err := wmDefault.Finalize(ctx, del.ID, "accepted"); err != nil {
		t.Fatalf("finalize failed: %v", err)
	}
	final, err := wmDefault.GetDelegation(ctx, del.ID)
	if err != nil || final.State != store.DelegationAccepted {
		t.Fatalf("expected ACCEPTED, got %+v (err=%v)", final, err)
	}
}

func TestSessionManager_ActiveTurnAndAcquiringGuardReap(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	mgr := NewSessionManager(db, nil, nil)
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	mgr.SetClock(func() time.Time { return now })

	h1 := &fakeHandle{id: "turn-s"}
	h2 := &fakeHandle{id: "acq-s"}
	h3 := &fakeHandle{id: "idle-s"}
	for _, item := range []struct {
		id string
		h  *fakeHandle
	}{
		{"turn-s", h1},
		{"acq-s", h2},
		{"idle-s", h3},
	} {
		if err := mgr.TrackLive(ctx, &store.Session{ID: item.id, Engine: "claude", Project: "demo"}, item.h, ""); err != nil {
			t.Fatal(err)
		}
	}

	if mgr.HasAnyActiveTurn() {
		t.Fatalf("expected no active turns initially")
	}
	mgr.BeginTurn("turn-s")
	if !mgr.HasAnyActiveTurn() {
		t.Fatalf("expected HasAnyActiveTurn true after BeginTurn")
	}
	mgr.BeginAcquiring("acq-s")

	// Advance clock well past idle reap age.
	now = now.Add(3 * time.Hour)
	reaped, err := mgr.ReapIdle(ctx, now.Add(-DefaultIdleReapAge))
	if err != nil {
		t.Fatal(err)
	}
	if len(reaped) != 1 || reaped[0] != "idle-s" {
		t.Fatalf("expected only idle-s reaped, got %v", reaped)
	}
	if h1.cancelled || h2.cancelled {
		t.Fatalf("active turn or acquiring session must never be reaped")
	}
	if !h3.cancelled {
		t.Fatalf("expected idle-s to be cancelled")
	}

	// Releasing guards allows reaping on next cutoff.
	mgr.EndTurn("turn-s")
	if mgr.HasAnyActiveTurn() {
		t.Fatalf("expected HasAnyActiveTurn false after EndTurn")
	}
	mgr.EndAcquiring("acq-s")
	// Extra End calls must be safe and not underflow.
	mgr.EndTurn("turn-s")
	mgr.EndAcquiring("acq-s")

	now = now.Add(3 * time.Hour)
	reaped, err = mgr.ReapIdle(ctx, now.Add(-DefaultIdleReapAge))
	if err != nil {
		t.Fatal(err)
	}
	if len(reaped) != 2 {
		t.Fatalf("expected both remaining sessions reaped after guard release, got %v", reaped)
	}
}

func TestSessionManager_StopGenAndRace(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	mgr := NewSessionManager(db, nil, nil)

	if g := mgr.StopGen("topic-1"); g != 0 {
		t.Fatalf("expected initial stopGen 0, got %d", g)
	}
	if g := mgr.BumpStopGen("topic-1"); g != 1 {
		t.Fatalf("expected bumped stopGen 1, got %d", g)
	}
	if g := mgr.StopGen("topic-1"); g != 1 {
		t.Fatalf("expected stopGen 1, got %d", g)
	}

	h := &fakeHandle{id: "race-s"}
	if err := mgr.TrackLive(ctx, &store.Session{ID: "race-s", Engine: "agy", Project: "demo"}, h, ""); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				mgr.BeginTurn("race-s")
				_ = mgr.HasAnyActiveTurn()
				mgr.EndTurn("race-s")
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				mgr.BeginAcquiring("race-s")
				mgr.Touch("race-s")
				mgr.EndAcquiring("race-s")
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				_ = mgr.BumpStopGen("topic-1")
				_ = mgr.StopGen("topic-1")
				_, _ = mgr.ReapIdle(ctx, time.Now().UTC().Add(-time.Hour))
			}
		}()
	}
	wg.Wait()
	if mgr.HasAnyActiveTurn() {
		t.Fatalf("expected no leaked active turns")
	}
}

type hookHandle struct {
	id       string
	onCancel func()
	onClose  func()
	closed   bool
}

func (h *hookHandle) SessionID() string                            { return h.id }
func (h *hookHandle) SendPrompt(_ context.Context, _ string) error { return nil }
func (h *hookHandle) RespondUI(_ context.Context, _ string, _ map[string]any) error {
	return nil
}
func (h *hookHandle) Wait(_ context.Context) error { return nil }
func (h *hookHandle) Cancel() error {
	if h.onCancel != nil {
		h.onCancel()
	}
	return nil
}
func (h *hookHandle) Close() error {
	h.closed = true
	if h.onClose != nil {
		h.onClose()
	}
	return nil
}

func TestSessionManager_TrackLiveClosesReplacedHandle(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	mgr := NewSessionManager(db, nil, nil)

	var lockAcquiredDuringClose bool
	h1 := &hookHandle{
		id: "s-rep",
		onClose: func() {
			// Must not deadlock: m.mu must NOT be held when closing old handle.
			mgr.Touch("s-rep")
			lockAcquiredDuringClose = true
		},
	}
	h2 := &hookHandle{id: "s-rep"}
	sess := &store.Session{ID: "s-rep", Engine: "claude", Project: "demo"}
	if err := mgr.TrackLive(ctx, sess, h1, ""); err != nil {
		t.Fatal(err)
	}
	if err := mgr.TrackLive(ctx, sess, h2, ""); err != nil {
		t.Fatal(err)
	}
	if !h1.closed {
		t.Fatalf("expected replaced handle h1 to be closed")
	}
	if !lockAcquiredDuringClose {
		t.Fatalf("expected onClose callback to acquire m.mu without deadlock")
	}
	if h2.closed {
		t.Fatalf("expected active handle h2 to remain open")
	}
}

func TestSessionManager_ReapIdleSkipsRetrackedSession(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	mgr := NewSessionManager(db, nil, nil)
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	mgr.SetClock(func() time.Time { return now })

	sess := &store.Session{ID: "s-retrack", Engine: "claude", Project: "demo"}
	h2 := &fakeHandle{id: "s-retrack"}
	h1 := &hookHandle{
		id: "s-retrack",
		onCancel: func() {
			// Simulate concurrent TrackLive completing before ReapIdle updates SQLite.
			_ = mgr.TrackLive(ctx, &store.Session{ID: "s-retrack", Engine: "claude", Project: "demo"}, h2, "")
		},
	}
	if err := mgr.TrackLive(ctx, sess, h1, ""); err != nil {
		t.Fatal(err)
	}

	now = now.Add(2 * time.Hour)
	reaped, err := mgr.ReapIdle(ctx, now.Add(-DefaultIdleReapAge))
	if err != nil {
		t.Fatal(err)
	}
	if len(reaped) != 0 {
		t.Fatalf("expected re-tracked session not to be reported reaped, got %v", reaped)
	}
	got, err := db.GetSession(ctx, "s-retrack")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.SessionStatusLive {
		t.Fatalf("expected session status to remain live, got %s", got.Status)
	}
}

func TestWorkerManager_SEC09_AllowlistAndDepthGuard(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	if err := db.CreateSession(ctx, &store.Session{ID: "parent-sec09", Engine: "claude", Project: "demo"}); err != nil {
		t.Fatal(err)
	}
	wm := NewWorkerManager(db, 4)

	// Reject empty and unknown worker engines.
	for _, bad := range []string{"", "   ", "bash", "sh", "unknown"} {
		if _, err := wm.Plan(ctx, "parent-sec09", "task", bad, "{}"); !errors.Is(err, ErrInvalidWorkerEngine) {
			t.Fatalf("expected ErrInvalidWorkerEngine for %q, got %v", bad, err)
		}
	}

	// Accept all 5 allowlisted engines.
	for _, good := range []string{"claude", "codex", "gemini", "agy", "omp"} {
		del, err := wm.Plan(ctx, "parent-sec09", "task", good, "{}")
		if err != nil {
			t.Fatalf("expected engine %q allowed, got %v", good, err)
		}
		if del.WorkerEngine != good {
			t.Fatalf("expected stored engine %q, got %q", good, del.WorkerEngine)
		}
	}

	// Reject Plan and IssueToken when TELESENSE_WORKER_DEPTH >= 1 or malformed/negative.
	for _, depth := range []string{"1", "2", "invalid", "-1"} {
		t.Setenv(EnvWorkerDepth, depth)
		if _, err := wm.Plan(ctx, "parent-sec09", "nested", "codex", "{}"); !errors.Is(err, ErrMaxDelegationDepth) {
			t.Fatalf("expected ErrMaxDelegationDepth in Plan for depth=%q, got %v", depth, err)
		}
		if _, _, err := wm.IssueToken("d-nested", "parent-sec09"); !errors.Is(err, ErrMaxDelegationDepth) {
			t.Fatalf("expected ErrMaxDelegationDepth in IssueToken for depth=%q, got %v", depth, err)
		}
	}
}

func TestWorkerManager_HermesDelegationUpgrades(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	if err := db.CreateSession(ctx, &store.Session{ID: "parent-hermes", Engine: "claude", Project: "demo"}); err != nil {
		t.Fatal(err)
	}

	// 1. ValidateDelegationSpec
	validSpec := DelegationSpec{
		Goal:         "Implement approval policy hardening tests",
		Context:      "internal/policy",
		Group:        "security",
		OutputSchema: []byte(`{"type":"object","properties":{"status":{"type":"string"}}}`),
	}
	if err := ValidateDelegationSpec(validSpec, true); err != nil {
		t.Fatalf("expected valid spec to pass, got %v", err)
	}
	badSpecs := []struct {
		name    string
		spec    DelegationSpec
		isBatch bool
	}{
		{"empty goal", DelegationSpec{Goal: "   "}, false},
		{"placeholder TODO", DelegationSpec{Goal: "TODO"}, false},
		{"placeholder task 1", DelegationSpec{Goal: "task 1"}, false},
		{"template angle", DelegationSpec{Goal: "Implement <feature_name>"}, false},
		{"template brace", DelegationSpec{Goal: "Edit {file path}"}, false},
		{"short batch goal", DelegationSpec{Goal: "fix bug"}, true},
		{"invalid schema JSON", DelegationSpec{Goal: "Refactor parser module", OutputSchema: []byte(`{not json}`)}, false},
	}
	for _, tc := range badSpecs {
		if err := ValidateDelegationSpec(tc.spec, tc.isBatch); !errors.Is(err, ErrInvalidDelegationSpec) {
			t.Fatalf("%s: expected ErrInvalidDelegationSpec, got %v", tc.name, err)
		}
	}

	// 2. TryAcquire non-blocking semaphore
	wm := NewWorkerManager(db, 2)
	if !wm.TryAcquire() || !wm.TryAcquire() {
		t.Fatalf("expected first 2 TryAcquire calls to succeed")
	}
	if wm.TryAcquire() {
		t.Fatalf("expected 3rd TryAcquire to fail fast when semaphore is full")
	}
	wm.Release()
	if !wm.TryAcquire() {
		t.Fatalf("expected TryAcquire to succeed after Release")
	}
	wm.Release()
	wm.Release()

	// 3. RevokeByDelegation (manual, Finalize, and Blocked)
	d1, err := wm.Plan(ctx, "parent-hermes", "task one", "codex", "{}")
	if err != nil {
		t.Fatal(err)
	}
	t1a, _, err := wm.IssueToken(d1.ID, "parent-hermes")
	if err != nil {
		t.Fatal(err)
	}
	t1b, _, err := wm.IssueToken(d1.ID, "parent-hermes")
	if err != nil {
		t.Fatal(err)
	}
	wm.RevokeByDelegation(d1.ID)
	if _, ok := wm.ValidateWorkerToken(t1a.Token); ok {
		t.Fatalf("expected t1a revoked by delegation")
	}
	if _, ok := wm.ValidateWorkerToken(t1b.Token); ok {
		t.Fatalf("expected t1b revoked by delegation")
	}

	// Auto-revoke on Finalize
	d2, err := wm.Plan(ctx, "parent-hermes", "task two", "claude", "{}")
	if err != nil {
		t.Fatal(err)
	}
	t2, _, err := wm.IssueToken(d2.ID, "parent-hermes")
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range []string{store.DelegationDelegated, store.DelegationReturned, store.DelegationVerified} {
		if err := wm.Transition(ctx, d2.ID, st, "ok"); err != nil {
			t.Fatal(err)
		}
	}
	if err := wm.Finalize(ctx, d2.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if _, ok := wm.ValidateWorkerToken(t2.Token); ok {
		t.Fatalf("expected t2 revoked automatically on Finalize")
	}

	// Auto-revoke on Blocked
	d3, err := wm.Plan(ctx, "parent-hermes", "task three", "gemini", "{}")
	if err != nil {
		t.Fatal(err)
	}
	t3, _, err := wm.IssueToken(d3.ID, "parent-hermes")
	if err != nil {
		t.Fatal(err)
	}
	if err := wm.Transition(ctx, d3.ID, store.DelegationBlocked, "blocked"); err != nil {
		t.Fatal(err)
	}
	if _, ok := wm.ValidateWorkerToken(t3.Token); ok {
		t.Fatalf("expected t3 revoked automatically on Blocked transition")
	}

	// 4. Active-child cancellation registry
	cancelled := false
	wm.RegisterCancel("del-b", func() { cancelled = true })
	wm.RegisterCancel("del-a", func() {})
	active := wm.ListActive()
	if len(active) != 2 || active[0] != "del-a" || active[1] != "del-b" {
		t.Fatalf("expected [del-a del-b], got %v", active)
	}
	if !wm.Stop("del-b") || !cancelled {
		t.Fatalf("expected Stop(del-b) to return true and invoke cancel")
	}
	if wm.Stop("del-b") {
		t.Fatalf("expected second Stop(del-b) to return false")
	}

	// 5. childTimeout default 0, floor 30s, WithChildTimeout
	if wm.ChildTimeout() != 0 {
		t.Fatalf("expected default childTimeout 0, got %v", wm.ChildTimeout())
	}
	cctx0, cancel0 := wm.WithChildTimeout(ctx)
	defer cancel0()
	if _, hasDeadline := cctx0.Deadline(); hasDeadline {
		t.Fatalf("expected no deadline when childTimeout is 0")
	}
	wm.SetChildTimeout(5 * time.Second)
	if wm.ChildTimeout() != MinChildTimeout {
		t.Fatalf("expected childTimeout floored to %v, got %v", MinChildTimeout, wm.ChildTimeout())
	}
	cctx1, cancel1 := wm.WithChildTimeout(ctx)
	defer cancel1()
	if _, hasDeadline := cctx1.Deadline(); !hasDeadline {
		t.Fatalf("expected deadline when childTimeout > 0")
	}
}

func TestRedTeamRegressions_Hub(t *testing.T) {
	// P1-11: Stop revokes tokens; RegisterCancel cancels overwritten entry; Stop-before-RegisterCancel cancels immediately.
	wm := NewWorkerManager(nil, 2)
	tok, _, err := wm.IssueToken("del-stop", "sess-1")
	if err != nil {
		t.Fatalf("IssueToken failed: %v", err)
	}
	if _, ok := wm.ValidateWorkerToken(tok.Token); !ok {
		t.Fatalf("expected issued token to be valid")
	}
	firstCancelled := false
	wm.RegisterCancel("del-stop", func() { firstCancelled = true })
	secondCancelled := false
	wm.RegisterCancel("del-stop", func() { secondCancelled = true })
	if !firstCancelled {
		t.Errorf("P1-11: expected overwritten cancel func to be invoked")
	}
	if !wm.Stop("del-stop") || !secondCancelled {
		t.Errorf("P1-11: expected Stop to invoke active cancel func")
	}
	if _, ok := wm.ValidateWorkerToken(tok.Token); ok {
		t.Errorf("P1-11: expected Stop to revoke delegation tokens")
	}

	// Race: Stop called before RegisterCancel
	wm.Stop("del-early")
	earlyCancelled := false
	wm.RegisterCancel("del-early", func() { earlyCancelled = true })
	if !earlyCancelled {
		t.Errorf("P1-11: expected RegisterCancel after Stop to cancel immediately")
	}

	// P1-12: empty delegationID rejected; expired tokens swept on IssueToken
	if _, _, err := wm.IssueToken("", "sess-1"); err == nil {
		t.Errorf("P1-12: expected error when delegationID is empty")
	}
	wm.mu.Lock()
	wm.tokens["tsw_expired"] = WorkerToken{
		Token:        "tsw_expired",
		DelegationID: "del-old",
		ExpiresAt:    time.Now().UTC().Add(-time.Minute),
	}
	wm.tokensByDelegation["del-old"] = map[string]struct{}{"tsw_expired": {}}
	wm.mu.Unlock()
	if _, _, err := wm.IssueToken("del-new", "sess-1"); err != nil {
		t.Fatalf("P1-12 IssueToken failed: %v", err)
	}
	wm.mu.RLock()
	_, stillPresent := wm.tokens["tsw_expired"]
	wm.mu.RUnlock()
	if stillPresent {
		t.Errorf("P1-12: expected expired token to be swept on IssueToken")
	}

	// P1-14: placeholder prefixes rejected; non-object OutputSchema rejected
	for _, spec := range []DelegationSpec{
		{Goal: "TODO: implement auth"},
		{Goal: "TBD later"},
		{Goal: "Task 1 do something"},
		{Goal: "Audit API error handling", OutputSchema: []byte(`["not","an","object"]`)},
		{Goal: "Audit API error handling", OutputSchema: []byte(`"primitive"`)},
		{Goal: "Audit API error handling", OutputSchema: []byte(`null`)},
	} {
		if err := ValidateDelegationSpec(spec, false); err == nil {
			t.Errorf("P1-14: expected ValidateDelegationSpec error for %+v", spec)
		}
	}
	if err := ValidateDelegationSpec(DelegationSpec{
		Goal:         "Audit API error handling",
		OutputSchema: []byte(`{"type":"object"}`),
	}, false); err != nil {
		t.Errorf("P1-14: expected valid object OutputSchema to pass, got %v", err)
	}
}

func TestWorkerManager_PermitIdempotentAndCASFinalize(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	if err := db.CreateSession(ctx, &store.Session{ID: "parent-cas", Engine: "claude", Project: "demo"}); err != nil {
		t.Fatal(err)
	}
	wm := NewWorkerManager(db, 2)

	// 1. Idempotent AcquirePermit / TryAcquirePermit: double-release must not steal another worker's slot.
	rel1, err := wm.AcquirePermit(ctx)
	if err != nil {
		t.Fatalf("AcquirePermit 1 failed: %v", err)
	}
	rel2, ok := wm.TryAcquirePermit()
	if !ok {
		t.Fatal("expected TryAcquirePermit 2 to succeed")
	}
	if _, ok := wm.TryAcquirePermit(); ok {
		t.Fatal("expected 3rd TryAcquirePermit to fail when full")
	}
	rel1()
	rel1() // double-release must be a no-op
	// Only 1 slot should be free now; acquiring 1 must succeed and a 2nd must fail.
	rel3, ok := wm.TryAcquirePermit()
	if !ok {
		t.Fatal("expected TryAcquirePermit 3 to succeed after rel1")
	}
	if _, ok := wm.TryAcquirePermit(); ok {
		t.Fatal("expected semaphore still full after double-release of rel1")
	}
	rel2()
	rel2() // double-release must be a no-op
	rel3()
	rel3()

	// 2. Concurrent Finalize vs Transition(BLOCKED): CAS guarantees exactly one wins and BLOCKED is never overwritten.
	for i := range 10 {
		del, err := wm.Plan(ctx, "parent-cas", "race-task", "codex", "{}")
		if err != nil {
			t.Fatal(err)
		}
		for _, st := range []string{store.DelegationDelegated, store.DelegationReturned, store.DelegationVerified} {
			if err := wm.Transition(ctx, del.ID, st, "ok"); err != nil {
				t.Fatal(err)
			}
		}

		start := make(chan struct{})
		errs := make(chan error, 2)
		go func() {
			<-start
			errs <- wm.Finalize(ctx, del.ID, "accepted")
		}()
		go func() {
			<-start
			errs <- wm.Transition(ctx, del.ID, store.DelegationBlocked, "blocked")
		}()
		close(start)

		e1, e2 := <-errs, <-errs
		if (e1 == nil) == (e2 == nil) {
			t.Fatalf("iter %d: expected exactly one of Finalize/Block to succeed, got e1=%v e2=%v", i, e1, e2)
		}
		got, err := wm.GetDelegation(ctx, del.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != store.DelegationAccepted && got.State != store.DelegationBlocked {
			t.Fatalf("iter %d: unexpected final state %s", i, got.State)
		}
	}
}

func TestWorkerManager_ActiveDelegationStatsAndFailureLine(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	if err := db.CreateSession(ctx, &store.Session{ID: "parent-stats", Engine: "claude", Project: "demo"}); err != nil {
		t.Fatal(err)
	}
	wm := NewWorkerManager(db, 2)

	// Start two delegations and verify sorting + progress updates.
	wm.RecordDelegationStart("del-1", "parent-stats", "codex", "first task")
	time.Sleep(5 * time.Millisecond)
	wm.RecordDelegationStart("del-2", "parent-stats", "claude", "second task")
	wm.RecordDelegationProgress("del-1", "view_file", true)
	wm.RecordDelegationProgress("del-1", "bash", true)
	wm.RecordDelegationProgress("del-1", "bash", false)

	stats := wm.ListActiveStats()
	if len(stats) != 2 {
		t.Fatalf("expected 2 active stats, got %d", len(stats))
	}
	if stats[0].DelegationID != "del-1" || stats[1].DelegationID != "del-2" {
		t.Fatalf("expected sorted [del-1, del-2], got [%s, %s]", stats[0].DelegationID, stats[1].DelegationID)
	}
	if stats[0].CurrentTool != "bash" || stats[0].ToolCalls != 2 || stats[0].Status != "running" {
		t.Fatalf("unexpected del-1 stat: %+v", stats[0])
	}

	// Hermes stalling thresholds: 65s quiet stays "running"; only >= 450s (idle) or >= 1200s (in-tool) becomes "stalling".
	wm.mu.Lock()
	wm.activeStats["del-1"].LastActivityAt = time.Now().UTC().Add(-65 * time.Second)
	wm.mu.Unlock()
	stats = wm.ListActiveStats()
	if stats[0].Status != "running" || stats[1].Status != "running" {
		t.Fatalf("expected del-1 and del-2 running at 65s quiet, got %+v %+v", stats[0], stats[1])
	}

	// Stop clears activeStats.
	wm.Stop("del-2")
	if got := wm.ListActiveStats(); len(got) != 1 || got[0].DelegationID != "del-1" {
		t.Fatalf("expected Stop to clear del-2 stat, got %+v", got)
	}

	// ClearDelegationStat works directly.
	wm.ClearDelegationStat("del-1")
	if got := wm.ListActiveStats(); len(got) != 0 {
		t.Fatalf("expected 0 stats after ClearDelegationStat, got %+v", got)
	}

	// Auto-clear on Finalize (ACCEPTED).
	dAcc, err := wm.Plan(ctx, "parent-stats", "accept me", "codex", "{}")
	if err != nil {
		t.Fatal(err)
	}
	wm.RecordDelegationStart(dAcc.ID, "parent-stats", "codex", "accept me")
	for _, st := range []string{store.DelegationDelegated, store.DelegationReturned, store.DelegationVerified} {
		if err := wm.Transition(ctx, dAcc.ID, st, "ok"); err != nil {
			t.Fatal(err)
		}
	}
	if err := wm.Finalize(ctx, dAcc.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if got := wm.ListActiveStats(); len(got) != 0 {
		t.Fatalf("expected Finalize to auto-clear stat, got %+v", got)
	}

	// Auto-clear on Transition to BLOCKED.
	dBlk, err := wm.Plan(ctx, "parent-stats", "block me", "gemini", "{}")
	if err != nil {
		t.Fatal(err)
	}
	wm.RecordDelegationStart(dBlk.ID, "parent-stats", "gemini", "block me")
	if err := wm.Transition(ctx, dBlk.ID, store.DelegationBlocked, "failed"); err != nil {
		t.Fatal(err)
	}
	if got := wm.ListActiveStats(); len(got) != 0 {
		t.Fatalf("expected Transition(BLOCKED) to auto-clear stat, got %+v", got)
	}

	// FormatSubagentFailureLine: short duration, clipping to 60 runes, traceback single-line, minutes, timeout, retry hints.
	longGoal := strings.Repeat("g", 75)
	gotFail := FormatSubagentFailureLine(longGoal, "failed", "Traceback (most recent call last):\n  File x.py\nRuntimeError: boom.", 12.4)
	wantClipped := strings.Repeat("g", 57) + "..."
	if !strings.Contains(gotFail, wantClipped) {
		t.Fatalf("expected 60-rune clipped goal %q in %q", wantClipped, gotFail)
	}
	if !strings.Contains(gotFail, "after 12s: RuntimeError: boom. Details: /agents, or ask me to retry with a smaller task.") {
		t.Fatalf("unexpected failure line format: %q", gotFail)
	}

	gotMin := FormatSubagentFailureLine("sync index", "failed", "disk full\nmore details", 185)
	if !strings.Contains(gotMin, "after 3 min: disk full. Details: /agents, or ask me to retry with a smaller task.") {
		t.Fatalf("unexpected minute failure line format: %q", gotMin)
	}

	gotTimeout := FormatSubagentFailureLine("long run", "timeout", "ignored", 90)
	if !strings.Contains(gotTimeout, "timed out") || !strings.Contains(gotTimeout, "after 90s") || !strings.HasSuffix(gotTimeout, ". Details: /agents, or ask me to retry it.") {
		t.Fatalf("unexpected timeout line format: %q", gotTimeout)
	}
}

func TestWorkerManager_StallingThresholdsEvictionAndRedaction(t *testing.T) {
	wm := NewWorkerManager(nil, 2)
	now := time.Now().UTC()

	// Seed entries across Hermes stalling thresholds and TTL eviction boundary.
	wm.RecordDelegationStart("idle-65s", "s1", "codex", "quiet idle 65s")
	wm.RecordDelegationStart("idle-460s", "s1", "codex", "quiet idle 460s")
	wm.RecordDelegationStart("tool-600s", "s1", "claude", "quiet tool 600s")
	wm.RecordDelegationStart("tool-1250s", "s1", "claude", "quiet tool 1250s")
	wm.RecordDelegationStart("expired-last", "s1", "gemini", "expired by last activity")
	wm.RecordDelegationStart("expired-started", "s1", "gemini", "expired by started fallback")

	wm.mu.Lock()
	wm.activeStats["idle-65s"].LastActivityAt = now.Add(-65 * time.Second)
	wm.activeStats["idle-65s"].CurrentTool = ""

	wm.activeStats["idle-460s"].LastActivityAt = now.Add(-460 * time.Second)
	wm.activeStats["idle-460s"].CurrentTool = ""

	wm.activeStats["tool-600s"].LastActivityAt = now.Add(-600 * time.Second)
	wm.activeStats["tool-600s"].CurrentTool = "bash"

	wm.activeStats["tool-1250s"].LastActivityAt = now.Add(-1250 * time.Second)
	wm.activeStats["tool-1250s"].CurrentTool = "bash"

	wm.activeStats["expired-last"].LastActivityAt = now.Add(-31 * time.Minute)
	wm.activeStats["expired-started"].LastActivityAt = time.Time{}
	wm.activeStats["expired-started"].StartedAt = now.Add(-31 * time.Minute)
	wm.mu.Unlock()

	stats := wm.ListActiveStats()
	byID := make(map[string]ActiveDelegationStat, len(stats))
	for _, st := range stats {
		byID[st.DelegationID] = st
	}

	if len(byID) != 4 {
		t.Fatalf("expected 4 active stats after TTL eviction, got %d: %+v", len(byID), byID)
	}
	if byID["idle-65s"].Status != "running" {
		t.Fatalf("expected idle-65s running, got %q", byID["idle-65s"].Status)
	}
	if byID["idle-460s"].Status != "stalling" {
		t.Fatalf("expected idle-460s stalling, got %q", byID["idle-460s"].Status)
	}
	if byID["tool-600s"].Status != "running" {
		t.Fatalf("expected tool-600s running, got %q", byID["tool-600s"].Status)
	}
	if byID["tool-1250s"].Status != "stalling" {
		t.Fatalf("expected tool-1250s stalling, got %q", byID["tool-1250s"].Status)
	}
	if _, ok := byID["expired-last"]; ok {
		t.Fatalf("expected expired-last to be evicted")
	}
	if _, ok := byID["expired-started"]; ok {
		t.Fatalf("expected expired-started to be evicted")
	}

	// Verify expired entries were actually deleted from the backing map.
	wm.mu.RLock()
	mapLen := len(wm.activeStats)
	wm.mu.RUnlock()
	if mapLen != 4 {
		t.Fatalf("expected backing activeStats len 4 after eviction, got %d", mapLen)
	}

	// Bounded capacity: adding beyond maxActiveStats evicts oldest LastActivityAt.
	wmCap := NewWorkerManager(nil, 2)
	base := time.Now().UTC().Add(-10 * time.Minute)
	for i := 0; i < maxActiveStats; i++ {
		id := fmt.Sprintf("d-%03d", i)
		wmCap.RecordDelegationStart(id, "s1", "codex", "cap test")
		wmCap.mu.Lock()
		wmCap.activeStats[id].LastActivityAt = base.Add(time.Duration(i) * time.Second)
		wmCap.mu.Unlock()
	}
	wmCap.RecordDelegationStart("d-new", "s1", "codex", "newest")
	wmCap.mu.RLock()
	_, hasOldest := wmCap.activeStats["d-000"]
	_, hasNewest := wmCap.activeStats["d-new"]
	capLen := len(wmCap.activeStats)
	wmCap.mu.RUnlock()
	if capLen != maxActiveStats {
		t.Fatalf("expected bounded len %d, got %d", maxActiveStats, capLen)
	}
	if hasOldest {
		t.Fatalf("expected oldest entry d-000 evicted when exceeding capacity")
	}
	if !hasNewest {
		t.Fatalf("expected newest entry d-new retained")
	}

	// FormatSubagentFailureLine redacts API keys/tokens (sk-...) in both goal and errText.
	fakeKey := "sk-proj-1234567890abcdef1234567890"
	line := FormatSubagentFailureLine("call api with "+fakeKey, "failed", "auth failed for "+fakeKey, 15)
	if strings.Contains(line, fakeKey) {
		t.Fatalf("expected API key redacted in failure line, got %q", line)
	}
	if !strings.Contains(line, "[REDACTED_API_KEY]") {
		t.Fatalf("expected [REDACTED_API_KEY] marker in failure line, got %q", line)
	}
	timeoutLine := FormatSubagentFailureLine("run "+fakeKey, "timeout", "", 60)
	if strings.Contains(timeoutLine, fakeKey) {
		t.Fatalf("expected API key redacted in timeout line, got %q", timeoutLine)
	}
}
