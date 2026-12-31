package store

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestDBCrashRecoveryAndFTS5(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "hub.db")

	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	// Verify metadata KV
	if err := db.SetMeta(ctx, "owner_user_id", "123456"); err != nil {
		t.Fatalf("SetMeta failed: %v", err)
	}
	if err := db.SetMeta(ctx, "active_engine", "claude"); err != nil {
		t.Fatalf("SetMeta failed: %v", err)
	}
	val, ok, err := db.GetMeta(ctx, "owner_user_id")
	if err != nil || !ok || val != "123456" {
		t.Fatalf("GetMeta owner_user_id got (%q, %v, %v)", val, ok, err)
	}

	// Session + CHECK constraint
	sess := &Session{Engine: "claude", Project: "telesense", NativePath: "/repo", JunctionPath: "/junc", Status: SessionStatusLive}
	if err := db.CreateSession(ctx, sess); err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	if err := db.UpdateSessionStatus(ctx, sess.ID, "bogus"); err == nil {
		t.Fatal("expected CHECK constraint error for invalid session status")
	}

	// Messages + UNIQUE(session_id, seq) + FTS5
	m1 := &Message{SessionID: sess.ID, Seq: 1, Role: "user", Content: "implement wal checkpoint recovery"}
	if err := db.AppendMessage(ctx, m1); err != nil {
		t.Fatalf("AppendMessage failed: %v", err)
	}
	dup := &Message{SessionID: sess.ID, Seq: 1, Role: "user", Content: "duplicate seq"}
	if err := db.AppendMessage(ctx, dup); err == nil {
		t.Fatal("expected UNIQUE(session_id, seq) error")
	}

	hits, err := db.SearchMessages(ctx, "checkpoint", 10)
	if err != nil {
		t.Fatalf("SearchMessages failed: %v", err)
	}
	if len(hits) != 1 || hits[0].ID != m1.ID {
		t.Fatalf("expected 1 FTS5 hit matching m1, got %+v", hits)
	}

	// Delegations 6-state CHECK
	del := &Delegation{SessionID: sess.ID, ParentTask: "build core", WorkerEngine: "codex", State: DelegationPlanned}
	if err := db.CreateDelegation(ctx, del); err != nil {
		t.Fatalf("CreateDelegation failed: %v", err)
	}
	if err := db.UpdateDelegationState(ctx, del.ID, DelegationAccepted, "done"); err != nil {
		t.Fatalf("UpdateDelegationState failed: %v", err)
	}
	if err := db.UpdateDelegationState(ctx, del.ID, "INVALID_STATE", "nope"); err == nil {
		t.Fatal("expected CHECK constraint error for invalid delegation state")
	}

	// Approvals & Cron
	app := &PendingApproval{SessionID: sess.ID, Kind: "exec", Summary: "run tests"}
	if err := db.CreatePendingApproval(ctx, app); err != nil {
		t.Fatalf("CreatePendingApproval failed: %v", err)
	}
	if err := db.ResolveApproval(ctx, app.ID, "approved"); err != nil {
		t.Fatalf("ResolveApproval failed: %v", err)
	}
	job := &CronJob{Name: "healthcheck", Schedule: "0 * * * *", Command: "ping", Enabled: true}
	if err := db.CreateCronJob(ctx, job); err != nil {
		t.Fatalf("CreateCronJob failed: %v", err)
	}

	// Checkpoint & sync
	if err := db.CheckpointAndSync(ctx); err != nil {
		t.Fatalf("CheckpointAndSync failed: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Re-open and verify durability
	db2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-Open failed: %v", err)
	}
	defer func() { _ = db2.Close() }()

	if err := db2.CheckpointAndSync(ctx); err != nil {
		t.Fatalf("post-reopen CheckpointAndSync failed: %v", err)
	}
	msgs, err := db2.ListMessages(ctx, sess.ID)
	if err != nil || len(msgs) != 1 || msgs[0].Content != m1.Content {
		t.Fatalf("expected persisted message after reopen, got %+v (err=%v)", msgs, err)
	}
	hits2, err := db2.SearchMessages(ctx, "recovery", 10)
	if err != nil || len(hits2) != 1 {
		t.Fatalf("expected FTS5 hit after reopen, got %+v (err=%v)", hits2, err)
	}
	jobs, err := db2.ListCronJobs(ctx)
	if err != nil || len(jobs) != 1 || !jobs[0].Enabled {
		t.Fatalf("expected persisted cron job after reopen, got %+v (err=%v)", jobs, err)
	}
}

func TestStore_HardeningRegressions(t *testing.T) {
	ctx := context.Background()

	// 1. SQLite file: URI escaping with ?, #, % in path.
	specialDir := filepath.Join(t.TempDir(), "dir?a#b%c")
	dbPath := filepath.Join(specialDir, "hub.db")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open special path failed: %v", err)
	}
	defer func() { _ = db.Close() }()

	// 2. Fixed-width UTC timestamps sort cleanly in ORDER BY updated_at DESC.
	s1 := &Session{ID: "s1", Engine: "claude", Project: "p", NativePath: "/n", JunctionPath: "/j", Status: SessionStatusLive}
	if err := db.CreateSession(ctx, s1); err != nil {
		t.Fatal(err)
	}
	if len(s1.UpdatedAt) != len(timestampLayout) {
		t.Fatalf("expected fixed-width timestamp len %d, got %q", len(timestampLayout), s1.UpdatedAt)
	}
	s2 := &Session{ID: "s2", Engine: "claude", Project: "p", NativePath: "/n", JunctionPath: "/j", Status: SessionStatusLive}
	if err := db.CreateSession(ctx, s2); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE sessions SET updated_at = '2026-12-28T12:00:00.000000000Z' WHERE id = 's1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE sessions SET updated_at = '2026-12-28T12:00:00.999000000Z' WHERE id = 's2'`); err != nil {
		t.Fatal(err)
	}
	listed, err := db.ListSessions(ctx, 10)
	if err != nil || len(listed) != 2 || listed[0].ID != "s2" {
		t.Fatalf("expected s2 before s1, got %+v (err=%v)", listed, err)
	}

	// 3. ResolveApproval only resolves pending rows once.
	ap := &PendingApproval{SessionID: s1.ID, Kind: "exec", Summary: "rm"}
	if err := db.CreatePendingApproval(ctx, ap); err != nil {
		t.Fatal(err)
	}
	if err := db.ResolveApproval(ctx, ap.ID, "approved"); err != nil {
		t.Fatalf("first ResolveApproval failed: %v", err)
	}
	if err := db.ResolveApproval(ctx, ap.ID, "denied"); err == nil {
		t.Fatal("expected error when resolving already-resolved approval")
	}

	// 4. FTS5 search handles syntax characters without SQLite errors.
	if err := db.AppendMessage(ctx, &Message{SessionID: s1.ID, Seq: 1, Role: "user", Content: "foo bar baz"}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`"unterminated`, `foo-bar:baz*`, `(abc)`, `   `} {
		if _, err := db.SearchMessages(ctx, q, 10); err != nil {
			t.Fatalf("SearchMessages(%q) returned error: %v", q, err)
		}
	}
}

func TestSearchMessagesFiltered(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	for _, id := range []string{"excluded", "noisy", "other"} {
		if err := db.CreateSession(ctx, &Session{
			ID: id, Engine: "claude", Project: "p", NativePath: "/n", JunctionPath: "/j", Status: SessionStatusLive,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Excluded session has matching message.
	if err := db.AppendMessage(ctx, &Message{SessionID: "excluded", Seq: 1, Role: "user", Content: "deployment pipeline checklist"}); err != nil {
		t.Fatal(err)
	}
	// Noisy session has 8 matching messages; should deduplicate to 1 top hit.
	for i := 1; i <= 8; i++ {
		if err := db.AppendMessage(ctx, &Message{
			SessionID: "noisy",
			Seq:       i,
			Role:      "assistant",
			Content:   fmt.Sprintf("step %d of deployment pipeline verification %s", i, strings.Repeat("details ", 40)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Other session has 1 matching message.
	if err := db.AppendMessage(ctx, &Message{
		SessionID: "other", Seq: 1, Role: "user", Content: "review deployment pipeline logs",
	}); err != nil {
		t.Fatal(err)
	}

	hits, err := db.SearchMessagesFiltered(ctx, MessageSearchOpts{
		Query:            "deployment pipeline",
		ExcludeSessionID: "excluded",
		Limit:            5,
		MaxContentRunes:  80,
	})
	if err != nil {
		t.Fatalf("SearchMessagesFiltered failed: %v", err)
	}
	if len(hits) != 2 {
		t.Fatalf("expected 2 deduplicated hits (noisy + other), got %d: %+v", len(hits), hits)
	}
	seen := map[string]bool{}
	for _, h := range hits {
		if h.SessionID == "excluded" {
			t.Fatal("excluded session appeared in results")
		}
		if seen[h.SessionID] {
			t.Fatalf("duplicate session_id %q in filtered results", h.SessionID)
		}
		seen[h.SessionID] = true
		if utf8.RuneCountInString(h.Snippet) > 80 {
			t.Fatalf("snippet exceeded MaxContentRunes=80: len=%d %q", utf8.RuneCountInString(h.Snippet), h.Snippet)
		}
		if !strings.Contains(h.Snippet, ">>>") || !strings.Contains(h.Snippet, "<<<") {
			t.Fatalf("expected FTS5 highlight markers in snippet, got %q", h.Snippet)
		}
	}

	// Empty query returns nil without error.
	if empty, err := db.SearchMessagesFiltered(ctx, MessageSearchOpts{Query: "   "}); err != nil || len(empty) != 0 {
		t.Fatalf("expected empty result for blank query, got %+v err=%v", empty, err)
	}
}

func TestPruneOldData(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	if err := db.CreateSession(ctx, &Session{
		ID: "s1", Engine: "claude", Project: "p", NativePath: "/n", JunctionPath: "/j", Status: SessionStatusLive,
	}); err != nil {
		t.Fatal(err)
	}

	for i := 1; i <= 5; i++ {
		if err := db.AppendMessage(ctx, &Message{
			SessionID: "s1", Seq: i, Role: "user", Content: fmt.Sprintf("prunable_token_%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}

	oldTime := time.Now().UTC().Add(-48 * time.Hour).Format(timestampLayout)
	recentTime := time.Now().UTC().Add(-10 * time.Minute).Format(timestampLayout)

	oldApp := &PendingApproval{ID: "app-old", SessionID: "s1", Kind: "exec", Summary: "old"}
	recentApp := &PendingApproval{ID: "app-recent", SessionID: "s1", Kind: "exec", Summary: "recent"}
	pendingApp := &PendingApproval{ID: "app-pending", SessionID: "s1", Kind: "exec", Summary: "pending"}
	for _, a := range []*PendingApproval{oldApp, recentApp, pendingApp} {
		if err := db.CreatePendingApproval(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.ResolveApproval(ctx, oldApp.ID, "approved"); err != nil {
		t.Fatal(err)
	}
	if err := db.ResolveApproval(ctx, recentApp.ID, "denied"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE pending_approvals SET resolved_at = ? WHERE id = ?`, oldTime, oldApp.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE pending_approvals SET resolved_at = ? WHERE id = ?`, recentTime, recentApp.ID); err != nil {
		t.Fatal(err)
	}

	// Keep newest 2 messages (seq 4, 5) and delete resolved approvals older than 24h (app-old).
	deleted, err := db.PruneOldData(ctx, 2, 24*time.Hour)
	if err != nil {
		t.Fatalf("PruneOldData failed: %v", err)
	}
	if deleted != 4 {
		t.Fatalf("expected 4 deleted rows (3 messages + 1 approval), got %d", deleted)
	}

	msgs, err := db.ListMessages(ctx, "s1")
	if err != nil || len(msgs) != 2 || msgs[0].Seq != 4 || msgs[1].Seq != 5 {
		t.Fatalf("expected seq 4 and 5 remaining, got %+v (err=%v)", msgs, err)
	}
	// FTS5 index must stay consistent via DELETE trigger.
	if hits, err := db.SearchMessages(ctx, "prunable_token_1", 5); err != nil || len(hits) != 0 {
		t.Fatalf("expected pruned message gone from FTS5, got %+v (err=%v)", hits, err)
	}

	var approvalCount int
	if err := db.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM pending_approvals`).Scan(&approvalCount); err != nil {
		t.Fatal(err)
	}
	if approvalCount != 2 {
		t.Fatalf("expected 2 approvals remaining (recent + pending), got %d", approvalCount)
	}
}

func TestUpdateDelegationStateIf_CAS(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	if err := db.CreateSession(ctx, &Session{
		ID: "s-cas", Engine: "claude", Project: "p", NativePath: "/n", JunctionPath: "/j", Status: SessionStatusLive,
	}); err != nil {
		t.Fatal(err)
	}
	del := &Delegation{SessionID: "s-cas", ParentTask: "cas-task", WorkerEngine: "codex", State: DelegationVerified}
	if err := db.CreateDelegation(ctx, del); err != nil {
		t.Fatal(err)
	}

	// Missing ID must fail.
	if err := db.UpdateDelegationStateIf(ctx, "no-such-id", DelegationVerified, DelegationAccepted, "done"); err == nil {
		t.Fatal("expected error for missing delegation ID")
	}

	// Transition to BLOCKED with matching expectedState succeeds.
	if err := db.UpdateDelegationStateIf(ctx, del.ID, DelegationVerified, DelegationBlocked, "blocked"); err != nil {
		t.Fatalf("expected CAS to BLOCKED to succeed, got %v", err)
	}

	// Stale transition expecting VERIFIED must fail and must not overwrite BLOCKED.
	if err := db.UpdateDelegationStateIf(ctx, del.ID, DelegationVerified, DelegationAccepted, "done"); err == nil {
		t.Fatal("expected CAS mismatch error when current state is BLOCKED")
	}

	var gotState, gotResult string
	if err := db.SQL().QueryRowContext(ctx, `SELECT state, result FROM delegations WHERE id = ?`, del.ID).Scan(&gotState, &gotResult); err != nil {
		t.Fatal(err)
	}
	if gotState != DelegationBlocked || gotResult != "blocked" {
		t.Fatalf("expected state=%s result=blocked, got state=%s result=%q", DelegationBlocked, gotState, gotResult)
	}
}

func TestListRecentMessagesAndMaxMessageSeq(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	if err := db.CreateSession(ctx, &Session{
		ID: "s-empty", Engine: "claude", Project: "p", NativePath: "/n", JunctionPath: "/j", Status: SessionStatusLive,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateSession(ctx, &Session{
		ID: "s-recent", Engine: "claude", Project: "p", NativePath: "/n", JunctionPath: "/j", Status: SessionStatusLive,
	}); err != nil {
		t.Fatal(err)
	}

	// Empty session: MaxMessageSeq = 0, ListRecentMessages = empty.
	maxSeq, err := db.MaxMessageSeq(ctx, "s-empty")
	if err != nil || maxSeq != 0 {
		t.Fatalf("expected MaxMessageSeq=0 for empty session, got (%d, %v)", maxSeq, err)
	}
	emptyMsgs, err := db.ListRecentMessages(ctx, "s-empty", 10)
	if err != nil || len(emptyMsgs) != 0 {
		t.Fatalf("expected empty ListRecentMessages for empty session, got %+v (err=%v)", emptyMsgs, err)
	}

	// Insert 60 messages to test both explicit limit and default limit (50).
	const total = 60
	for i := 1; i <= total; i++ {
		if err := db.AppendMessage(ctx, &Message{
			SessionID: "s-recent",
			Seq:       i,
			Role:      "user",
			Content:   fmt.Sprintf("msg-%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}

	maxSeq, err = db.MaxMessageSeq(ctx, "s-recent")
	if err != nil || maxSeq != total {
		t.Fatalf("expected MaxMessageSeq=%d, got (%d, %v)", total, maxSeq, err)
	}

	// Explicit limit returns the newest N messages in ascending seq order.
	recent5, err := db.ListRecentMessages(ctx, "s-recent", 5)
	if err != nil {
		t.Fatalf("ListRecentMessages(5) failed: %v", err)
	}
	if len(recent5) != 5 {
		t.Fatalf("expected 5 messages, got %d", len(recent5))
	}
	for i, m := range recent5 {
		wantSeq := total - 5 + i + 1
		if m.Seq != wantSeq {
			t.Fatalf("recent5[%d].Seq = %d, want %d", i, m.Seq, wantSeq)
		}
	}

	// limit <= 0 defaults to 50, still ordered ascending.
	for _, limit := range []int{0, -1} {
		msgs, err := db.ListRecentMessages(ctx, "s-recent", limit)
		if err != nil {
			t.Fatalf("ListRecentMessages(%d) failed: %v", limit, err)
		}
		if len(msgs) != 50 {
			t.Fatalf("ListRecentMessages(%d) len = %d, want 50", limit, len(msgs))
		}
		if msgs[0].Seq != 11 || msgs[len(msgs)-1].Seq != total {
			t.Fatalf("ListRecentMessages(%d) seq range = [%d..%d], want [11..%d]", limit, msgs[0].Seq, msgs[len(msgs)-1].Seq, total)
		}
	}
}
