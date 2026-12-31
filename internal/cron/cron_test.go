package cron

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lustresense/telesense/internal/store"
)

func TestScheduler_MissedRunDedupAndGracefulStop(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	base := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	// Job overdue by 5 hours on a 1h schedule -> must run ONCE, not 5 times!
	if err := db.CreateCronJob(ctx, &store.CronJob{
		ID:        "j1",
		Name:      "hourly-digest",
		Schedule:  "@hourly",
		Command:   "digest",
		Enabled:   true,
		NextRunAt: base.Add(-5 * time.Hour).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatal(err)
	}

	var runs atomic.Int32
	sched := NewScheduler(db, func(_ context.Context, _ store.CronJob) error {
		runs.Add(1)
		return nil
	}, 20*time.Millisecond)
	sched.SetClock(func() time.Time { return base })

	ran, err := sched.TickOnce(ctx)
	sched.Wait()
	if err != nil || ran != 1 || runs.Load() != 1 {
		t.Fatalf("expected 1 deduped run, got ran=%d runs=%d err=%v", ran, runs.Load(), err)
	}

	// Second tick at same time must NOT re-run.
	ran, err = sched.TickOnce(ctx)
	sched.Wait()
	if err != nil || ran != 0 || runs.Load() != 1 {
		t.Fatalf("expected 0 runs on immediate second tick, got ran=%d runs=%d err=%v", ran, runs.Load(), err)
	}

	// Graceful stop via context cancellation.
	runCtx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer cancel()
	if err := sched.Run(runCtx); err != nil {
		t.Fatalf("expected nil on graceful stop, got %v", err)
	}
}

func TestParseCronExpr(t *testing.T) {
	base := time.Date(2026, 12, 28, 12, 10, 0, 0, time.UTC) // Monday

	expr, err := ParseCronExpr("*/15 * * * *")
	if err != nil {
		t.Fatalf("ParseCronExpr failed: %v", err)
	}
	next, ok := expr.Next(base)
	if !ok {
		t.Fatal("expected next occurrence")
	}
	want := time.Date(2026, 12, 28, 12, 15, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("got %s, want %s", next, want)
	}

	// Weekday 7 is Sunday.
	sunExpr, err := ParseCronExpr("30 9 * * 7")
	if err != nil {
		t.Fatalf("ParseCronExpr sunday failed: %v", err)
	}
	nextSun, ok := sunExpr.Next(base)
	if !ok || nextSun.Weekday() != time.Sunday || nextSun.Hour() != 9 || nextSun.Minute() != 30 {
		t.Fatalf("unexpected sunday match: %s (ok=%v)", nextSun, ok)
	}

	// Range + list.
	rl, err := ParseCronExpr("0 8,12-14 * * 1-5")
	if err != nil {
		t.Fatal(err)
	}
	n2, ok := rl.Next(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	if !ok || n2.Hour() != 13 || n2.Minute() != 0 {
		t.Fatalf("expected 13:00, got %s (ok=%v)", n2, ok)
	}

	// Invalid expressions.
	for _, bad := range []string{"* * *", "60 * * * *", "0 24 * * *", "0 * 32 * *", "0 * * 13 *", "*/0 * * * *"} {
		if _, err := ParseCronExpr(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestScheduler_OverlapGuardAndNonBlocking(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	home := t.TempDir()
	base := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	if err := db.CreateCronJob(ctx, &store.CronJob{
		ID:        "slow",
		Name:      "a-slow",
		Schedule:  "@every 1s",
		Command:   "slow",
		Enabled:   true,
		NextRunAt: base.Add(-10 * time.Second).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateCronJob(ctx, &store.CronJob{
		ID:        "fast",
		Name:      "b-fast",
		Schedule:  "@every 1s",
		Command:   "fast",
		Enabled:   true,
		NextRunAt: base.Add(-10 * time.Second).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatal(err)
	}

	var clockMu sync.Mutex
	curTime := base
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	setNow := func(t time.Time) {
		clockMu.Lock()
		curTime = t
		clockMu.Unlock()
	}

	slowStarted := make(chan struct{})
	slowRelease := make(chan struct{})
	fastDone := make(chan struct{}, 4)
	var slowCount atomic.Int32

	sched := NewScheduler(db, func(_ context.Context, job store.CronJob) error {
		if job.ID == "slow" {
			if slowCount.Add(1) == 1 {
				close(slowStarted)
				<-slowRelease
			}
			return nil
		}
		select {
		case fastDone <- struct{}{}:
		default:
		}
		return nil
	}, 20*time.Millisecond)
	sched.SetHomeDir(home)
	sched.SetClock(getNow)

	ran, err := sched.TickOnce(ctx)
	if err != nil || ran != 2 {
		t.Fatalf("expected 2 dispatched, got ran=%d err=%v", ran, err)
	}

	<-slowStarted
	select {
	case <-fastDone:
	case <-time.After(2 * time.Second):
		t.Fatal("fast job was blocked by slow job")
	}

	// Wait briefly for the fast job goroutine defer to clear activeJobs.
	deadline := time.Now().Add(time.Second)
	for sched.IsJobActive("fast") && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if !sched.IsJobActive("slow") {
		t.Fatal("expected slow job to be active")
	}

	// Advance clock past slow job's next_run_at; overlap guard must skip it.
	setNow(base.Add(5 * time.Second))
	ran, err = sched.TickOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if slowCount.Load() != 1 {
		t.Fatalf("overlap guard failed: slow job ran %d times concurrently", slowCount.Load())
	}
	if ran != 1 {
		t.Fatalf("expected only fast job dispatched while slow active, got %d", ran)
	}

	close(slowRelease)
	sched.Wait()

	// Verify heartbeat files were written atomically.
	for _, fname := range []string{"cron_heartbeat", "cron_last_success"} {
		data, err := os.ReadFile(filepath.Join(home, fname))
		if err != nil || strings.TrimSpace(string(data)) == "" {
			t.Fatalf("expected non-empty %s, err=%v", fname, err)
		}
	}
}

func TestScheduler_OneShotDisablesAfterRun(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	due := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	if err := db.CreateCronJob(ctx, &store.CronJob{
		ID:       "once-1",
		Name:     "one-shot",
		Schedule: "once:" + due.Format(time.RFC3339),
		Command:  "notify",
		Enabled:  true,
	}); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var ranIDs []string
	sched := NewScheduler(db, func(_ context.Context, job store.CronJob) error {
		mu.Lock()
		ranIDs = append(ranIDs, job.ID)
		mu.Unlock()
		return nil
	}, 20*time.Millisecond)
	sched.SetClock(func() time.Time { return due.Add(time.Minute) })

	ran, err := sched.TickOnce(ctx)
	sched.Wait()
	if err != nil || ran != 1 {
		t.Fatalf("expected 1 run, got ran=%d err=%v", ran, err)
	}
	jobs, err := db.ListCronJobs(ctx)
	if err != nil || len(jobs) != 1 || jobs[0].Enabled {
		t.Fatalf("expected one-shot job disabled after run, got %+v err=%v", jobs, err)
	}
}

func TestCappedBufferAndExecRunner(t *testing.T) {
	cb := newCappedBuffer(10)
	_, _ = cb.Write([]byte("1234567890abcdef"))
	got := cb.String()
	if !strings.HasPrefix(got, "1234567890") || !strings.HasSuffix(got, "\n...[truncated]") {
		t.Fatalf("unexpected cappedBuffer output: %q", got)
	}

	runner := NewExecRunner(t.TempDir(), func(s string) string {
		return strings.ReplaceAll(s, "SECRET_TOKEN", "[REDACTED]")
	})
	if err := runner(context.Background(), store.CronJob{ID: "ok", Command: "echo hi"}); err != nil {
		t.Fatalf("expected echo to succeed, got %v", err)
	}
	err := runner(context.Background(), store.CronJob{ID: "fail", Command: "echo SECRET_TOKEN >&2; exit 2"})
	if err == nil {
		t.Fatal("expected failing command error")
	}
	if strings.Contains(err.Error(), "SECRET_TOKEN") || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected redacted stderr tail, got: %v", err)
	}
}

func TestParseCronExpr_DOW7RangesAndEveryValidation(t *testing.T) {
	base := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) // Monday (1)

	for _, tc := range []struct {
		expr    string
		wantDOW map[time.Weekday]bool
	}{
		{"0 9 * * 5-7", map[time.Weekday]bool{time.Friday: true, time.Saturday: true, time.Sunday: true}},
		{"0 9 * * 1-7", map[time.Weekday]bool{
			time.Monday: true, time.Tuesday: true, time.Wednesday: true,
			time.Thursday: true, time.Friday: true, time.Saturday: true, time.Sunday: true,
		}},
	} {
		c, err := ParseCronExpr(tc.expr)
		if err != nil {
			t.Fatalf("ParseCronExpr(%q) failed: %v", tc.expr, err)
		}
		for dow := time.Sunday; dow <= time.Saturday; dow++ {
			if c.dows[int(dow)] != tc.wantDOW[dow] {
				t.Fatalf("expr %q dow %v: got %v, want %v", tc.expr, dow, c.dows[int(dow)], tc.wantDOW[dow])
			}
		}
		if _, ok := c.Next(base); !ok {
			t.Fatalf("expr %q had no next occurrence", tc.expr)
		}
	}

	for _, bad := range []string{"@every 0s", "@every -5m", "@every bogus"} {
		if _, err := parseScheduleInterval(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestScheduler_PanicRecoveryAndSetMaxConcurrentNoDeadlock(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	home := t.TempDir()
	base := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	if err := db.CreateCronJob(ctx, &store.CronJob{
		ID:        "panic-job",
		Name:      "panic",
		Schedule:  "@every 1s",
		Command:   "boom",
		Enabled:   true,
		NextRunAt: base.Add(-10 * time.Second).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatal(err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	sched := NewScheduler(db, func(_ context.Context, _ store.CronJob) error {
		close(started)
		<-release
		panic("kaboom")
	}, 20*time.Millisecond)
	sched.SetHomeDir(home)
	sched.SetClock(func() time.Time { return base })

	ran, err := sched.TickOnce(ctx)
	if err != nil || ran != 1 {
		t.Fatalf("expected 1 dispatched, got ran=%d err=%v", ran, err)
	}
	<-started
	// Replacing semaphore while job is in-flight must not deadlock release/Wait().
	sched.SetMaxConcurrent(2)
	close(release)

	done := make(chan struct{})
	go func() {
		sched.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler Wait deadlocked after SetMaxConcurrent")
	}

	if sched.IsJobActive("panic-job") {
		t.Fatal("expected activeJobs cleared after panic")
	}
	if _, err := os.Stat(filepath.Join(home, "cron_heartbeat")); err != nil {
		t.Fatalf("expected failure heartbeat file after panic: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "cron_last_success")); err == nil {
		t.Fatal("did not expect cron_last_success after panicking job")
	}
}

func TestScheduler_OnceStaleSkippedAndDisabled(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	base := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	staleTime := base.Add(-(maxOnceStale + time.Minute))
	freshTime := base.Add(-time.Minute)

	if err := db.CreateCronJob(ctx, &store.CronJob{
		ID:        "stale-once",
		Name:      "stale",
		Schedule:  "once:" + staleTime.Format(time.RFC3339),
		Command:   "echo stale",
		Enabled:   true,
		NextRunAt: staleTime.Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateCronJob(ctx, &store.CronJob{
		ID:        "fresh-once",
		Name:      "fresh",
		Schedule:  "once:" + freshTime.Format(time.RFC3339),
		Command:   "echo fresh",
		Enabled:   true,
		NextRunAt: freshTime.Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}

	var executed []string
	sched := NewScheduler(db, func(_ context.Context, job store.CronJob) error {
		executed = append(executed, job.ID)
		return nil
	}, 20*time.Millisecond)
	sched.SetClock(func() time.Time { return base })

	ran, err := sched.TickOnce(ctx)
	sched.Wait()
	if err != nil {
		t.Fatalf("TickOnce error: %v", err)
	}
	if ran != 1 || len(executed) != 1 || executed[0] != "fresh-once" {
		t.Fatalf("expected only fresh-once to run, got ran=%d executed=%v", ran, executed)
	}

	jobs, err := db.ListCronJobs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range jobs {
		if j.Enabled {
			t.Fatalf("expected job %s disabled after tick", j.ID)
		}
		if j.ID == "stale-once" && j.LastRunAt != "" {
			t.Fatalf("expected stale-once not to record last_run_at, got %q", j.LastRunAt)
		}
	}
}

func TestScheduler_NilRunnerDispatchesCleanly(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	base := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	if err := db.CreateCronJob(ctx, &store.CronJob{
		ID:        "nil-runner-job",
		Name:      "nil-runner",
		Schedule:  "@every 1m",
		Command:   "echo ok",
		Enabled:   true,
		NextRunAt: base.Add(-10 * time.Second).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatal(err)
	}

	sched := NewScheduler(db, nil, 20*time.Millisecond)
	sched.SetClock(func() time.Time { return base })

	ran, err := sched.TickOnce(ctx)
	if err != nil || ran != 1 {
		t.Fatalf("expected ran=1 err=nil with nil runner, got ran=%d err=%v", ran, err)
	}
}

func TestBuildCronEnvFiltersSecretsAndPreservesHome(t *testing.T) {
	env := []string{
		"PATH=/usr/bin",
		"HOME=/home/alice",
		"TELESENSE_HOME=/old/ts",
		"telesense_bot_token=secret1",
		"TELEGRAM_BOT_TOKEN=secret2",
		"TELESENSE_MASTER_KEY=secret3",
		"TELESENSE_MCP_TOKEN=secret4",
		"TELESENSE_TOKEN=secret5",
		"FOO=bar",
	}
	got := buildCronEnv(env, "/opt/telesense")
	homeCount := 0
	tsHomeCount := 0
	var homeVal, tsHomeVal string
	for _, kv := range got {
		k, v, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "TELESENSE_BOT_TOKEN", "TELEGRAM_BOT_TOKEN", "TELESENSE_MASTER_KEY", "TELESENSE_MCP_TOKEN", "TELESENSE_TOKEN":
			t.Fatalf("sensitive env key leaked into cron env: %s", k)
		case "HOME":
			homeCount++
			homeVal = v
		case "TELESENSE_HOME":
			tsHomeCount++
			tsHomeVal = v
		}
	}
	if homeCount != 1 || homeVal != "/home/alice" {
		t.Fatalf("expected OS HOME=/home/alice preserved, got count=%d val=%q", homeCount, homeVal)
	}
	if tsHomeCount != 1 || tsHomeVal != "/opt/telesense" {
		t.Fatalf("expected TELESENSE_HOME=/opt/telesense injected once, got count=%d val=%q", tsHomeCount, tsHomeVal)
	}
}

func TestScheduler_ActiveJobsSortedSnapshot(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	base := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	if err := db.CreateCronJob(ctx, &store.CronJob{
		ID:        "job-first",
		Name:      "first-sync",
		Schedule:  "@every 1m",
		Command:   "sync1",
		Enabled:   true,
		NextRunAt: base.Add(-10 * time.Second).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateCronJob(ctx, &store.CronJob{
		ID:        "job-second",
		Name:      "second-sync",
		Schedule:  "@every 1m",
		Command:   "sync2",
		Enabled:   true,
		NextRunAt: base.Add(5 * time.Second).Format(time.RFC3339Nano),
	}); err != nil {
		t.Fatal(err)
	}

	var clockMu sync.Mutex
	curTime := base
	startedFirst := make(chan struct{})
	startedSecond := make(chan struct{})
	release := make(chan struct{})

	sched := NewScheduler(db, func(_ context.Context, job store.CronJob) error {
		switch job.ID {
		case "job-first":
			close(startedFirst)
		case "job-second":
			close(startedSecond)
		}
		<-release
		return nil
	}, 20*time.Millisecond)
	sched.SetClock(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	})

	if ran, err := sched.TickOnce(ctx); err != nil || ran != 1 {
		t.Fatalf("expected 1 job dispatched on first tick, got ran=%d err=%v", ran, err)
	}
	<-startedFirst

	// Advance clock by 10s so job-second starts later.
	clockMu.Lock()
	curTime = base.Add(10 * time.Second)
	clockMu.Unlock()
	if ran, err := sched.TickOnce(ctx); err != nil || ran != 1 {
		t.Fatalf("expected 1 job dispatched on second tick, got ran=%d err=%v", ran, err)
	}
	<-startedSecond

	active := sched.ActiveJobs()
	if len(active) != 2 {
		t.Fatalf("expected 2 active jobs, got %+v", active)
	}
	if active[0].JobID != "job-first" || active[0].Name != "first-sync" || !active[0].StartedAt.Equal(base) {
		t.Fatalf("unexpected first active job: %+v", active[0])
	}
	if active[1].JobID != "job-second" || active[1].Name != "second-sync" || !active[1].StartedAt.Equal(base.Add(10*time.Second)) {
		t.Fatalf("unexpected second active job: %+v", active[1])
	}

	close(release)
	sched.Wait()

	if got := sched.ActiveJobs(); len(got) != 0 {
		t.Fatalf("expected 0 active jobs after completion, got %+v", got)
	}
}
