package cron

import (
	"context"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"

	"github.com/lustresense/telesense/internal/store"
)

const (
	defaultMaxConcurrentJobs = 8
	maxOnceStale             = 5 * time.Minute
	shutdownWaitTimeout      = 10 * time.Second
)

// JobRunner executes a scheduled cron job command.
type JobRunner func(ctx context.Context, job store.CronJob) error

// ActiveJobStat represents a currently executing background cron job.
type ActiveJobStat struct {
	JobID     string
	Name      string
	StartedAt time.Time
}

// Scheduler is a harness-agnostic cron scheduler backed by store.DB's cron_jobs table.
// It deduplicates missed runs on restart so no backlog storm occurs, prevents per-job
// overlap via activeJobs, and dispatches due jobs in bounded goroutines so one slow
// job never blocks other jobs.
type Scheduler struct {
	db            *store.DB
	runner        JobRunner
	tick          time.Duration
	nowFn         func() time.Time
	homeDir       string
	maxConcurrent int
	sem           chan struct{}

	mu         sync.Mutex
	running    bool
	activeJobs map[string]ActiveJobStat
	wg         sync.WaitGroup
}

// NewScheduler creates a Scheduler polling hub.db every tick (defaults to 30s if <= 0).
func NewScheduler(db *store.DB, runner JobRunner, tick time.Duration) *Scheduler {
	if tick <= 0 {
		tick = 30 * time.Second
	}
	return &Scheduler{
		db:            db,
		runner:        runner,
		tick:          tick,
		nowFn:         func() time.Time { return time.Now().UTC() },
		maxConcurrent: defaultMaxConcurrentJobs,
		sem:           make(chan struct{}, defaultMaxConcurrentJobs),
		activeJobs:    make(map[string]ActiveJobStat),
	}
}

// SetClock overrides the scheduler clock (for deterministic testing).
func (s *Scheduler) SetClock(fn func() time.Time) {
	if fn != nil {
		s.nowFn = fn
	}
}

// SetHomeDir sets the directory where cron_heartbeat and cron_last_success are written.
func (s *Scheduler) SetHomeDir(dir string) {
	s.mu.Lock()
	s.homeDir = dir
	s.mu.Unlock()
}

// SetMaxConcurrent overrides the maximum number of concurrently executing cron jobs.
func (s *Scheduler) SetMaxConcurrent(n int) {
	if n <= 0 {
		n = defaultMaxConcurrentJobs
	}
	s.mu.Lock()
	s.maxConcurrent = n
	s.sem = make(chan struct{}, n)
	s.mu.Unlock()
}

// Wait blocks until all currently running background job goroutines have finished.
func (s *Scheduler) Wait() {
	s.wg.Wait()
}

// IsJobActive reports whether jobID is currently executing.
func (s *Scheduler) IsJobActive(jobID string) bool {
	s.mu.Lock()
	_, active := s.activeJobs[jobID]
	s.mu.Unlock()
	return active
}

// ActiveJobs returns a snapshot of currently running cron jobs sorted by StartedAt ascending.
func (s *Scheduler) ActiveJobs() []ActiveJobStat {
	s.mu.Lock()
	out := make([]ActiveJobStat, 0, len(s.activeJobs))
	for _, st := range s.activeJobs {
		out = append(out, st)
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.Before(out[j].StartedAt)
		}
		return out[i].JobID < out[j].JobID
	})
	return out
}

// Run starts the scheduler loop and blocks until ctx is cancelled, then waits for
// in-flight job goroutines to finish.
func (s *Scheduler) Run(ctx context.Context) error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return fmt.Errorf("cron: scheduler already running")
	}
	s.running = true
	s.mu.Unlock()

	defer func() {
		done := make(chan struct{})
		go func() {
			s.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(shutdownWaitTimeout):
			log.Printf("cron scheduler shutdown timed out waiting for in-flight jobs after %s", shutdownWaitTimeout)
		}
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()

	// Initial tick deduplicates any missed runs immediately (at most 1 run per due job).
	_, _ = s.TickOnce(ctx)

	ticker := time.NewTicker(s.tick)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			_, _ = s.TickOnce(ctx)
		}
	}
}

// TickOnce evaluates enabled jobs and dispatches each due, non-overlapping job at most once,
// advancing next_run_at strictly past now to prevent missed-run backlog storms.
// Due jobs run in bounded goroutines so one slow job never blocks other jobs.
func (s *Scheduler) TickOnce(ctx context.Context) (int, error) {
	jobs, err := s.db.ListCronJobs(ctx)
	if err != nil {
		return 0, fmt.Errorf("list cron jobs: %w", err)
	}
	now := s.nowFn()
	s.mu.Lock()
	homeDir := s.homeDir
	s.mu.Unlock()
	touchHeartbeat(homeDir, false, now)

	dispatched := 0
	for _, job := range jobs {
		if ctx.Err() != nil {
			return dispatched, ctx.Err()
		}
		if !job.Enabled {
			continue
		}

		// Per-job overlap guard: skip if this job is already running.
		s.mu.Lock()
		_, busy := s.activeJobs[job.ID]
		s.mu.Unlock()
		if busy {
			continue
		}

		nextCandidate, isOneShot, err := computeNextRun(job.Schedule, now)
		if err != nil {
			continue
		}

		// Reserve a bounded concurrency slot BEFORE advancing next_run_at so a
		// job deferred by the cap remains due for the next tick.
		var sem chan struct{}
		if s.runner != nil {
			s.mu.Lock()
			if _, already := s.activeJobs[job.ID]; already {
				s.mu.Unlock()
				continue
			}
			sem = s.sem
			select {
			case sem <- struct{}{}:
				s.activeJobs[job.ID] = ActiveJobStat{
					JobID:     job.ID,
					Name:      job.Name,
					StartedAt: now,
				}
				s.wg.Add(1)
				s.mu.Unlock()
			default:
				s.mu.Unlock()
				continue
			}
		}

		releaseSlot := func() {
			if s.runner == nil {
				return
			}
			s.mu.Lock()
			delete(s.activeJobs, job.ID)
			s.mu.Unlock()
			<-sem
			s.wg.Done()
		}

		if isOneShot {
			// For once:<RFC3339>, check the scheduled timestamp (prefer NextRunAt if set).
			dueAt, hasNext := parseTime(job.NextRunAt)
			if !hasNext {
				dueAt = nextCandidate
			}
			if dueAt.After(now) {
				releaseSlot()
				continue
			}
			if now.Sub(dueAt) > maxOnceStale {
				if _, err := s.db.SQL().ExecContext(ctx,
					`UPDATE cron_jobs SET enabled = 0, next_run_at = '' WHERE id = ?`,
					job.ID,
				); err != nil {
					releaseSlot()
					return dispatched, fmt.Errorf("disable stale one-shot cron job %s: %w", job.ID, err)
				}
				log.Printf("cron job %s (%s) skipped-stale: due at %s (> %s overdue)", job.ID, job.Name, dueAt.Format(time.RFC3339), maxOnceStale)
				releaseSlot()
				continue
			}
			lastRun := now.Format(time.RFC3339Nano)
			if _, err := s.db.SQL().ExecContext(ctx,
				`UPDATE cron_jobs SET enabled = 0, last_run_at = ?, next_run_at = '' WHERE id = ?`,
				lastRun, job.ID,
			); err != nil {
				releaseSlot()
				return dispatched, fmt.Errorf("update one-shot cron job %s: %w", job.ID, err)
			}
		} else {
			nextRun, hasNext := parseTime(job.NextRunAt)
			if hasNext && nextRun.After(now) {
				releaseSlot()
				continue
			}
			// Dedup missed runs: advance next_run_at strictly into the future (> now)
			// BEFORE dispatching, guaranteeing at most 1 execution per overdue window.
			newNext := nextCandidate.Format(time.RFC3339Nano)
			lastRun := now.Format(time.RFC3339Nano)
			if _, err := s.db.SQL().ExecContext(ctx,
				`UPDATE cron_jobs SET last_run_at = ?, next_run_at = ? WHERE id = ?`,
				lastRun, newNext, job.ID,
			); err != nil {
				releaseSlot()
				return dispatched, fmt.Errorf("update cron job %s: %w", job.ID, err)
			}
		}

		if s.runner == nil {
			releaseSlot()
			dispatched++
			continue
		}

		jobCopy := job
		go func() {
			var panicked bool
			defer func() {
				if r := recover(); r != nil {
					panicked = true
					log.Printf("cron job %s (%s) panicked: %v", jobCopy.ID, jobCopy.Name, r)
					touchHeartbeat(homeDir, false, s.nowFn())
				}
				s.mu.Lock()
				delete(s.activeJobs, jobCopy.ID)
				s.mu.Unlock()
				<-sem
				s.wg.Done()
			}()
			runErr := s.runner(ctx, jobCopy)
			if !panicked {
				touchHeartbeat(homeDir, runErr == nil, s.nowFn())
			}
		}()
		dispatched++
	}
	return dispatched, nil
}

func parseTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}

// parseScheduleInterval parses Go durations (e.g. "5m", "1h") or "@hourly"/"@daily"/"@weekly"/"@every <dur>".
func parseScheduleInterval(sched string) (time.Duration, error) {
	switch sched {
	case "@hourly":
		return time.Hour, nil
	case "@daily":
		return 24 * time.Hour, nil
	case "@weekly":
		return 7 * 24 * time.Hour, nil
	}
	if len(sched) > 7 && sched[:7] == "@every " {
		d, err := time.ParseDuration(sched[7:])
		if err != nil || d <= 0 {
			return 0, fmt.Errorf("invalid @every duration %q", sched[7:])
		}
		return d, nil
	}
	if d, err := time.ParseDuration(sched); err == nil && d > 0 {
		return d, nil
	}
	return 0, fmt.Errorf("unsupported schedule %q", sched)
}
