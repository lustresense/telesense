package learning

import (
	"context"
	"fmt"
	"sync"
)

// ForkTask describes a harness-agnostic background learning/reflection job.
type ForkTask struct {
	SessionID string
	ProjectID string
	Prompt    string
	Metadata  map[string]string
}

// ForkResult captures the output of a completed BackgroundFork run.
type ForkResult struct {
	Task   ForkTask
	Output string
	Err    error
}

// BackgroundFork defines a harness-agnostic interface for running async background tasks.
type BackgroundFork interface {
	Run(ctx context.Context, task ForkTask) (string, error)
}

// BackgroundForkFunc adapts a plain function to BackgroundFork.
type BackgroundForkFunc func(ctx context.Context, task ForkTask) (string, error)

func (f BackgroundForkFunc) Run(ctx context.Context, task ForkTask) (string, error) {
	if f == nil {
		return "", nil
	}
	return f(ctx, task)
}

// ForkRunner executes BackgroundFork tasks asynchronously with bounded concurrency.
type ForkRunner struct {
	fork BackgroundFork
	sem  chan struct{}
	wg   sync.WaitGroup

	mu      sync.Mutex
	results []ForkResult
}

// NewForkRunner creates a ForkRunner bounded by maxConcurrent (defaults to 2 if <= 0).
func NewForkRunner(fork BackgroundFork, maxConcurrent int) *ForkRunner {
	if maxConcurrent <= 0 {
		maxConcurrent = 2
	}
	return &ForkRunner{
		fork: fork,
		sem:  make(chan struct{}, maxConcurrent),
	}
}

// Submit schedules task to run in the background without blocking the caller's turn.
func (r *ForkRunner) Submit(ctx context.Context, task ForkTask) error {
	if r.fork == nil {
		return fmt.Errorf("learning: nil BackgroundFork")
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		select {
		case r.sem <- struct{}{}:
			defer func() { <-r.sem }()
		case <-ctx.Done():
			r.record(ForkResult{Task: task, Err: ctx.Err()})
			return
		}
		out, err := r.fork.Run(ctx, task)
		r.record(ForkResult{Task: task, Output: out, Err: err})
	}()
	return nil
}

// Wait blocks until all submitted background fork tasks finish.
func (r *ForkRunner) Wait() {
	r.wg.Wait()
}

// Results returns a copy of all completed ForkResults.
func (r *ForkRunner) Results() []ForkResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]ForkResult, len(r.results))
	copy(out, r.results)
	return out
}

const maxForkResults = 100

func (r *ForkRunner) record(res ForkResult) {
	r.mu.Lock()
	if len(r.results) >= maxForkResults {
		keep := maxForkResults - 1
		next := make([]ForkResult, keep+1)
		copy(next, r.results[len(r.results)-keep:])
		next[keep] = res
		r.results = next
	} else {
		r.results = append(r.results, res)
	}
	r.mu.Unlock()
}
