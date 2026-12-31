package hub

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lustresense/telesense/internal/redact"
	"github.com/lustresense/telesense/internal/store"
)

const (
	MinMaxWorkers     = 2
	MaxAllowedWorkers = 8
	DefaultMaxWorkers = 4

	MinChildTimeout = 30 * time.Second

	// StaleIdleThreshold is the quiet duration without a running tool before marking a worker stalling.
	// Matches Hermes agent/subagents/background.py (_STALE_IDLE_SECONDS).
	StaleIdleThreshold = 450 * time.Second
	// StaleInToolThreshold is the quiet duration while a tool is running before marking a worker stalling.
	// Matches Hermes agent/subagents/background.py (_STALE_IN_TOOL_SECONDS).
	StaleInToolThreshold = 1200 * time.Second

	activeStatTTL  = 30 * time.Minute
	maxActiveStats = 128

	EnvWorkerToken = "TELESENSE_WORKER_TOKEN"
	EnvWorkerDepth = "TELESENSE_WORKER_DEPTH"
)

// ErrNotVerified is returned when attempting to finalize/accept a task that is not in VERIFIED state.
var ErrNotVerified = errors.New("hub: cannot accept delegation before state is VERIFIED")

// ErrInvalidTransition is returned for disallowed 6-state transitions.
var ErrInvalidTransition = errors.New("hub: invalid delegation state transition")

// ErrInvalidWorkerEngine is returned when worker_engine is empty or not in the allowlist.
var ErrInvalidWorkerEngine = errors.New("hub: unsupported worker engine")

// ErrMaxDelegationDepth is returned when a nested worker (depth >= 1) attempts to delegate or issue a token.
var ErrMaxDelegationDepth = errors.New("hub: delegation depth limit reached")

// ErrInvalidDelegationSpec is returned when a DelegationSpec fails validation.
var ErrInvalidDelegationSpec = errors.New("hub: invalid delegation spec")

// DelegationSpec is the structured input contract for a delegated worker task.
type DelegationSpec struct {
	Goal         string          `json:"goal"`
	Context      string          `json:"context,omitempty"`
	Group        string          `json:"group,omitempty"`
	OutputSchema json.RawMessage `json:"output_schema,omitempty"`
}

// DelegationResult is the structured outcome contract returned by a delegated worker task.
type DelegationResult struct {
	Status          string   `json:"status"`
	ExitReason      string   `json:"exit_reason,omitempty"`
	Summary         string   `json:"summary,omitempty"`
	Error           string   `json:"error,omitempty"`
	FailureReason   string   `json:"failure_reason,omitempty"`
	Truncated       bool     `json:"truncated,omitempty"`
	DurationSeconds float64  `json:"duration_seconds,omitempty"`
	ToolTrace       []string `json:"tool_trace,omitempty"`
	SchemaValid     *bool    `json:"schema_valid,omitempty"`
	SchemaErrors    []string `json:"schema_errors,omitempty"`
}

var (
	placeholderGoalRe   = regexp.MustCompile(`(?i)^(?:todo\b|tbd\b|fixme\b|placeholder\b|example\b|task\s*\d+\b)`)
	templateMarkerAngle = regexp.MustCompile(`<[a-zA-Z][a-zA-Z0-9_\s-]*>`)
	templateMarkerBrace = regexp.MustCompile(`\{[a-zA-Z][a-zA-Z0-9_\s-]*\}`)
)

// ValidateDelegationSpec validates a DelegationSpec before spawning a worker.
func ValidateDelegationSpec(spec DelegationSpec, isBatch bool) error {
	goal := strings.TrimSpace(spec.Goal)
	if goal == "" {
		return fmt.Errorf("%w: empty goal", ErrInvalidDelegationSpec)
	}
	if placeholderGoalRe.MatchString(goal) {
		return fmt.Errorf("%w: placeholder goal %q", ErrInvalidDelegationSpec, goal)
	}
	if templateMarkerAngle.MatchString(goal) || templateMarkerBrace.MatchString(goal) {
		return fmt.Errorf("%w: unexpanded template marker in goal %q", ErrInvalidDelegationSpec, goal)
	}
	if isBatch && len([]rune(goal)) < 10 {
		return fmt.Errorf("%w: batch goal too short (%d chars, min 10)", ErrInvalidDelegationSpec, len([]rune(goal)))
	}
	if trimmedSchema := bytes.TrimSpace(spec.OutputSchema); len(trimmedSchema) > 0 {
		var schemaObj map[string]any
		if err := json.Unmarshal(trimmedSchema, &schemaObj); err != nil || schemaObj == nil {
			return fmt.Errorf("%w: output_schema must be a JSON object", ErrInvalidDelegationSpec)
		}
	}
	return nil
}

var allowedWorkerEngines = map[string]bool{
	"claude": true,
	"codex":  true,
	"gemini": true,
	"agy":    true,
	"omp":    true,
}

func currentWorkerDepth() int {
	raw := strings.TrimSpace(os.Getenv(EnvWorkerDepth))
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 1 // fail closed on malformed or negative depth
	}
	return n
}

// WorkerToken represents a short-lived capability token assigned to a delegated worker.
type WorkerToken struct {
	Token        string
	DelegationID string
	SessionID    string
	Depth        int
	ExpiresAt    time.Time
}

// ActiveDelegationStat tracks live execution statistics for an active delegated worker task.
type ActiveDelegationStat struct {
	DelegationID   string
	SessionID      string
	WorkerEngine   string
	Goal           string
	Status         string
	CurrentTool    string
	ToolCalls      int
	StartedAt      time.Time
	LastActivityAt time.Time
}

// WorkerManager manages delegated worker tasks with:
// - 6-state machine: PLANNED -> DELEGATED -> RETURNED -> VERIFIED -> ACCEPTED | BLOCKED
// - Concurrency semaphore bounded to [2..8] (default 4)
// - Short-lived per-worker tokens for MCP RO auto-downgrade
// - Parent verification gate on Finalize/Accept.
type WorkerManager struct {
	db           *store.DB
	maxWorkers   int
	sem          chan struct{}
	tokenTTL     time.Duration
	childTimeout time.Duration

	mu                 sync.RWMutex
	tokens             map[string]WorkerToken
	tokensByDelegation map[string]map[string]struct{}
	cancels            map[string]context.CancelFunc
	stopped            map[string]bool
	activeStats        map[string]*ActiveDelegationStat
}

// NewWorkerManager creates a WorkerManager with maxWorkers clamped to [2..8] (0 -> default 4).
func NewWorkerManager(db *store.DB, maxWorkers int) *WorkerManager {
	if maxWorkers <= 0 {
		maxWorkers = DefaultMaxWorkers
	}
	if maxWorkers < MinMaxWorkers {
		maxWorkers = MinMaxWorkers
	}
	if maxWorkers > MaxAllowedWorkers {
		maxWorkers = MaxAllowedWorkers
	}
	return &WorkerManager{
		db:                 db,
		maxWorkers:         maxWorkers,
		sem:                make(chan struct{}, maxWorkers),
		tokenTTL:           15 * time.Minute,
		tokens:             make(map[string]WorkerToken),
		tokensByDelegation: make(map[string]map[string]struct{}),
		cancels:            make(map[string]context.CancelFunc),
		stopped:            make(map[string]bool),
		activeStats:        make(map[string]*ActiveDelegationStat),
	}
}

// MaxWorkers returns the effective concurrency limit.
func (w *WorkerManager) MaxWorkers() int {
	return w.maxWorkers
}

// SetChildTimeout sets the optional timeout applied by WithChildTimeout.
// Values <= 0 disable the timeout (0); positive values are floored at MinChildTimeout (30s).
func (w *WorkerManager) SetChildTimeout(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if d <= 0 {
		w.childTimeout = 0
		return
	}
	if d < MinChildTimeout {
		w.childTimeout = MinChildTimeout
		return
	}
	w.childTimeout = d
}

// ChildTimeout returns the configured child timeout (0 means disabled).
func (w *WorkerManager) ChildTimeout() time.Duration {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.childTimeout
}

// WithChildTimeout wraps ctx with the configured childTimeout if > 0, or WithCancel otherwise.
func (w *WorkerManager) WithChildTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	d := w.ChildTimeout()
	if d > 0 {
		return context.WithTimeout(ctx, d)
	}
	return context.WithCancel(ctx)
}

// RegisterCancel registers a cancel function for an active delegated child.
func (w *WorkerManager) RegisterCancel(delegationID string, cancel context.CancelFunc) {
	if delegationID == "" || cancel == nil {
		return
	}
	w.mu.Lock()
	if w.stopped[delegationID] {
		delete(w.stopped, delegationID)
		w.mu.Unlock()
		cancel()
		return
	}
	prev := w.cancels[delegationID]
	w.cancels[delegationID] = cancel
	w.mu.Unlock()
	if prev != nil {
		prev()
	}
}

// Stop cancels and unregisters an active delegated child, revokes its tokens, and returns true if it was active.
func (w *WorkerManager) Stop(delegationID string) bool {
	w.mu.Lock()
	cancel, ok := w.cancels[delegationID]
	if ok {
		delete(w.cancels, delegationID)
	} else if delegationID != "" {
		w.stopped[delegationID] = true
	}
	delete(w.activeStats, delegationID)
	w.mu.Unlock()
	if ok && cancel != nil {
		cancel()
	}
	w.RevokeByDelegation(delegationID)
	return ok
}

// ListActive returns a sorted snapshot of active delegation IDs with registered cancel funcs.
func (w *WorkerManager) ListActive() []string {
	w.mu.RLock()
	out := make([]string, 0, len(w.cancels))
	for id := range w.cancels {
		out = append(out, id)
	}
	w.mu.RUnlock()
	sort.Strings(out)
	return out
}

func activeStatLastActivity(st *ActiveDelegationStat) time.Time {
	if !st.LastActivityAt.IsZero() {
		return st.LastActivityAt
	}
	return st.StartedAt
}

// evictActiveStatsLocked removes expired entries from activeStats. Caller must hold w.mu.Lock().
func (w *WorkerManager) evictActiveStatsLocked(now time.Time) {
	for id, st := range w.activeStats {
		last := activeStatLastActivity(st)
		if !last.IsZero() && now.Sub(last) > activeStatTTL {
			delete(w.activeStats, id)
		}
	}
}

// RecordDelegationStart initializes live statistics for an active delegation.
func (w *WorkerManager) RecordDelegationStart(delegationID, sessionID, workerEngine, goal string) {
	if delegationID == "" {
		return
	}
	now := time.Now().UTC()
	w.mu.Lock()
	w.evictActiveStatsLocked(now)
	if _, exists := w.activeStats[delegationID]; !exists {
		for len(w.activeStats) >= maxActiveStats {
			var oldestID string
			var oldestAt time.Time
			for id, st := range w.activeStats {
				last := activeStatLastActivity(st)
				if oldestID == "" || last.Before(oldestAt) || (last.Equal(oldestAt) && id < oldestID) {
					oldestID = id
					oldestAt = last
				}
			}
			if oldestID == "" {
				break
			}
			delete(w.activeStats, oldestID)
		}
	}
	w.activeStats[delegationID] = &ActiveDelegationStat{
		DelegationID:   delegationID,
		SessionID:      sessionID,
		WorkerEngine:   workerEngine,
		Goal:           goal,
		Status:         "running",
		StartedAt:      now,
		LastActivityAt: now,
	}
	w.mu.Unlock()
}

// RecordDelegationProgress updates the live activity timestamp, current tool, and tool call count.
func (w *WorkerManager) RecordDelegationProgress(delegationID, currentTool string, incCall bool) {
	if delegationID == "" {
		return
	}
	w.mu.Lock()
	if st, ok := w.activeStats[delegationID]; ok {
		st.LastActivityAt = time.Now().UTC()
		st.CurrentTool = currentTool
		if incCall {
			st.ToolCalls++
		}
	}
	w.mu.Unlock()
}

// ClearDelegationStat removes live statistics for a delegation.
func (w *WorkerManager) ClearDelegationStat(delegationID string) {
	if delegationID == "" {
		return
	}
	w.mu.Lock()
	delete(w.activeStats, delegationID)
	w.mu.Unlock()
}

// ListActiveStats returns a snapshot of active delegation statistics sorted by StartedAt ascending.
// Expired entries (inactive > 30m, falling back to StartedAt when LastActivityAt is zero) are evicted.
// Entries remain Status="running" until quiet >= StaleIdleThreshold (idle, no tool) or
// quiet >= StaleInToolThreshold (tool running), matching Hermes background.py.
func (w *WorkerManager) ListActiveStats() []ActiveDelegationStat {
	now := time.Now().UTC()
	w.mu.Lock()
	w.evictActiveStatsLocked(now)
	out := make([]ActiveDelegationStat, 0, len(w.activeStats))
	for _, st := range w.activeStats {
		cp := *st
		last := activeStatLastActivity(&cp)
		if !last.IsZero() {
			quiet := now.Sub(last)
			if (cp.CurrentTool == "" && quiet >= StaleIdleThreshold) ||
				(cp.CurrentTool != "" && quiet >= StaleInToolThreshold) {
				cp.Status = "stalling"
			}
		}
		out = append(out, cp)
	}
	w.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.Before(out[j].StartedAt)
		}
		return out[i].DelegationID < out[j].DelegationID
	})
	return out
}

// FormatSubagentFailureLine formats a single concise, user-facing failure or timeout line for a subagent
// (matching Hermes agent/subagents/progress.py). Secrets in goal and errText are redacted.
func FormatSubagentFailureLine(goal, status, errText string, durationSec float64) string {
	redactor := redact.NewRedactor()
	goal = redactor.RedactString(goal)
	errText = redactor.RedactString(errText)

	goalLabel := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(goal, "\r", " "), "\n", " "))
	if runes := []rune(goalLabel); len(runes) > 60 {
		goalLabel = string(runes[:57]) + "..."
	}
	goalPart := ""
	if goalLabel != "" {
		goalPart = fmt.Sprintf(" — %q", goalLabel)
	}
	elapsed := formatSubagentDuration(durationSec)
	if strings.EqualFold(strings.TrimSpace(status), "timeout") {
		after := ""
		if elapsed != "" {
			after = " after " + elapsed
		}
		return fmt.Sprintf("⚠️ Subagent timed out%s%s without finishing. Details: /agents, or ask me to retry it.", goalPart, after)
	}
	line := "⚠️ Subagent failed" + goalPart
	if elapsed != "" {
		line += " after " + elapsed
	}
	if reason := cleanSubagentErrorText(errText, 200); reason != "" {
		reason = strings.TrimRight(reason, ".")
		if reason != "" {
			line += ": " + reason
		}
	}
	return line + ". Details: /agents, or ask me to retry with a smaller task."
}

func formatSubagentDuration(seconds float64) string {
	if seconds <= 0 || math.IsNaN(seconds) || math.IsInf(seconds, 0) {
		return ""
	}
	if seconds >= 120 {
		return fmt.Sprintf("%d min", int(math.Round(seconds/60)))
	}
	return fmt.Sprintf("%ds", int(math.Round(seconds)))
}

func cleanSubagentErrorText(raw string, maxRunes int) string {
	var lines []string
	for _, ln := range strings.Split(raw, "\n") {
		if trimmed := strings.TrimSpace(ln); trimmed != "" {
			lines = append(lines, trimmed)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	line := lines[0]
	if strings.HasPrefix(line, "Traceback") {
		line = lines[len(lines)-1]
	}
	if runes := []rune(line); maxRunes > 3 && len(runes) > maxRunes {
		return string(runes[:maxRunes-3]) + "..."
	}
	return line
}

// Plan creates a new delegation in the PLANNED state.
func (w *WorkerManager) Plan(ctx context.Context, sessionID, parentTask, workerEngine, payload string) (*store.Delegation, error) {
	if currentWorkerDepth() >= 1 {
		return nil, ErrMaxDelegationDepth
	}
	engine := strings.ToLower(strings.TrimSpace(workerEngine))
	if !allowedWorkerEngines[engine] {
		return nil, fmt.Errorf("%w: %q", ErrInvalidWorkerEngine, workerEngine)
	}
	del := &store.Delegation{
		SessionID:    sessionID,
		ParentTask:   parentTask,
		WorkerEngine: engine,
		State:        store.DelegationPlanned,
		Payload:      payload,
	}
	if err := w.db.CreateDelegation(ctx, del); err != nil {
		return nil, fmt.Errorf("create delegation: %w", err)
	}
	return del, nil
}

// Acquire acquires a worker concurrency slot respecting ctx cancellation.
// Prefer AcquirePermit so release is idempotent and cannot over-release another worker's slot.
func (w *WorkerManager) Acquire(ctx context.Context) error {
	select {
	case w.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// AcquirePermit acquires a worker concurrency slot respecting ctx cancellation
// and returns an idempotent release function safe to call multiple times (e.g. via defer).
// This is the preferred API over Acquire/Release.
func (w *WorkerManager) AcquirePermit(ctx context.Context) (func(), error) {
	if err := w.Acquire(ctx); err != nil {
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(w.Release)
	}, nil
}

// TryAcquire attempts a non-blocking acquire of a worker concurrency slot.
// Prefer TryAcquirePermit so release is idempotent and cannot over-release another worker's slot.
func (w *WorkerManager) TryAcquire() bool {
	select {
	case w.sem <- struct{}{}:
		return true
	default:
		return false
	}
}

// TryAcquirePermit attempts a non-blocking acquire of a worker concurrency slot
// and returns an idempotent release function safe to call multiple times.
// This is the preferred API over TryAcquire/Release.
func (w *WorkerManager) TryAcquirePermit() (func(), bool) {
	if !w.TryAcquire() {
		return nil, false
	}
	var once sync.Once
	return func() {
		once.Do(w.Release)
	}, true
}

// Release releases a previously acquired worker concurrency slot.
// Calling Release more than once per Acquire/TryAcquire can release another worker's slot;
// prefer AcquirePermit or TryAcquirePermit instead.
func (w *WorkerManager) Release() {
	select {
	case <-w.sem:
	default:
	}
}

// IssueToken creates a short-lived worker token and returns env vars to inject into the child process.
func (w *WorkerManager) IssueToken(delegationID, sessionID string) (WorkerToken, []string, error) {
	if currentWorkerDepth() >= 1 {
		return WorkerToken{}, nil, ErrMaxDelegationDepth
	}
	if strings.TrimSpace(delegationID) == "" {
		return WorkerToken{}, nil, fmt.Errorf("%w: empty delegationID", ErrInvalidDelegationSpec)
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return WorkerToken{}, nil, fmt.Errorf("generate worker token: %w", err)
	}
	now := time.Now().UTC()
	tok := WorkerToken{
		Token:        "tsw_" + hex.EncodeToString(b),
		DelegationID: delegationID,
		SessionID:    sessionID,
		Depth:        1,
		ExpiresAt:    now.Add(w.tokenTTL),
	}
	w.mu.Lock()
	for k, existing := range w.tokens {
		if now.After(existing.ExpiresAt) {
			delete(w.tokens, k)
			if set := w.tokensByDelegation[existing.DelegationID]; set != nil {
				delete(set, k)
				if len(set) == 0 {
					delete(w.tokensByDelegation, existing.DelegationID)
				}
			}
		}
	}
	w.tokens[tok.Token] = tok
	if w.tokensByDelegation[delegationID] == nil {
		w.tokensByDelegation[delegationID] = make(map[string]struct{})
	}
	w.tokensByDelegation[delegationID][tok.Token] = struct{}{}
	w.mu.Unlock()

	env := []string{
		EnvWorkerToken + "=" + tok.Token,
		EnvWorkerDepth + "=1",
	}
	return tok, env, nil
}

// ValidateWorkerToken checks whether token is an active, unexpired worker token
// using constant-time comparison to avoid timing side-channels.
func (w *WorkerManager) ValidateWorkerToken(token string) (WorkerToken, bool) {
	if token == "" {
		return WorkerToken{}, false
	}
	w.mu.RLock()
	var (
		matched    WorkerToken
		matchedKey string
		found      bool
	)
	for k, tok := range w.tokens {
		if subtle.ConstantTimeCompare([]byte(k), []byte(token)) == 1 {
			matched = tok
			matchedKey = k
			found = true
			break
		}
	}
	w.mu.RUnlock()
	if !found {
		return WorkerToken{}, false
	}
	if time.Now().UTC().After(matched.ExpiresAt) {
		w.RevokeToken(matchedKey)
		return WorkerToken{}, false
	}
	return matched, true
}

// RevokeToken invalidates a worker token immediately.
func (w *WorkerManager) RevokeToken(token string) {
	w.mu.Lock()
	if tok, ok := w.tokens[token]; ok {
		delete(w.tokens, token)
		if set := w.tokensByDelegation[tok.DelegationID]; set != nil {
			delete(set, token)
			if len(set) == 0 {
				delete(w.tokensByDelegation, tok.DelegationID)
			}
		}
	}
	w.mu.Unlock()
}

// RevokeByDelegation invalidates all active tokens issued for delegationID.
func (w *WorkerManager) RevokeByDelegation(delegationID string) {
	if delegationID == "" {
		return
	}
	w.mu.Lock()
	if set := w.tokensByDelegation[delegationID]; set != nil {
		for tok := range set {
			delete(w.tokens, tok)
		}
		delete(w.tokensByDelegation, delegationID)
	}
	w.mu.Unlock()
}

// GetDelegation retrieves a delegation record by ID.
func (w *WorkerManager) GetDelegation(ctx context.Context, id string) (*store.Delegation, error) {
	del := &store.Delegation{}
	err := w.db.SQL().QueryRowContext(ctx,
		`SELECT id, session_id, parent_task, worker_engine, state, payload, result, created_at, updated_at
		 FROM delegations WHERE id = ?`, id,
	).Scan(&del.ID, &del.SessionID, &del.ParentTask, &del.WorkerEngine, &del.State, &del.Payload, &del.Result, &del.CreatedAt, &del.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return del, nil
}

// Transition validates and applies a 6-state transition on a delegation atomically.
func (w *WorkerManager) Transition(ctx context.Context, id, nextState, result string) error {
	cur, err := w.GetDelegation(ctx, id)
	if err != nil {
		return fmt.Errorf("get delegation %s: %w", id, err)
	}
	if !isAllowedTransition(cur.State, nextState) {
		return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, cur.State, nextState)
	}
	if err := w.db.UpdateDelegationStateIf(ctx, id, cur.State, nextState, result); err != nil {
		return fmt.Errorf("update delegation state: %w", err)
	}
	if nextState == store.DelegationBlocked || nextState == store.DelegationAccepted {
		w.ClearDelegationStat(id)
	}
	if nextState == store.DelegationBlocked {
		w.RevokeByDelegation(id)
	}
	return nil
}

// Finalize enforces the parent verification gate: only VERIFIED delegations may transition to ACCEPTED.
func (w *WorkerManager) Finalize(ctx context.Context, id, finalResult string) error {
	cur, err := w.GetDelegation(ctx, id)
	if err != nil {
		return fmt.Errorf("get delegation %s: %w", id, err)
	}
	if cur.State != store.DelegationVerified {
		return fmt.Errorf("%w: current state is %s", ErrNotVerified, cur.State)
	}
	if err := w.db.UpdateDelegationStateIf(ctx, id, store.DelegationVerified, store.DelegationAccepted, finalResult); err != nil {
		return err
	}
	w.ClearDelegationStat(id)
	w.RevokeByDelegation(id)
	return nil
}

func isAllowedTransition(from, to string) bool {
	if to == store.DelegationBlocked {
		return from != store.DelegationAccepted && from != store.DelegationBlocked
	}
	switch from {
	case store.DelegationPlanned:
		return to == store.DelegationDelegated
	case store.DelegationDelegated:
		return to == store.DelegationReturned
	case store.DelegationReturned:
		return to == store.DelegationVerified
	case store.DelegationVerified:
		return to == store.DelegationAccepted
	default:
		return false
	}
}
