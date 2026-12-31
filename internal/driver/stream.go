package driver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/lustresense/telesense/internal/core"
	"github.com/lustresense/telesense/internal/redact"
)

const (
	MaxScanLineBytes = 8 * 1024 * 1024 // 8 MiB max JSONL line (matches agy-tg)
	maxStderrBytes   = 64 * 1024       // 64 KiB bounded stderr tail
)

// EncodePromptFunc formats a prompt string into a single JSONL stdin frame.
type EncodePromptFunc func(prompt string) ([]byte, error)

// EncodeUIFunc formats a UI response into a single JSONL stdin frame.
type EncodeUIFunc func(requestID string, payload map[string]any) ([]byte, error)

// ProcessSession wraps a running exec.Cmd with thread-safe stdin, JSONL stdout parsing,
// bounded stderr tail capture, process-tree teardown, and optional Windows Job Object lifetime binding.
type ProcessSession struct {
	mu            sync.Mutex
	sessionID     string
	onSessionID   func(string)
	cmd           *exec.Cmd
	stdin         io.WriteCloser
	job           io.Closer
	cancel        context.CancelFunc
	done          chan struct{}
	turnDone      chan struct{}
	turnDoneOnce  sync.Once
	waitErr       error
	lastResult    *TurnEvent
	encodePrompt  EncodePromptFunc
	encodeUI      EncodeUIFunc
	closed        bool
	stoppedByUser bool
	activeTurn    bool
	lastUsed      time.Time

	stderrMu   sync.Mutex
	stderrBuf  []byte
	stderrDone chan struct{}
	exited     atomic.Bool
	redactor   *redact.Redactor
}

var sensitiveEnvKeys = map[string]bool{
	"TELESENSE_BOT_TOKEN":    true,
	"TELEGRAM_BOT_TOKEN":     true,
	"TELESENSE_MASTER_KEY":   true,
	"TELESENSE_MCP_TOKEN":    true,
	"TELESENSE_WORKER_TOKEN": true,
	"TELESENSE_TOKEN":        true,
}

func envKey(entry string) string {
	k, _, ok := strings.Cut(entry, "=")
	if !ok {
		return entry
	}
	return k
}

// SanitizeEnv strips sensitive bot/master/MCP/daemon tokens from base (unless
// explicitly passed in extra) and deduplicates keys keeping the last occurrence
// (case-insensitive on Windows).
func SanitizeEnv(base, extra []string) []string {
	return buildEnv(base, extra)
}

// buildEnv strips sensitive bot/master/MCP/daemon tokens from baseEnv (unless explicitly
// passed in extraEnv) and deduplicates keys keeping the last occurrence
// (case-insensitive on Windows).
func buildEnv(baseEnv, extraEnv []string) []string {
	return buildEnvForOS(baseEnv, extraEnv, runtime.GOOS == "windows")
}

func buildEnvForOS(baseEnv, extraEnv []string, caseInsensitive bool) []string {
	norm := func(k string) string {
		if caseInsensitive {
			return strings.ToUpper(k)
		}
		return k
	}
	// Preserve insertion order while letting later entries overwrite earlier ones.
	type envEntry struct {
		key string
		raw string
	}
	indexByKey := make(map[string]int, len(baseEnv)+len(extraEnv))
	entries := make([]envEntry, 0, len(baseEnv)+len(extraEnv))

	add := func(raw string, filterSensitive bool) {
		k := envKey(raw)
		if filterSensitive && sensitiveEnvKeys[strings.ToUpper(k)] {
			return
		}
		nk := norm(k)
		if idx, exists := indexByKey[nk]; exists {
			entries[idx] = envEntry{key: k, raw: raw}
		} else {
			indexByKey[nk] = len(entries)
			entries = append(entries, envEntry{key: k, raw: raw})
		}
	}

	for _, e := range baseEnv {
		add(e, true)
	}
	for _, e := range extraEnv {
		add(e, false)
	}

	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.raw)
	}
	return out
}

// StartProcessSession launches cmd, attaches process-tree isolation, streams JSONL lines
// through parseFn into sink, and returns a SessionHandle.
func StartProcessSession(
	ctx context.Context,
	binaryPath string,
	args []string,
	req SpawnRequest,
	parseFn func([]byte) ([]TurnEvent, error),
	encodePrompt EncodePromptFunc,
	encodeUI EncodeUIFunc,
	sink AbsorbSink,
) (*ProcessSession, error) {
	if binaryPath == "" {
		return nil, fmt.Errorf("driver: binary path is required")
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, req.Timeout)
	} else {
		runCtx, cancel = context.WithCancel(ctx)
	}

	cmd := exec.CommandContext(runCtx, binaryPath, args...)
	if req.Workdir != "" {
		cmd.Dir = req.Workdir
	}
	cmd.Env = buildEnv(os.Environ(), req.ExtraEnv)
	ConfigureProcess(cmd)
	cmd.WaitDelay = 3 * time.Second

	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("driver: stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		cancel()
		return nil, fmt.Errorf("driver: stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		cancel()
		return nil, fmt.Errorf("driver: stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		cancel()
		return nil, fmt.Errorf("driver: start %s: %w", binaryPath, err)
	}

	job, _ := AttachJobObject(cmd.Process.Pid)

	ps := &ProcessSession{
		sessionID:    strings.TrimSpace(req.SessionID),
		onSessionID:  req.OnSessionID,
		cmd:          cmd,
		stdin:        stdin,
		job:          job,
		cancel:       cancel,
		done:         make(chan struct{}),
		turnDone:     make(chan struct{}),
		stderrDone:   make(chan struct{}),
		encodePrompt: encodePrompt,
		encodeUI:     encodeUI,
		lastUsed:     time.Now(),
		redactor:     redact.NewRedactor(),
	}

	go ps.readStderr(stderr)

	go func() {
		defer close(ps.done)
		reader := bufio.NewReaderSize(stdout, 64*1024)
		for {
			rawLine, exceeded, readErr := readLineBounded(reader, MaxScanLineBytes)
			if exceeded {
				continue
			}
			line := bytes.TrimSpace(rawLine)
			if len(line) > 0 {
				events, parseErr := parseFn(line)
				if parseErr != nil {
					ps.mu.Lock()
					ps.lastUsed = time.Now()
					ps.mu.Unlock()
					evt := TurnEvent{
						Type:         EventError,
						IsError:      true,
						ErrorMessage: parseErr.Error(),
						Timestamp:    time.Now().UTC(),
						Raw:          string(line),
					}
					if sink != nil {
						sink.OnEvent(runCtx, evt)
					}
				} else {
					for _, evt := range events {
						if evt.Timestamp.IsZero() {
							evt.Timestamp = time.Now().UTC()
						}
						var cb func(string)
						var newSID string
						ps.mu.Lock()
						ps.lastUsed = time.Now()
						if sid := strings.TrimSpace(evt.SessionID); sid != "" && sid != ps.sessionID {
							ps.sessionID = sid
							cb = ps.onSessionID
							newSID = sid
						}
						if evt.Type == EventTurnResult || evt.Type == EventTurnStopped || evt.Type == EventError {
							ps.activeTurn = false
							evCopy := evt
							ps.lastResult = &evCopy
						}
						ps.mu.Unlock()
						if cb != nil && newSID != "" {
							cb(newSID)
						}
						if sink != nil {
							sink.OnEvent(runCtx, evt)
						}
						if evt.Type == EventTurnResult || evt.Type == EventTurnStopped {
							ps.markTurnDone()
						}
					}
				}
			}
			if readErr != nil {
				break
			}
		}

		// Wait for stderr reader before cmd.Wait() per os/exec.StderrPipe contract.
		select {
		case <-ps.stderrDone:
		case <-time.After(1 * time.Second):
		}
		waitErr := cmd.Wait()
		ps.exited.Store(true)

		ps.mu.Lock()
		stopped := ps.stoppedByUser
		sid := ps.sessionID
		hadResult := ps.lastResult != nil
		ps.activeTurn = false
		if stopped {
			if !hadResult {
				ev := TurnEvent{
					Type:      EventTurnStopped,
					SessionID: sid,
					Timestamp: time.Now().UTC(),
				}
				ps.lastResult = &ev
			}
			ps.waitErr = nil
		} else if waitErr != nil {
			tail := ps.ErrTail()
			if tail != "" {
				ps.waitErr = fmt.Errorf("%w: %s", waitErr, tail)
			} else {
				ps.waitErr = waitErr
			}
		}
		ps.mu.Unlock()

		if stopped && !hadResult && sink != nil {
			sink.OnEvent(runCtx, TurnEvent{
				Type:      EventTurnStopped,
				SessionID: sid,
				Timestamp: time.Now().UTC(),
			})
		}

		if ps.job != nil {
			_ = ps.job.Close()
		}
	}()

	return ps, nil
}

func (s *ProcessSession) readStderr(r io.Reader) {
	defer close(s.stderrDone)
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			s.stderrMu.Lock()
			s.stderrBuf = append(s.stderrBuf, buf[:n]...)
			if len(s.stderrBuf) > maxStderrBytes {
				s.stderrBuf = append([]byte(nil), s.stderrBuf[len(s.stderrBuf)-maxStderrBytes:]...)
			}
			s.stderrMu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

// readLineBounded reads a single line up to maxBytes. If the line exceeds maxBytes,
// it drains bytes until the next newline and returns exceeded=true so the caller
// can discard the oversized frame without killing a warm session.
func readLineBounded(r *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var out []byte
	exceeded := false
	for {
		frag, err := r.ReadSlice('\n')
		if !exceeded {
			if len(out)+len(frag) <= maxBytes {
				out = append(out, frag...)
			} else {
				exceeded = true
				out = nil
			}
		}
		if err == nil {
			return bytes.TrimRight(out, "\r\n"), exceeded, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(out) > 0 || exceeded {
				return bytes.TrimRight(out, "\r\n"), exceeded, nil
			}
			return nil, false, io.EOF
		}
		return nil, exceeded, err
	}
}

// ErrTail returns a redacted short single-line tail (last 180 runes) of stderr for diagnostics.
func (s *ProcessSession) ErrTail() string {
	s.stderrMu.Lock()
	raw := string(s.stderrBuf)
	s.stderrMu.Unlock()
	return cleanTailSingleLine(s.redactor, raw, 180)
}

func cleanTailSingleLine(r *redact.Redactor, raw string, maxRunes int) string {
	if r != nil {
		raw = r.RedactString(raw)
	}
	raw = strings.Join(strings.Fields(raw), " ")
	if maxRunes <= 0 || utf8.RuneCountInString(raw) <= maxRunes {
		return raw
	}
	runes := []rune(raw)
	return string(runes[len(runes)-maxRunes:])
}

func (s *ProcessSession) SessionID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessionID
}

// HasActiveTurn reports whether a turn is currently active on this session.
func (s *ProcessSession) HasActiveTurn() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeTurn
}

// IdleDuration returns time elapsed since the last activity on this session.
func (s *ProcessSession) IdleDuration() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastUsed.IsZero() {
		return 0
	}
	return time.Since(s.lastUsed)
}

// TouchActivity refreshes the session's last-activity timestamp.
func (s *ProcessSession) TouchActivity() {
	s.mu.Lock()
	s.lastUsed = time.Now()
	s.mu.Unlock()
}

func (s *ProcessSession) LastResult() *TurnEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastResult == nil {
		return nil
	}
	cp := *s.lastResult
	return &cp
}

func (s *ProcessSession) SendPrompt(ctx context.Context, prompt string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.encodePrompt == nil {
		return fmt.Errorf("driver: session does not support interactive prompts")
	}
	frame, err := s.encodePrompt(prompt)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.activeTurn = true
	s.lastResult = nil
	s.lastUsed = time.Now()
	s.mu.Unlock()
	if err := s.writeLine(frame); err != nil {
		s.mu.Lock()
		s.activeTurn = false
		s.mu.Unlock()
		return err
	}
	return nil
}

func (s *ProcessSession) RespondUI(ctx context.Context, requestID string, payload map[string]any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.encodeUI == nil {
		return fmt.Errorf("driver: session does not support UI responses")
	}
	frame, err := s.encodeUI(requestID, payload)
	if err != nil {
		return err
	}
	return s.writeLine(frame)
}

func (s *ProcessSession) writeLine(frame []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.stdin == nil {
		return fmt.Errorf("driver: session stdin is closed")
	}
	if len(frame) == 0 || frame[len(frame)-1] != '\n' {
		frame = append(append([]byte(nil), frame...), '\n')
	}
	_, err := s.stdin.Write(frame)
	return err
}

func (s *ProcessSession) Wait(ctx context.Context) error {
	select {
	case <-s.done:
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.waitErr
	case <-ctx.Done():
		_ = s.Cancel()
		return ctx.Err()
	}
}

func (s *ProcessSession) markTurnDone() {
	s.turnDoneOnce.Do(func() { close(s.turnDone) })
}

// WaitTurn blocks until the current turn emits EventTurnResult or EventTurnStopped,
// the process exits, or ctx is canceled. Unlike Wait, it returns immediately when a
// persistent streaming CLI finishes a turn without exiting.
func (s *ProcessSession) WaitTurn(ctx context.Context) error {
	select {
	case <-s.turnDone:
		return nil
	case <-s.done:
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.waitErr
	case <-ctx.Done():
		_ = s.Cancel()
		return ctx.Err()
	}
}

// StopByUser terminates the child process tree cleanly due to an explicit user stop.
// Exit emits EventTurnStopped instead of an error.
func (s *ProcessSession) StopByUser() error {
	s.mu.Lock()
	s.stoppedByUser = true
	s.mu.Unlock()
	return s.Cancel()
}

func (s *ProcessSession) Cancel() error {
	s.cancel()
	if s.exited.Load() {
		return nil
	}
	return KillProcessTree(s.cmd)
}

func (s *ProcessSession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	stdin := s.stdin
	s.stdin = nil
	s.mu.Unlock()

	if stdin != nil {
		_ = stdin.Close()
	}
	select {
	case <-s.done:
	case <-time.After(2 * time.Second):
		s.cancel()
		if !s.exited.Load() {
			_ = KillProcessTree(s.cmd)
		}
		select {
		case <-s.done:
		case <-time.After(5 * time.Second):
		}
	}
	s.cancel()
	if s.job != nil {
		_ = s.job.Close()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.waitErr
}

// CloseStdin signals EOF to a turn-per-process command that reads stdin once.
func (s *ProcessSession) CloseStdin() error {
	s.mu.Lock()
	stdin := s.stdin
	s.stdin = nil
	s.mu.Unlock()
	if stdin != nil {
		return stdin.Close()
	}
	return nil
}

// RunSingleTurn is a convenience helper for ModeTurnPerProcess drivers.
func RunSingleTurn(
	ctx context.Context,
	binaryPath string,
	args []string,
	req SpawnRequest,
	parseFn func([]byte) ([]TurnEvent, error),
	sink AbsorbSink,
) (*TurnEvent, error) {
	ps, err := StartProcessSession(ctx, binaryPath, args, req, parseFn, nil, nil, sink)
	if err != nil {
		return nil, err
	}
	_ = ps.CloseStdin()
	waitErr := ps.Wait(ctx)
	res := ps.LastResult()
	if waitErr != nil && res == nil {
		return nil, waitErr
	}
	if res == nil {
		res = &TurnEvent{
			Type:      EventTurnResult,
			SessionID: ps.SessionID(),
			Timestamp: time.Now().UTC(),
		}
	}
	return res, waitErr
}

// MarshalJSONLine encodes v as compact single-line JSON with trailing newline.
func MarshalJSONLine(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// ResolveBinary expands leading tilde paths, validates explicit paths via os.Stat
// (or exec.LookPath if bare name), and otherwise probes PATH (plus standard Windows
// AGY install paths when applicable).
func ResolveBinary(binaryPath, defaultName string) (string, error) {
	if trimmed := strings.TrimSpace(binaryPath); trimmed != "" {
		expanded := core.ExpandTilde(trimmed, "")
		if strings.ContainsAny(expanded, `/\`) || filepath.IsAbs(expanded) {
			info, err := os.Stat(expanded)
			if err != nil {
				return "", fmt.Errorf("driver: binary %q not found: %w", expanded, err)
			}
			if info.IsDir() {
				return "", fmt.Errorf("driver: binary %q is a directory", expanded)
			}
			return expanded, nil
		}
		p, err := exec.LookPath(expanded)
		if err != nil {
			return "", fmt.Errorf("driver: %s not found in PATH: %w", expanded, err)
		}
		return p, nil
	}
	if runtime.GOOS == "windows" && strings.EqualFold(defaultName, "agy") {
		for _, cand := range []string{"agy.exe", "agy.cmd", "agy"} {
			if p, err := exec.LookPath(cand); err == nil && strings.TrimSpace(p) != "" {
				return p, nil
			}
		}
		home := strings.TrimSpace(os.Getenv("USERPROFILE"))
		if home == "" {
			home = strings.TrimSpace(os.Getenv("HOME"))
		}
		localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		appData := strings.TrimSpace(os.Getenv("APPDATA"))
		var winCands []string
		if home != "" {
			winCands = append(winCands,
				filepath.Join(home, ".local", "bin", "agy.exe"),
				filepath.Join(home, ".antigravity", "bin", "agy.exe"),
			)
		}
		if localApp != "" {
			winCands = append(winCands,
				filepath.Join(localApp, "Programs", "Antigravity", "bin", "agy.exe"),
				filepath.Join(localApp, "Programs", "Antigravity", "bin", "agy.cmd"),
				filepath.Join(localApp, "Programs", "agy", "agy.exe"),
			)
		}
		if appData != "" {
			winCands = append(winCands, filepath.Join(appData, "npm", "agy.cmd"))
		}
		for _, p := range winCands {
			if info, err := os.Stat(p); err == nil && !info.IsDir() {
				return p, nil
			}
		}
	}
	p, err := exec.LookPath(defaultName)
	if err != nil {
		return "", fmt.Errorf("driver: %s not found in PATH: %w", defaultName, err)
	}
	return p, nil
}
