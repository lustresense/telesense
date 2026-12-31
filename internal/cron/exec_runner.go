package cron

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/lustresense/telesense/internal/store"
)

const (
	// MaxCronOutputBytes caps stdout/stderr captured from a cron command.
	MaxCronOutputBytes = 512 * 1024
	// DefaultExecTimeout is the per-job timeout enforced by NewExecRunner.
	DefaultExecTimeout = 5 * time.Minute
	maxStderrTailRunes = 400
)

type cappedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newCappedBuffer(limit int) *cappedBuffer {
	if limit <= 0 {
		limit = MaxCronOutputBytes
	}
	return &cappedBuffer{limit: limit}
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if b.buf.Len() >= b.limit {
		b.truncated = true
		return n, nil
	}
	rem := b.limit - b.buf.Len()
	if len(p) > rem {
		_, _ = b.buf.Write(p[:rem])
		b.truncated = true
	} else {
		_, _ = b.buf.Write(p)
	}
	return n, nil
}

func (b *cappedBuffer) String() string {
	s := b.buf.String()
	if b.truncated {
		return s + "\n...[truncated]"
	}
	return s
}

func (b *cappedBuffer) Bytes() []byte {
	return []byte(b.String())
}

// NewExecRunner returns a JobRunner that executes shell commands with a 5-minute timeout,
// process-group termination on cancel/timeout, capped 512 KiB stdout/stderr buffers,
// and redacted stderr tail on error.
func NewExecRunner(homeDir string, redactFn func(string) string) JobRunner {
	return func(ctx context.Context, job store.CronJob) error {
		cmdStr := strings.TrimSpace(job.Command)
		if cmdStr == "" {
			return fmt.Errorf("cron job %s: empty command", job.ID)
		}
		tctx, cancel := context.WithTimeout(ctx, DefaultExecTimeout)
		defer cancel()

		shellBin, shellArgs := cronShellCommand(cmdStr)
		cmd := exec.CommandContext(tctx, shellBin, shellArgs...)
		if homeDir != "" {
			cmd.Dir = homeDir
		}
		cmd.Env = buildCronEnv(os.Environ(), homeDir)
		configureCronCmd(cmd)

		stdout := newCappedBuffer(MaxCronOutputBytes)
		stderr := newCappedBuffer(MaxCronOutputBytes)
		cmd.Stdout = stdout
		cmd.Stderr = stderr

		err := cmd.Run()
		if err == nil {
			return nil
		}

		tail := strings.TrimSpace(stderr.String())
		if tail == "" {
			tail = err.Error()
		}
		if redactFn != nil {
			tail = redactFn(tail)
		}
		runes := []rune(tail)
		if len(runes) > maxStderrTailRunes {
			tail = string(runes[len(runes)-maxStderrTailRunes:])
		}
		if tctx.Err() == context.DeadlineExceeded {
			return fmt.Errorf("cron job %s timed out after %s: %s", job.ID, DefaultExecTimeout, tail)
		}
		return fmt.Errorf("cron job %s failed (%v): %s", job.ID, err, tail)
	}
}

var cronSensitiveEnvKeys = map[string]bool{
	"TELESENSE_BOT_TOKEN":    true,
	"TELEGRAM_BOT_TOKEN":     true,
	"TELESENSE_MASTER_KEY":   true,
	"TELESENSE_MCP_TOKEN":    true,
	"TELESENSE_WORKER_TOKEN": true,
	"TELESENSE_TOKEN":        true,
}

func isSensitiveCronEnvKey(upper string) bool {
	if cronSensitiveEnvKeys[upper] {
		return true
	}
	for _, suffix := range []string{"_TOKEN", "_API_KEY", "_SECRET", "_PASSWORD", "_PASSWD", "_CREDENTIAL", "_CREDENTIALS", "_PRIVATE_KEY"} {
		if strings.HasSuffix(upper, suffix) {
			return true
		}
	}
	return false
}

func buildCronEnv(env []string, homeDir string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		key, _, _ := strings.Cut(kv, "=")
		upper := strings.ToUpper(key)
		if isSensitiveCronEnvKey(upper) {
			continue
		}
		if homeDir != "" && upper == "TELESENSE_HOME" {
			continue
		}
		out = append(out, kv)
	}
	if homeDir != "" {
		out = append(out, "TELESENSE_HOME="+homeDir)
	}
	return out
}

// writeAtomicFile writes data to path via a temp file + rename in the same directory.
func writeAtomicFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// touchHeartbeat atomically updates cron_heartbeat and, on success, cron_last_success
// under homeDir.
func touchHeartbeat(homeDir string, success bool, now time.Time) {
	if strings.TrimSpace(homeDir) == "" {
		return
	}
	stamp := []byte(now.UTC().Format(time.RFC3339) + "\n")
	_ = writeAtomicFile(filepath.Join(homeDir, "cron_heartbeat"), stamp, 0o600)
	if success {
		_ = writeAtomicFile(filepath.Join(homeDir, "cron_last_success"), stamp, 0o600)
	}
}
