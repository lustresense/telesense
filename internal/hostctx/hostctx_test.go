package hostctx

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDetectKinds(t *testing.T) {
	emptyRead := func(string) ([]byte, error) { return nil, os.ErrNotExist }
	emptyEnv := func(string) string { return "" }

	if got := detectFrom("windows", "amd64", emptyEnv, emptyRead).Kind; got != HostWindowsNative {
		t.Fatalf("expected windows-native, got %s", got)
	}
	if got := detectFrom("darwin", "arm64", emptyEnv, emptyRead).Kind; got != HostDarwin {
		t.Fatalf("expected darwin, got %s", got)
	}
	wslEnv := func(k string) string {
		if k == "WSL_DISTRO_NAME" {
			return "Ubuntu"
		}
		return ""
	}
	if got := detectFrom("linux", "amd64", wslEnv, emptyRead).Kind; got != HostWSL {
		t.Fatalf("expected wsl from env, got %s", got)
	}
	wslRead := func(p string) ([]byte, error) {
		if p == "/proc/version" {
			return []byte("Linux version 5.15.153.1-microsoft-standard-WSL2"), nil
		}
		return nil, os.ErrNotExist
	}
	if got := detectFrom("linux", "amd64", emptyEnv, wslRead).Kind; got != HostWSL {
		t.Fatalf("expected wsl from /proc/version, got %s", got)
	}
	if got := detectFrom("linux", "amd64", emptyEnv, emptyRead).Kind; got != HostLinuxVPS {
		t.Fatalf("expected linux-vps when headless, got %s", got)
	}
	localEnv := func(k string) string {
		if k == "DISPLAY" {
			return ":0"
		}
		return ""
	}
	if got := detectFrom("linux", "amd64", localEnv, emptyRead).Kind; got != HostLinuxLocal {
		t.Fatalf("expected linux-local with display, got %s", got)
	}
}

func TestFormatRuntimeBlock(t *testing.T) {
	block := FormatRuntimeBlock("/tmp/project")
	for _, want := range []string{"## Runtime Context", "Host:", "/tmp/project", "TimeZone:"} {
		if !strings.Contains(block, want) {
			t.Fatalf("expected %q in runtime block:\n%s", want, block)
		}
	}
	if strings.Contains(block, "Local Time:") {
		t.Fatalf("FormatRuntimeBlock must NOT include volatile Local Time:\n%s", block)
	}
	ts := FormatTurnTimestamp(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	if !strings.Contains(ts, "Local Time: 2026-12-28T12:00:00Z") {
		t.Fatalf("unexpected FormatTurnTimestamp output: %q", ts)
	}
}

func TestSingleInstanceLock(t *testing.T) {
	dir := t.TempDir()
	lock1, err := Acquire(dir)
	if err != nil {
		t.Fatalf("first Acquire failed: %v", err)
	}
	defer func() { _ = lock1.Release() }()

	_, err = Acquire(dir)
	if !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("expected ErrAlreadyRunning, got %v", err)
	}

	if err := lock1.Release(); err != nil {
		t.Fatalf("Release failed: %v", err)
	}
	// Idempotent release
	if err := lock1.Release(); err != nil {
		t.Fatalf("second Release failed: %v", err)
	}

	// Lock file must still exist on Unix (never unlinked)
	lockFile := filepath.Join(dir, "telesense.lock")
	if _, err := os.Stat(lockFile); err != nil {
		t.Fatalf("expected lock file to persist after Release: %v", err)
	}

	// Re-acquire must succeed
	lock2, err := Acquire(dir)
	if err != nil {
		t.Fatalf("re-Acquire after Release failed: %v", err)
	}
	_ = lock2.Release()
}
