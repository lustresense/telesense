package driver

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBuildEnvFiltersSensitiveAndDeduplicates(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"FOO=old",
		"TELESENSE_BOT_TOKEN=secret1",
		"TELEGRAM_BOT_TOKEN=secret2",
		"TELESENSE_MASTER_KEY=secret3",
		"TELESENSE_MCP_TOKEN=secret4",
		"foo=lower",
	}
	extra := []string{
		"FOO=new",
		"TELESENSE_MCP_TOKEN=explicit",
	}

	gotUnix := buildEnvForOS(base, extra, false)
	for _, entry := range gotUnix {
		k := envKey(entry)
		if k == "TELESENSE_BOT_TOKEN" || k == "TELEGRAM_BOT_TOKEN" || k == "TELESENSE_MASTER_KEY" {
			t.Fatalf("sensitive env %q leaked into unix env: %v", k, gotUnix)
		}
	}
	if !slices.Contains(gotUnix, "TELESENSE_MCP_TOKEN=explicit") {
		t.Fatalf("explicit extraEnv override should be preserved: %v", gotUnix)
	}
	if !slices.Contains(gotUnix, "FOO=new") || slices.Contains(gotUnix, "FOO=old") {
		t.Fatalf("expected FOO=new deduplicated over FOO=old: %v", gotUnix)
	}
	if !slices.Contains(gotUnix, "foo=lower") {
		t.Fatalf("unix mode should be case-sensitive: %v", gotUnix)
	}

	gotWin := buildEnvForOS(base, extra, true)
	fooCount := 0
	for _, entry := range gotWin {
		if strings.EqualFold(envKey(entry), "FOO") {
			fooCount++
			if entry != "FOO=new" {
				t.Fatalf("windows dedup kept wrong entry %q: %v", entry, gotWin)
			}
		}
	}
	if fooCount != 1 {
		t.Fatalf("windows mode expected 1 FOO entry, got %d in %v", fooCount, gotWin)
	}
}

func TestSanitizeEnvStripsSensitiveKeys(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"HOME=/tmp/home",
		"TELESENSE_BOT_TOKEN=secret1",
		"TELEGRAM_BOT_TOKEN=secret2",
		"TELESENSE_MASTER_KEY=secret3",
		"TELESENSE_MCP_TOKEN=secret4",
		"TELESENSE_TOKEN=secret5",
	}

	got := SanitizeEnv(base, nil)
	sensitive := map[string]bool{
		"TELESENSE_BOT_TOKEN":  true,
		"TELEGRAM_BOT_TOKEN":   true,
		"TELESENSE_MASTER_KEY": true,
		"TELESENSE_MCP_TOKEN":  true,
		"TELESENSE_TOKEN":      true,
	}
	for _, entry := range got {
		k := strings.ToUpper(envKey(entry))
		if sensitive[k] {
			t.Fatalf("sensitive env %q leaked from SanitizeEnv: %v", k, got)
		}
	}
	if !slices.Contains(got, "PATH=/usr/bin") || !slices.Contains(got, "HOME=/tmp/home") {
		t.Fatalf("non-sensitive env entries dropped by SanitizeEnv: %v", got)
	}
}

func TestResolveBinary(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "does-not-exist")
	if _, err := ResolveBinary(missing, "fallback"); err == nil {
		t.Fatalf("expected error for missing explicit path")
	}
	if _, err := ResolveBinary(dir, "fallback"); err == nil {
		t.Fatalf("expected error for directory explicit path")
	}
	bin := filepath.Join(dir, "fakebin")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := ResolveBinary(bin, "fallback")
	if err != nil || got != bin {
		t.Fatalf("ResolveBinary(%q) = (%q, %v), want (%q, nil)", bin, got, err, bin)
	}
	if _, err := ResolveBinary("definitely-no-such-binary-xyz-999", "fallback"); err == nil {
		t.Fatalf("expected error for missing bare binary name")
	}
}

func TestStderrOpenGrandchildDoesNotDeadlockClose(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Grandchild inherits stderr and sleeps 15s; Wait/Close must return in ~1s instead of hanging.
	script := `echo '{"type":"result"}'; (sleep 15 >/dev/null 2>&1) & exit 0`
	parseFn := func(line []byte) ([]TurnEvent, error) {
		return []TurnEvent{{Type: EventTurnResult, Text: string(line)}}, nil
	}
	start := time.Now()
	ps, err := StartProcessSession(ctx, "/bin/sh", []string{"-c", script}, SpawnRequest{}, parseFn, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.Wait(ctx); err != nil {
		t.Fatalf("Wait error: %v", err)
	}
	if err := ps.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("Wait/Close took %v, expected bounded stderr wait", elapsed)
	}
	if !ps.exited.Load() {
		t.Fatalf("expected exited=true after Wait")
	}
	if err := ps.Cancel(); err != nil {
		t.Fatalf("Cancel after exit should be a no-op, got %v", err)
	}
}

func TestSendPromptResetsLastResult(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	encode := func(p string) ([]byte, error) { return []byte(p + "\n"), nil }
	ps, err := StartProcessSession(ctx, "/bin/cat", nil, SpawnRequest{}, func(b []byte) ([]TurnEvent, error) {
		return []TurnEvent{{Type: EventTurnResult, Text: string(b)}}, nil
	}, encode, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()

	// Seed a stale result.
	ps.mu.Lock()
	ps.lastResult = &TurnEvent{Type: EventTurnResult, Text: "stale"}
	ps.mu.Unlock()

	if err := ps.SendPrompt(ctx, "fresh"); err != nil {
		t.Fatalf("SendPrompt: %v", err)
	}
	if res := ps.LastResult(); res != nil && res.Text == "stale" {
		t.Fatalf("expected SendPrompt to clear stale lastResult, got %+v", res)
	}
}
