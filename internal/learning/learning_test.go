package learning

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNotesStore_ValidationAndAtomicWrite(t *testing.T) {
	home := t.TempDir()
	ns := NewNotesStore(home)

	for _, bad := range []string{"", "../evil", "UPPER", "has space", "-start", "a/b"} {
		if err := ns.UpdateNote(bad, "x", "y"); !errors.Is(err, ErrInvalidProjectID) {
			t.Fatalf("expected ErrInvalidProjectID for %q, got %v", bad, err)
		}
	}

	if err := ns.UpdateNote("alpha_1-beta", "# Alpha\nStatus: active\n", "init alpha"); err != nil {
		t.Fatal(err)
	}
	note, err := ns.ReadNote("alpha_1-beta")
	if err != nil || !strings.Contains(note, "Status: active") {
		t.Fatalf("unexpected note: %q (err=%v)", note, err)
	}
	idx, err := ns.ReadIndex()
	if err != nil || !strings.Contains(idx, "alpha_1-beta") {
		t.Fatalf("unexpected index: %q (err=%v)", idx, err)
	}
	cl, err := os.ReadFile(filepath.Join(home, "project-notes", "CHANGELOG.md"))
	if err != nil || !strings.Contains(string(cl), "init alpha") {
		t.Fatalf("unexpected changelog: %q (err=%v)", string(cl), err)
	}

	// Summary CR/LF must be stripped.
	if err := ns.UpdateNote("alpha_1-beta", "# Alpha\nUpdated\n", "line1\r\nline2"); err != nil {
		t.Fatal(err)
	}
	cl2, err := os.ReadFile(filepath.Join(home, "project-notes", "CHANGELOG.md"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cl2), "line1\r") || strings.Contains(string(cl2), "line1\nline2") {
		t.Fatalf("CRLF not stripped from changelog summary: %q", string(cl2))
	}

	// Content over 128 KiB must be rejected.
	if err := ns.UpdateNote("big_note", strings.Repeat("x", maxNoteContentBytes+1), "too big"); err == nil {
		t.Fatalf("expected oversized note content to be rejected")
	}

	// Symlink note target must be rejected via Lstat.
	outside := filepath.Join(t.TempDir(), "outside.md")
	_ = os.WriteFile(outside, []byte("secret"), 0o600)
	_ = os.Symlink(outside, ns.nowPath("sym_note"))
	if _, err := ns.ReadNote("sym_note"); err == nil {
		t.Fatalf("expected symlink ReadNote to be rejected")
	}
	if err := ns.UpdateNote("sym_note", "overwrite", "sym"); err == nil {
		t.Fatalf("expected symlink UpdateNote to be rejected")
	}
}

func TestImportFromHermes_NonDestructiveAndWarnings(t *testing.T) {
	hermes := t.TempDir()
	ts := t.TempDir()

	if err := os.MkdirAll(filepath.Join(hermes, "memories"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(hermes, "skills", "s1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(hermes, "project-notes", "NOW"), 0o700); err != nil {
		t.Fatal(err)
	}

	bigMem := strings.Repeat("m", MaxMemoryCharsWarning+50)
	bigUser := strings.Repeat("u", MaxUserCharsWarning+25)
	_ = os.WriteFile(filepath.Join(hermes, "SOUL.md"), []byte("soul"), 0o600)
	_ = os.WriteFile(filepath.Join(hermes, "memories", "MEMORY.md"), []byte(bigMem), 0o600)
	_ = os.WriteFile(filepath.Join(hermes, "memories", "USER.md"), []byte(bigUser), 0o600)
	_ = os.WriteFile(filepath.Join(hermes, "skills", "s1", "SKILL.md"), []byte("skill"), 0o600)
	_ = os.WriteFile(filepath.Join(hermes, "project-notes", "NOW", "demo.md"), []byte("note"), 0o600)

	// Pre-existing SOUL.md in destination should be preserved when overwrite=false.
	_ = os.WriteFile(filepath.Join(ts, "SOUL.md"), []byte("existing-soul"), 0o600)

	rep, err := ImportFromHermes(hermes, ts, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Warnings) != 2 {
		t.Fatalf("expected 2 warnings, got %v", rep.Warnings)
	}
	soulBytes, _ := os.ReadFile(filepath.Join(ts, "SOUL.md"))
	if string(soulBytes) != "existing-soul" {
		t.Fatalf("expected non-destructive skip of SOUL.md, got %q", string(soulBytes))
	}
	memBytes, _ := os.ReadFile(filepath.Join(ts, "memories", "MEMORY.md"))
	if len(memBytes) != len(bigMem) {
		t.Fatalf("expected no silent truncation of MEMORY.md: got %d, want %d", len(memBytes), len(bigMem))
	}
}

func TestImportFromHermes_SecurityExecAndByteWarnings(t *testing.T) {
	hermes := t.TempDir()
	ts := t.TempDir()

	// Create directories including hidden and sensitive ones.
	for _, rel := range []string{
		"memories",
		filepath.Join("skills", "s1"),
		filepath.Join("skills", "s1", ".git"),
		filepath.Join("skills", "s1", "secrets"),
		filepath.Join("skills", "s1", "sessions"),
		filepath.Join("project-notes", "NOW"),
	} {
		if err := os.MkdirAll(filepath.Join(hermes, rel), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// RULES.md must be imported.
	if err := os.WriteFile(filepath.Join(hermes, "RULES.md"), []byte("- Always verify"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Multi-byte UTF-8: rune count < MaxMemoryMDBytes/MaxUserMDBytes, byte count > limit.
	// 'é' is 2 bytes in UTF-8: 1200 runes = 2400 bytes (> 2200), 800 runes = 1600 bytes (> 1375).
	memMulti := strings.Repeat("é", 1200)
	usrMulti := strings.Repeat("é", 800)
	_ = os.WriteFile(filepath.Join(hermes, "memories", "MEMORY.md"), []byte(memMulti), 0o600)
	_ = os.WriteFile(filepath.Join(hermes, "memories", "USER.md"), []byte(usrMulti), 0o600)

	// Executable helper script vs regular file inside skills/.
	scriptPath := filepath.Join(hermes, "skills", "s1", "run.sh")
	_ = os.WriteFile(scriptPath, []byte("#!/bin/sh\necho ok\n"), 0o755)
	_ = os.WriteFile(filepath.Join(hermes, "skills", "s1", "SKILL.md"), []byte("skill"), 0o644)

	// Hidden and sensitive files that must be skipped.
	_ = os.WriteFile(filepath.Join(hermes, "skills", "s1", ".git", "config"), []byte("gitcfg"), 0o600)
	_ = os.WriteFile(filepath.Join(hermes, "skills", "s1", ".env"), []byte("SECRET=1"), 0o600)
	_ = os.WriteFile(filepath.Join(hermes, "skills", "s1", ".env.local"), []byte("SECRET=2"), 0o600)
	_ = os.WriteFile(filepath.Join(hermes, "skills", "s1", "secrets", "key.pem"), []byte("key"), 0o600)
	_ = os.WriteFile(filepath.Join(hermes, "skills", "s1", "sessions", "s.json"), []byte("{}"), 0o600)
	_ = os.WriteFile(filepath.Join(hermes, "skills", "s1", "cache.db"), []byte("db"), 0o600)
	_ = os.WriteFile(filepath.Join(hermes, "skills", "s1", "state.sqlite3"), []byte("sql"), 0o600)
	_ = os.WriteFile(filepath.Join(hermes, "skills", "s1", "state.sqlite-wal"), []byte("wal"), 0o600)

	// Symlinks must be rejected/skipped (both top-level file and inside skills/).
	outside := filepath.Join(t.TempDir(), "outside.md")
	_ = os.WriteFile(outside, []byte("outside-secret"), 0o600)
	_ = os.Symlink(outside, filepath.Join(hermes, "SOUL.md"))
	_ = os.Symlink(outside, filepath.Join(hermes, "skills", "s1", "evil_link.md"))

	// Symlinked project-notes directory must be skipped.
	outsideDir := t.TempDir()
	_ = os.RemoveAll(filepath.Join(hermes, "project-notes"))
	_ = os.Symlink(outsideDir, filepath.Join(hermes, "project-notes"))

	rep, err := ImportFromHermes(hermes, ts, false)
	if err != nil {
		t.Fatal(err)
	}

	// RULES.md copied.
	if b, err := os.ReadFile(filepath.Join(ts, "RULES.md")); err != nil || string(b) != "- Always verify" {
		t.Fatalf("expected RULES.md imported, got %q (err=%v)", string(b), err)
	}

	// Byte-length warnings triggered even though rune counts were below limits.
	if len(rep.Warnings) != 2 {
		t.Fatalf("expected 2 byte-length warnings, got %v", rep.Warnings)
	}
	for _, w := range rep.Warnings {
		if !strings.Contains(w, "bytes") {
			t.Fatalf("expected warning to report bytes, got %q", w)
		}
	}

	// Exec bit preserved as 0o700 for run.sh and 0o600 for SKILL.md.
	shInfo, err := os.Stat(filepath.Join(ts, "skills", "s1", "run.sh"))
	if err != nil {
		t.Fatalf("expected run.sh copied: %v", err)
	}
	if shInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected run.sh perm 0700, got %04o", shInfo.Mode().Perm())
	}
	skInfo, err := os.Stat(filepath.Join(ts, "skills", "s1", "SKILL.md"))
	if err != nil {
		t.Fatalf("expected SKILL.md copied: %v", err)
	}
	if skInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected SKILL.md perm 0600, got %04o", skInfo.Mode().Perm())
	}

	// Verify none of the symlink/hidden/sensitive files were copied.
	for _, forbidden := range []string{
		"SOUL.md",
		filepath.Join("skills", "s1", "evil_link.md"),
		filepath.Join("skills", "s1", ".git", "config"),
		filepath.Join("skills", "s1", ".env"),
		filepath.Join("skills", "s1", ".env.local"),
		filepath.Join("skills", "s1", "secrets", "key.pem"),
		filepath.Join("skills", "s1", "sessions", "s.json"),
		filepath.Join("skills", "s1", "cache.db"),
		filepath.Join("skills", "s1", "state.sqlite3"),
		filepath.Join("skills", "s1", "state.sqlite-wal"),
		"project-notes",
	} {
		if _, err := os.Lstat(filepath.Join(ts, forbidden)); err == nil {
			t.Fatalf("forbidden path %s must NOT be copied", forbidden)
		}
	}

	// Verify skipped entries were recorded.
	skippedSet := make(map[string]bool, len(rep.Skipped))
	for _, s := range rep.Skipped {
		skippedSet[filepath.ToSlash(s)] = true
	}
	for _, expectedSkip := range []string{
		"SOUL.md",
		"project-notes",
		"skills/s1/evil_link.md",
		"skills/s1/.git",
		"skills/s1/.env",
		"skills/s1/.env.local",
		"skills/s1/secrets",
		"skills/s1/sessions",
		"skills/s1/cache.db",
		"skills/s1/state.sqlite3",
		"skills/s1/state.sqlite-wal",
	} {
		if !skippedSet[expectedSkip] {
			t.Fatalf("expected %q in report.Skipped, got %v", expectedSkip, rep.Skipped)
		}
	}
}

func TestForkRunner(t *testing.T) {
	runner := NewForkRunner(BackgroundForkFunc(func(_ context.Context, task ForkTask) (string, error) {
		return "done:" + task.ProjectID, nil
	}), 2)
	if err := runner.Submit(context.Background(), ForkTask{ProjectID: "p1"}); err != nil {
		t.Fatal(err)
	}
	runner.Wait()
	res := runner.Results()
	if len(res) != 1 || res[0].Output != "done:p1" || res[0].Err != nil {
		t.Fatalf("unexpected fork results: %+v", res)
	}
}

func TestForkRunnerCapsResults(t *testing.T) {
	runner := NewForkRunner(BackgroundForkFunc(func(_ context.Context, task ForkTask) (string, error) {
		return task.ProjectID, nil
	}), 4)
	for i := range maxForkResults + 25 {
		runner.record(ForkResult{Task: ForkTask{ProjectID: "p"}, Output: string(rune('a' + (i % 26)))})
	}
	res := runner.Results()
	if len(res) != maxForkResults {
		t.Fatalf("expected results capped at %d, got %d", maxForkResults, len(res))
	}
	// Verify latest recorded item is retained at the tail.
	runner.record(ForkResult{Task: ForkTask{ProjectID: "last"}, Output: "sentinel"})
	res = runner.Results()
	if len(res) != maxForkResults || res[len(res)-1].Output != "sentinel" {
		t.Fatalf("expected ring cap to keep latest result, got len=%d last=%+v", len(res), res[len(res)-1])
	}
}
