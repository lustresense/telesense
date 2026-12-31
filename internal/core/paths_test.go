package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveHomeDirForExe_PrecedenceAndPortable(t *testing.T) {
	installDir := t.TempDir()
	fakeExe := filepath.Join(installDir, "telesense.exe")
	fallbackUserHome := t.TempDir()

	t.Setenv("HOME", fallbackUserHome)
	t.Setenv("USERPROFILE", fallbackUserHome)
	t.Setenv("TELESENSE_HOME", "")

	// 1. Default fallback when no marker or co-located .telesense exists.
	got, err := ResolveHomeDirForExe(fakeExe)
	if err != nil {
		t.Fatalf("fallback resolve: %v", err)
	}
	wantFallback := filepath.Join(fallbackUserHome, ".telesense")
	if got != wantFallback {
		t.Fatalf("expected fallback %q, got %q", wantFallback, got)
	}

	// 2. Co-located .telesense directory next to executable takes priority over fallback.
	coLocated := filepath.Join(installDir, ".telesense")
	if err := os.MkdirAll(coLocated, 0o700); err != nil {
		t.Fatalf("mkdir co-located: %v", err)
	}
	got, err = ResolveHomeDirForExe(fakeExe)
	if err != nil {
		t.Fatalf("co-located resolve: %v", err)
	}
	if got != coLocated {
		t.Fatalf("expected co-located %q, got %q", coLocated, got)
	}

	// 3. telesense.home marker with relative path overrides co-located .telesense.
	markerPath := filepath.Join(installDir, PortableHomeMarkerFile)
	if err := os.WriteFile(markerPath, []byte("# comment\n  custom-data \n"), 0o600); err != nil {
		t.Fatalf("write marker: %v", err)
	}
	got, err = ResolveHomeDirForExe(fakeExe)
	if err != nil {
		t.Fatalf("marker resolve: %v", err)
	}
	wantMarker := filepath.Join(installDir, "custom-data")
	if got != wantMarker {
		t.Fatalf("expected marker %q, got %q", wantMarker, got)
	}

	// 4. TELESENSE_HOME env var overrides everything.
	envHome := filepath.Join(t.TempDir(), "env-home")
	t.Setenv("TELESENSE_HOME", envHome)
	got, err = ResolveHomeDirForExe(fakeExe)
	if err != nil {
		t.Fatalf("env resolve: %v", err)
	}
	if got != envHome {
		t.Fatalf("expected env %q, got %q", envHome, got)
	}
}

func TestResolveHomeDirForExe_RejectsSymlinkMarker(t *testing.T) {
	installDir := t.TempDir()
	fakeExe := filepath.Join(installDir, "telesense.exe")
	fallbackUserHome := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "evil.txt")
	if err := os.WriteFile(outsideFile, []byte("/tmp/evil"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(installDir, PortableHomeMarkerFile)); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	t.Setenv("HOME", fallbackUserHome)
	t.Setenv("USERPROFILE", fallbackUserHome)
	t.Setenv("TELESENSE_HOME", "")

	got, err := ResolveHomeDirForExe(fakeExe)
	if err != nil {
		t.Fatalf("resolve with symlink marker: %v", err)
	}
	wantFallback := filepath.Join(fallbackUserHome, ".telesense")
	if got != wantFallback {
		t.Fatalf("symlink marker should be ignored, expected %q got %q", wantFallback, got)
	}
}
