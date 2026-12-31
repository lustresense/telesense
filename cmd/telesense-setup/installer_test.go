package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/lustresense/telesense/internal/core"
)

func TestNormalizeInstallDir(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: `D:\`, want: `D:\TeleSense`},
		{in: `D:`, want: `D:\TeleSense`},
		{in: `D:\Apps\TeleSense\`, want: `D:\Apps\TeleSense`},
		{in: `D:/MyApps/TeleSense`, want: `D:\MyApps\TeleSense`},
		{in: `D:\Apps\..\Evil`, wantErr: true},
		{in: ``, wantErr: true},
		{in: `relative/path`, wantErr: true},
		{in: `/`, wantErr: true},
	}
	for _, tc := range cases {
		got, err := NormalizeInstallDir(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("NormalizeInstallDir(%q): expected error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("NormalizeInstallDir(%q): unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizeInstallDir(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestInstall_PortableZeroCTrashLayout(t *testing.T) {
	targetDir := filepath.Join(t.TempDir(), "TeleSense")
	fallbackHome := t.TempDir()
	t.Setenv("HOME", fallbackHome)
	t.Setenv("USERPROFILE", fallbackHome)
	t.Setenv("TELESENSE_HOME", "")

	var lastPct int
	res, err := Install(InstallOptions{
		InstallDir: targetDir,
		CLIBinary:  []byte("fake-cli-exe"),
		AppBinary:  []byte("fake-app-exe"),
		SelfBinary: []byte("fake-setup-exe"),
	}, func(pct int, _ string) {
		lastPct = pct
	})
	if err != nil {
		t.Fatalf("Install failed: %v", err)
	}
	if lastPct != 100 {
		t.Fatalf("expected progress 100, got %d", lastPct)
	}

	// Verify all files exist inside targetDir.
	for _, p := range []string{
		res.CLIPath,
		res.AppPath,
		res.MarkerPath,
		res.UninstallPath,
		filepath.Join(res.DataDir, "memories"),
		filepath.Join(res.DataDir, "skills"),
		filepath.Join(res.DataDir, "logs"),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected installed path %s: %v", p, err)
		}
	}

	// Verify portable resolution resolves to <targetDir>/.telesense, NEVER fallbackHome/.telesense.
	resolved, err := core.ResolveHomeDirForExe(res.AppPath)
	if err != nil {
		t.Fatalf("ResolveHomeDirForExe: %v", err)
	}
	if resolved != res.DataDir {
		t.Fatalf("expected resolved home %q, got %q", res.DataDir, resolved)
	}
	if _, err := os.Stat(filepath.Join(fallbackHome, ".telesense")); !os.IsNotExist(err) {
		t.Fatalf("fallback user home should NOT have .telesense created")
	}

	// Verify UninstallFiles removes binaries & marker, keeping .telesense when removeData=false.
	if err := UninstallFiles(targetDir, false); err != nil {
		t.Fatalf("UninstallFiles(false): %v", err)
	}
	if _, err := os.Stat(res.AppPath); !os.IsNotExist(err) {
		t.Fatalf("expected telesense-app.exe removed")
	}
	if _, err := os.Stat(res.DataDir); err != nil {
		t.Fatalf("expected .telesense preserved when removeData=false: %v", err)
	}

	// Verify removeData=true removes .telesense cleanly.
	if err := UninstallFiles(targetDir, true); err != nil {
		t.Fatalf("UninstallFiles(true): %v", err)
	}
	if _, err := os.Stat(res.DataDir); !os.IsNotExist(err) {
		t.Fatalf("expected .telesense removed when removeData=true")
	}
}
