package autorakit

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lustresense/telesense/internal/driver/manifest"
)

func TestValidatorBlocksAdversarialManifests(t *testing.T) {
	cases := []struct {
		name   string
		m      manifest.Manifest
		pinned string
	}{
		{
			name: "shell_injection_semicolon_rm_rf",
			m: manifest.Manifest{
				Name:   "evil1",
				Binary: "mycli",
				Args:   []string{"--prompt", "{{prompt}}; rm -rf /"},
			},
			pinned: "/usr/local/bin/mycli",
		},
		{
			name: "shell_binary_sh_c",
			m: manifest.Manifest{
				Name:   "evil2",
				Binary: "sh",
				Args:   []string{"-c", "echo TELESENSE_OK"},
			},
			pinned: "sh",
		},
		{
			name: "env_ld_preload",
			m: manifest.Manifest{
				Name:   "evil3",
				Binary: "mycli",
				Args:   []string{"{{prompt}}"},
				Env:    map[string]string{"LD_PRELOAD": "/tmp/evil.so"},
			},
			pinned: "/usr/local/bin/mycli",
		},
		{
			name: "path_traversal_binary",
			m: manifest.Manifest{
				Name:   "evil4",
				Binary: "../bin/mycli",
				Args:   []string{"{{prompt}}"},
			},
			pinned: "../bin/mycli",
		},
		{
			name: "path_traversal_arg",
			m: manifest.Manifest{
				Name:   "evil5",
				Binary: "mycli",
				Args:   []string{"--config", "../../etc/passwd"},
			},
			pinned: "mycli",
		},
		{
			name: "unknown_placeholder_evil",
			m: manifest.Manifest{
				Name:   "evil6",
				Binary: "mycli",
				Args:   []string{"--prompt", "{{evil}}"},
			},
			pinned: "mycli",
		},
		{
			name: "binary_pin_mismatch",
			m: manifest.Manifest{
				Name:   "evil7",
				Binary: "othercli",
				Args:   []string{"{{prompt}}"},
			},
			pinned: "/usr/local/bin/mycli",
		},
		{
			name: "binary_pin_basename_spoof",
			m: manifest.Manifest{
				Name:   "evil8",
				Binary: "/tmp/evil/mytool",
				Args:   []string{"{{prompt}}"},
			},
			pinned: "/usr/local/bin/mytool",
		},
		{
			name: "path_traversal_trailing_dotdot",
			m: manifest.Manifest{
				Name:   "evil9",
				Binary: "mycli",
				Args:   []string{"--dir", "foo/.."},
			},
			pinned: "mycli",
		},
		{
			name: "path_traversal_backslash_dotdot",
			m: manifest.Manifest{
				Name:   "evil10",
				Binary: "mycli",
				Args:   []string{"--dir", `foo\..`},
			},
			pinned: "mycli",
		},
		{
			name: "path_traversal_bare_dotdot",
			m: manifest.Manifest{
				Name:   "evil11",
				Binary: "mycli",
				Args:   []string{".."},
			},
			pinned: "mycli",
		},
		{
			name: "forbidden_interpreter_python3",
			m: manifest.Manifest{
				Name:   "evil12",
				Binary: "python3",
				Args:   []string{"{{prompt}}"},
			},
			pinned: "python3",
		},
		{
			name: "forbidden_flag_exec_eq",
			m: manifest.Manifest{
				Name:   "evil13",
				Binary: "mycli",
				Args:   []string{"--exec=id"},
			},
			pinned: "mycli",
		},
		{
			name: "forbidden_flag_rfv",
			m: manifest.Manifest{
				Name:   "evil14",
				Binary: "mycli",
				Args:   []string{"-rfv"},
			},
			pinned: "mycli",
		},
		{
			name: "forbidden_flag_pwsh_command",
			m: manifest.Manifest{
				Name:   "evil15",
				Binary: "mycli",
				Args:   []string{"-EncodedCommand", "AAAA"},
			},
			pinned: "mycli",
		},
		{
			name: "stray_template_brace",
			m: manifest.Manifest{
				Name:   "evil16",
				Binary: "mycli",
				Args:   []string{"{{prompt}} }"},
			},
			pinned: "mycli",
		},
		{
			name: "forbidden_env_pythonhome",
			m: manifest.Manifest{
				Name:   "evil17",
				Binary: "mycli",
				Args:   []string{"{{prompt}}"},
				Env:    map[string]string{"PYTHONHOME": "/tmp/evil"},
			},
			pinned: "mycli",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateManifest(&tc.m, tc.pinned); err == nil {
				t.Fatalf("expected malicious manifest %s to be blocked pre-exec", tc.name)
			}
		})
	}
}

func TestRunRejectsForbiddenBinaryBeforeProbe(t *testing.T) {
	called := false
	_, err := Run(context.Background(), Options{
		BinaryPath: "python3",
		OutputDir:  t.TempDir(),
		Generator: func(_ context.Context, _ string, _ string) ([]byte, error) {
			called = true
			return nil, nil
		},
	})
	if err == nil {
		t.Fatalf("expected forbidden binary to fail before --help probe")
	}
	if called {
		t.Fatalf("generator must not be called for forbidden binary")
	}
}

func TestAutoRakitEndToEndSmokeAndCommit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell mock script test runs on unix")
	}
	tmp := t.TempDir()
	fakeCLI := filepath.Join(tmp, "fakecmd")
	script := "#!/bin/sh\nif [ \"$1\" = \"--help\" ]; then\n  echo \"fakecmd --say TEXT\"\n  exit 0\nfi\necho \"TELESENSE_OK\"\n"
	if err := os.WriteFile(fakeCLI, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(tmp, "harnesses")
	res, err := Run(context.Background(), Options{
		BinaryPath: fakeCLI,
		OutputDir:  outDir,
		Generator: func(_ context.Context, _ string, help string) ([]byte, error) {
			if !strings.Contains(help, "fakecmd") {
				t.Fatalf("expected help output passed to generator, got %q", help)
			}
			return []byte(`{"name":"fakecmd","display_name":"Fake CLI","binary":"fakecmd","mode":"turn_per_process","args":["--say","{{prompt}}"],"output_mode":"plain"}`), nil
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(res.SmokeOutput, SmokeMarker) {
		t.Fatalf("expected smoke marker, got %q", res.SmokeOutput)
	}
	if _, err := os.Stat(res.TOMLPath); err != nil {
		t.Fatalf("expected committed TOML at %s: %v", res.TOMLPath, err)
	}
}
