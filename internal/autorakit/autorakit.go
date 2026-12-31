package autorakit

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lustresense/telesense/internal/calibrate"
	"github.com/lustresense/telesense/internal/core"
	"github.com/lustresense/telesense/internal/driver"
	"github.com/lustresense/telesense/internal/driver/manifest"
)

const (
	DefaultSmokeTimeout = 15 * time.Second
	SmokeMarker         = "TELESENSE_OK"
)

// GeneratorFunc takes bounded --help output for binaryName and returns raw JSON
// describing a manifest.Manifest.
type GeneratorFunc func(ctx context.Context, binaryName, helpOutput string) ([]byte, error)

// Options configures the 4-step 1-Click AI Auto-Rakit pipeline.
type Options struct {
	BinaryPath   string
	OutputDir    string
	SmokeTimeout time.Duration
	Generator    GeneratorFunc
}

// Result captures the validated and smoke-tested manifest written to disk.
type Result struct {
	Manifest    manifest.Manifest `json:"manifest"`
	TOMLPath    string            `json:"toml_path"`
	HelpSample  string            `json:"help_sample"`
	SmokeOutput string            `json:"smoke_output"`
}

// Run executes the 4-step Auto-Rakit pipeline:
//  1. Bounded --help probe (5s, 64 KiB)
//  2. JSON manifest parse from Generator output
//  3. Hard Go Security Validator (binary pin, no shells/metachars/destructive flags/unsafe env, 5-placeholder allowlist)
//  4. Isolated os.MkdirTemp TELESENSE_OK smoke test (15s) -> atomic .toml commit
func Run(ctx context.Context, opts Options) (*Result, error) {
	if strings.TrimSpace(opts.BinaryPath) == "" {
		return nil, fmt.Errorf("autorakit: binary path is required")
	}
	if opts.Generator == nil {
		return nil, fmt.Errorf("autorakit: generator function is required")
	}
	if opts.OutputDir == "" {
		dir, err := manifest.DefaultDir()
		if err != nil {
			return nil, err
		}
		opts.OutputDir = dir
	}
	if opts.SmokeTimeout <= 0 {
		opts.SmokeTimeout = DefaultSmokeTimeout
	}

	// Validate binary before executing the --help probe.
	if err := validateBinary(opts.BinaryPath, ""); err != nil {
		return nil, fmt.Errorf("autorakit: binary validation failed: %w", err)
	}

	// Step 1: Bounded --help probe.
	helpOut, _ := calibrate.RunBounded(ctx, opts.BinaryPath, []string{"--help"}, calibrate.DefaultProbeTimeout, calibrate.DefaultProbeMaxBytes)

	// Step 2: Invoke generator and parse JSON manifest.
	rawJSON, err := opts.Generator(ctx, filepath.Base(opts.BinaryPath), helpOut)
	if err != nil {
		return nil, fmt.Errorf("autorakit: generator failed: %w", err)
	}
	m, err := ParseManifestJSON(rawJSON)
	if err != nil {
		return nil, err
	}

	// Step 3: Hard Go Security Validator (strictly pre-exec!).
	if err := ValidateManifest(m, opts.BinaryPath); err != nil {
		return nil, fmt.Errorf("autorakit: security validation failed: %w", err)
	}

	// Step 4: Isolated TELESENSE_OK smoke test (15s) inside TeleSense-managed tmp dir (zero C: %TEMP% writes).
	tmpBase := ""
	if strings.TrimSpace(opts.OutputDir) != "" {
		tmpBase = filepath.Join(opts.OutputDir, ".tmp")
	} else if tsHome, err := core.ResolveHomeDir(); err == nil && tsHome != "" {
		tmpBase = filepath.Join(tsHome, "tmp")
	}
	if tmpBase != "" {
		if err := os.MkdirAll(tmpBase, 0o700); err != nil {
			tmpBase = ""
		}
	}
	smokeDir, err := os.MkdirTemp(tmpBase, "telesense-autorakit-smoke-*")
	if err != nil {
		return nil, fmt.Errorf("autorakit: create smoke temp dir: %w", err)
	}
	defer os.RemoveAll(smokeDir)

	smokeTemplates := m.SmokeArgs
	if len(smokeTemplates) == 0 {
		smokeTemplates = m.Args
	}
	smokePrompt := fmt.Sprintf("Reply with exactly %s", SmokeMarker)
	smokeArgs := manifest.RenderArgs(smokeTemplates, driver.SpawnRequest{
		Prompt:    smokePrompt,
		SessionID: "smoke-test",
		Workdir:   smokeDir,
	})

	smokeOut, smokeErr := calibrate.RunBounded(ctx, opts.BinaryPath, smokeArgs, opts.SmokeTimeout, calibrate.DefaultProbeMaxBytes)
	if smokeErr != nil {
		return nil, fmt.Errorf("autorakit: smoke test failed: %w (output: %s)", smokeErr, smokeOut)
	}
	if !strings.Contains(smokeOut, SmokeMarker) {
		return nil, fmt.Errorf("autorakit: smoke test output missing %s marker (got: %q)", SmokeMarker, smokeOut)
	}

	// Pin validated absolute binary path before commit to prevent runtime PATH shadowing.
	m.Binary = opts.BinaryPath

	// Atomic .toml commit.
	tomlPath := filepath.Join(opts.OutputDir, strings.ToLower(m.Name)+".toml")
	if err := manifest.SaveAtomic(tomlPath, *m); err != nil {
		return nil, fmt.Errorf("autorakit: commit manifest: %w", err)
	}

	return &Result{
		Manifest:    *m,
		TOMLPath:    tomlPath,
		HelpSample:  helpOut,
		SmokeOutput: smokeOut,
	}, nil
}

// ParseManifestJSON parses raw JSON (optionally stripped of markdown code fences) into a Manifest.
func ParseManifestJSON(raw []byte) (*manifest.Manifest, error) {
	s := strings.TrimSpace(string(raw))
	s = strings.TrimPrefix(s, "```json")
	s = strings.TrimPrefix(s, "```")
	s = strings.TrimSuffix(s, "```")
	s = strings.TrimSpace(s)

	var m manifest.Manifest
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil, fmt.Errorf("autorakit: parse manifest json: %w", err)
	}
	if m.Mode == "" {
		m.Mode = string(driver.ModeTurnPerProcess)
	}
	if m.OutputMode == "" {
		m.OutputMode = "jsonl"
	}
	return &m, nil
}
