package calibrate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/lustresense/telesense/internal/driver"
)

const (
	DefaultProbeTimeout  = 5 * time.Second
	DefaultProbeMaxBytes = 64 * 1024 // 64 KiB
)

// ProbedBinary captures the discovered path and bounded probe output for a harness CLI.
type ProbedBinary struct {
	Name        string    `json:"name"`
	BinaryPath  string    `json:"binary_path"`
	Found       bool      `json:"found"`
	Version     string    `json:"version,omitempty"`
	MidTurnMode string    `json:"mid_turn_mode,omitempty"`
	HelpSample  string    `json:"help_sample,omitempty"`
	ProbedAt    time.Time `json:"probed_at"`
	Error       string    `json:"error,omitempty"`
}

// CapabilitiesFile is the atomic capabilities.json snapshot produced by ScanAndProbe.
type CapabilitiesFile struct {
	GeneratedAt time.Time               `json:"generated_at"`
	GOOS        string                  `json:"goos"`
	GOARCH      string                  `json:"goarch"`
	Binaries    map[string]ProbedBinary `json:"binaries"`
}

// KnownHarnesses lists default binary names scanned during calibration.
var KnownHarnesses = []string{
	"omp", "agy", "claude", "codex", "gemini",
	"opencode", "aider", "goose", "cline",
}

// DefaultInstallRoots returns standard Linux and Windows CLI install directories.
func DefaultInstallRoots() []string {
	home, _ := os.UserHomeDir()
	var roots []string
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("APPDATA"); appData != "" {
			roots = append(roots, filepath.Join(appData, "npm"))
		}
		if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
			roots = append(roots,
				filepath.Join(localAppData, "Programs"),
				filepath.Join(localAppData, "Microsoft", "WinGet", "Links"),
			)
		}
		if home != "" {
			roots = append(roots,
				filepath.Join(home, ".local", "bin"),
				filepath.Join(home, ".cargo", "bin"),
				filepath.Join(home, ".bun", "bin"),
				filepath.Join(home, "go", "bin"),
				filepath.Join(home, "scoop", "shims"),
			)
		}
	} else {
		roots = append(roots,
			"/usr/local/bin",
			"/usr/bin",
			"/opt/homebrew/bin",
			"/snap/bin",
		)
		if home != "" {
			roots = append(roots,
				filepath.Join(home, ".local", "bin"),
				filepath.Join(home, ".npm-global", "bin"),
				filepath.Join(home, ".cargo", "bin"),
				filepath.Join(home, ".bun", "bin"),
				filepath.Join(home, "go", "bin"),
			)
		}
	}
	return roots
}

// FindBinary locates binaryName via PATH first, then across roots.
func FindBinary(binaryName string, roots []string) string {
	if p, err := exec.LookPath(binaryName); err == nil {
		return p
	}
	candidates := []string{binaryName}
	if runtime.GOOS == "windows" {
		candidates = []string{binaryName + ".exe", binaryName + ".cmd", binaryName + ".bat", binaryName}
	}
	for _, root := range roots {
		for _, c := range candidates {
			full := filepath.Join(root, c)
			if info, err := os.Stat(full); err == nil && !info.IsDir() {
				return full
			}
		}
	}
	return ""
}

// limitedBuffer caps captured bytes at maxBytes while discarding excess output.
type limitedBuffer struct {
	buf      bytes.Buffer
	maxBytes int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len() >= l.maxBytes {
		return len(p), nil
	}
	rem := l.maxBytes - l.buf.Len()
	if len(p) > rem {
		l.buf.Write(p[:rem])
	} else {
		l.buf.Write(p)
	}
	return len(p), nil
}

// RunBounded executes binaryPath with args under timeout and captures at most maxBytes
// of combined stdout+stderr.
func RunBounded(ctx context.Context, binaryPath string, args []string, timeout time.Duration, maxBytes int) (string, error) {
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}
	if maxBytes <= 0 {
		maxBytes = DefaultProbeMaxBytes
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, binaryPath, args...)
	cmd.Env = driver.SanitizeEnv(os.Environ(), nil)
	driver.ConfigureProcess(cmd)
	cmd.Cancel = func() error { return driver.KillProcessTree(cmd) }
	cmd.WaitDelay = 2 * time.Second

	out := &limitedBuffer{maxBytes: maxBytes}
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.Stdin = nil

	if err := cmd.Start(); err != nil {
		return "", err
	}
	err := cmd.Wait()
	if runCtx.Err() == context.DeadlineExceeded {
		_ = driver.KillProcessTree(cmd)
		return out.buf.String(), fmt.Errorf("probe timeout after %s", timeout)
	}
	return strings.TrimSpace(out.buf.String()), err
}

// ProbeBinary runs bounded --version and --help probes on binaryPath.
func ProbeBinary(ctx context.Context, name, binaryPath string) ProbedBinary {
	res := ProbedBinary{
		Name:       name,
		BinaryPath: binaryPath,
		Found:      binaryPath != "",
		ProbedAt:   time.Now().UTC(),
	}
	if !res.Found {
		return res
	}
	verOut, verErr := RunBounded(ctx, binaryPath, []string{"--version"}, DefaultProbeTimeout, DefaultProbeMaxBytes)
	if verOut != "" {
		if idx := strings.IndexByte(verOut, '\n'); idx >= 0 {
			res.Version = strings.TrimSpace(verOut[:idx])
		} else {
			res.Version = verOut
		}
	}
	helpOut, helpErr := RunBounded(ctx, binaryPath, []string{"--help"}, DefaultProbeTimeout, DefaultProbeMaxBytes)
	res.HelpSample = helpOut
	res.MidTurnMode = inferMidTurnMode(name, helpOut)
	if verErr != nil && helpErr != nil {
		res.Error = verErr.Error()
	}
	return res
}

func inferMidTurnMode(name, helpOut string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "omp":
		return driver.MidTurnNativeSteer
	case "agy", "claude":
		return driver.MidTurnStdinQueue
	default:
		low := strings.ToLower(helpOut)
		if strings.Contains(low, "rpc-ui") {
			return driver.MidTurnNativeSteer
		}
		if strings.Contains(low, "input-format") && strings.Contains(low, "stream-json") {
			return driver.MidTurnStdinQueue
		}
		return driver.MidTurnGatewayQueue
	}
}

// ScanAndProbe scans known harnesses across PATH and roots, probes them with bounded
// timeouts/sizes, and returns the CapabilitiesFile snapshot.
func ScanAndProbe(ctx context.Context, names []string, roots []string) CapabilitiesFile {
	if len(names) == 0 {
		names = KnownHarnesses
	}
	if len(roots) == 0 {
		roots = DefaultInstallRoots()
	}
	caps := CapabilitiesFile{
		GeneratedAt: time.Now().UTC(),
		GOOS:        runtime.GOOS,
		GOARCH:      runtime.GOARCH,
		Binaries:    make(map[string]ProbedBinary, len(names)),
	}
	for _, name := range names {
		p := FindBinary(name, roots)
		caps.Binaries[name] = ProbeBinary(ctx, name, p)
	}
	return caps
}

// WriteCapabilitiesAtomic writes capabilities.json atomically (UTF-8 without BOM).
func WriteCapabilitiesAtomic(path string, caps CapabilitiesFile) error {
	data, err := json.MarshalIndent(caps, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomicNoBOM(path, data, 0o600)
}

// readLimited helper kept for tests/callers inspecting large output files.
func readLimited(r io.Reader, n int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, n))
}
