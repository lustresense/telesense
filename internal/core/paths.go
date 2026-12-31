package core

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// PortableHomeMarkerFile is an optional single-line text file placed next to
// the TeleSense executable specifying a co-located data directory (relative to
// the executable directory or absolute), e.g. ".telesense".
const PortableHomeMarkerFile = "telesense.home"

var homeSubdirs = []string{
	"memories",
	"skills",
	filepath.Join("project-notes", "NOW", ".locks"),
	"hooks",
	"harnesses",
	"logs",
	"projects",
	"active",
}

// ResolveHomeDir resolves the active TeleSense home directory using:
//  1. TELESENSE_HOME environment variable (if set and non-empty),
//  2. Portable co-located marker (<exeDir>/telesense.home) or existing
//     <exeDir>/.telesense directory next to the running binary,
//  3. Default OS user home fallback (~/.telesense).
func ResolveHomeDir() (string, error) {
	exePath, _ := os.Executable()
	return ResolveHomeDirForExe(exePath)
}

// ResolveHomeDirForExe is the testable core of ResolveHomeDir.
func ResolveHomeDirForExe(exePath string) (string, error) {
	userHome := resolveOSUserHome()
	if env := strings.TrimSpace(os.Getenv("TELESENSE_HOME")); env != "" {
		return filepath.Clean(ExpandTilde(env, userHome)), nil
	}
	if exePath = strings.TrimSpace(exePath); exePath != "" {
		exeDir := filepath.Dir(exePath)
		markerPath := filepath.Join(exeDir, PortableHomeMarkerFile)
		if info, err := os.Lstat(markerPath); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() && info.Size() <= 4096 {
			if raw, readErr := os.ReadFile(markerPath); readErr == nil {
				for _, line := range strings.Split(string(raw), "\n") {
					trimmed := strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
					if trimmed == "" || strings.HasPrefix(trimmed, "#") {
						continue
					}
					p := ExpandTilde(trimmed, userHome)
					if !filepath.IsAbs(p) {
						p = filepath.Join(exeDir, p)
					}
					return filepath.Clean(p), nil
				}
			}
		}
		coLocated := filepath.Join(exeDir, ".telesense")
		if info, err := os.Lstat(coLocated); err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
			return filepath.Clean(coLocated), nil
		}
	}
	if userHome == "" {
		return "", fmt.Errorf("resolve user home dir: unavailable")
	}
	return filepath.Join(userHome, ".telesense"), nil
}

func resolveOSUserHome() string {
	if runtime.GOOS == "windows" {
		if h := strings.TrimSpace(os.Getenv("USERPROFILE")); h != "" {
			return h
		}
	}
	if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
		return h
	}
	if h := strings.TrimSpace(os.Getenv("USERPROFILE")); h != "" {
		return h
	}
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h)
	}
	return ""
}

// EnsureHomeLayout creates the TeleSense home directory hierarchy with 0700 permissions.
func EnsureHomeLayout(home string) error {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return fmt.Errorf("create home dir %s: %w", home, err)
	}
	for _, sub := range homeSubdirs {
		p := filepath.Join(home, sub)
		if err := os.MkdirAll(p, 0o700); err != nil {
			return fmt.Errorf("create home subdir %s: %w", p, err)
		}
	}
	return nil
}
