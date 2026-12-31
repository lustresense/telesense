package hostctx

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"
)

// ErrAlreadyRunning is returned by Acquire when another daemon instance holds the lock.
var ErrAlreadyRunning = errors.New("telesense daemon is already running")

// HostKind identifies the execution environment.
type HostKind string

const (
	HostWindowsNative HostKind = "windows-native"
	HostWSL           HostKind = "wsl"
	HostLinuxVPS      HostKind = "linux-vps"
	HostLinuxLocal    HostKind = "linux-local"
	HostDarwin        HostKind = "darwin"
)

// Info describes the detected host runtime context.
type Info struct {
	Kind       HostKind
	GOOS       string
	GOARCH     string
	Hostname   string
	HomeDir    string
	HasDisplay bool
	TimeZone   string
}

// Detect inspects the current runtime environment and returns host metadata.
func Detect() Info {
	hostname, _ := os.Hostname()
	homeDir, _ := os.UserHomeDir()
	info := detectFrom(runtime.GOOS, runtime.GOARCH, os.Getenv, os.ReadFile)
	info.Hostname = hostname
	info.HomeDir = homeDir
	info.TimeZone = time.Now().Location().String()
	return info
}

func detectFrom(goos, goarch string, getenv func(string) string, readFile func(string) ([]byte, error)) Info {
	info := Info{
		GOOS:   goos,
		GOARCH: goarch,
	}

	switch goos {
	case "windows":
		info.Kind = HostWindowsNative
		info.HasDisplay = true
	case "darwin":
		info.Kind = HostDarwin
		info.HasDisplay = true
	case "linux":
		if isWSL(getenv, readFile) {
			info.Kind = HostWSL
			info.HasDisplay = getenv("DISPLAY") != "" || getenv("WAYLAND_DISPLAY") != ""
		} else {
			hasDisplay := getenv("DISPLAY") != "" || getenv("WAYLAND_DISPLAY") != ""
			info.HasDisplay = hasDisplay
			if getenv("SSH_CONNECTION") != "" || getenv("SSH_TTY") != "" || !hasDisplay {
				info.Kind = HostLinuxVPS
			} else {
				info.Kind = HostLinuxLocal
			}
		}
	default:
		info.Kind = HostLinuxLocal
	}
	return info
}

func isWSL(getenv func(string) string, readFile func(string) ([]byte, error)) bool {
	if getenv("WSL_DISTRO_NAME") != "" || getenv("WSL_INTEROP") != "" {
		return true
	}
	for _, p := range []string{"/proc/sys/kernel/osrelease", "/proc/version"} {
		b, err := readFile(p)
		if err != nil {
			continue
		}
		lower := strings.ToLower(string(b))
		if strings.Contains(lower, "microsoft") || strings.Contains(lower, "wsl") {
			return true
		}
	}
	return false
}

// FormatRuntimeBlock renders the compact runtime context block for system prompt L2.
func FormatRuntimeBlock(workDir string) string {
	return Detect().FormatRuntimeBlock(workDir)
}

// FormatRuntimeBlock renders the compact runtime context block using this Info.
func (i Info) FormatRuntimeBlock(workDir string) string {
	var b strings.Builder
	b.WriteString("## Runtime Context\n")
	fmt.Fprintf(&b, "- Host: %s (%s/%s)\n", i.Kind, i.GOOS, i.GOARCH)
	if i.Hostname != "" {
		fmt.Fprintf(&b, "- Hostname: %s\n", i.Hostname)
	}
	if workDir != "" {
		fmt.Fprintf(&b, "- Working Directory: %s\n", workDir)
	}
	if i.TimeZone != "" {
		fmt.Fprintf(&b, "- TimeZone: %s\n", i.TimeZone)
	}
	return b.String()
}

// FormatTurnTimestamp formats the volatile per-turn timestamp for L5 (TurnEphemeral).
func FormatTurnTimestamp(now time.Time) string {
	if now.IsZero() {
		now = time.Now()
	}
	return fmt.Sprintf("- Local Time: %s", now.Format(time.RFC3339))
}
