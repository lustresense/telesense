//go:build !windows

package daemon

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// SystemdUnitPath returns ~/.config/systemd/user/telesense.service.
func SystemdUnitPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "systemd", "user", "telesense.service"), nil
}

func escapeSystemdExecArg(s string) (string, error) {
	if strings.ContainsAny(s, "\r\n") {
		return "", fmt.Errorf("executable path must not contain CR/LF")
	}
	s = strings.ReplaceAll(s, "%", "%%")
	s = strings.ReplaceAll(s, "$", "$$")
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`, nil
}

// RenderSystemdUnit formats the user-level systemd service unit file.
func RenderSystemdUnit(exePath string) string {
	quoted, err := escapeSystemdExecArg(exePath)
	if err != nil {
		quoted = `""`
	}
	return fmt.Sprintf(`[Unit]
Description=TeleSense AI Harness Bridge Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s daemon
Environment="GOMEMLIMIT=128MiB"
Restart=on-failure
RestartSec=5
TimeoutStopSec=15s
KillMode=control-group
UMask=0077
NoNewPrivileges=true

[Install]
WantedBy=default.target
`, quoted)
}

// InstallAutostart writes ~/.config/systemd/user/telesense.service without requiring root.
func InstallAutostart(exePath string) error {
	if _, err := escapeSystemdExecArg(exePath); err != nil {
		return fmt.Errorf("invalid executable path: %w", err)
	}
	unitPath, err := SystemdUnitPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		return fmt.Errorf("create systemd user dir: %w", err)
	}
	content := RenderSystemdUnit(exePath)
	if err := os.WriteFile(unitPath, []byte(content), 0o644); err != nil {
		return fmt.Errorf("write systemd unit: %w", err)
	}
	return nil
}

// UninstallAutostart removes ~/.config/systemd/user/telesense.service.
func UninstallAutostart() error {
	unitPath, err := SystemdUnitPath()
	if err != nil {
		return err
	}
	if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove systemd unit: %w", err)
	}
	return nil
}

// IsAutostartInstalled reports whether the user systemd service unit exists.
func IsAutostartInstalled() (bool, error) {
	unitPath, err := SystemdUnitPath()
	if err != nil {
		return false, err
	}
	_, err = os.Stat(unitPath)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// CheckLinger runs `loginctl show-user $USER --property=Linger` and reports whether lingering is enabled.
func CheckLinger(ctx context.Context) (bool, string, error) {
	user := os.Getenv("USER")
	if user == "" {
		return false, "", fmt.Errorf("$USER is not set")
	}
	out, err := exec.CommandContext(ctx, "loginctl", "show-user", user, "--property=Linger").Output()
	if err != nil {
		return false, "", err
	}
	raw := strings.TrimSpace(string(out))
	return strings.EqualFold(raw, "Linger=yes"), raw, nil
}
