//go:build windows

package daemon

import (
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const (
	runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValName = "TeleSense"
)

// InstallAutostart registers TeleSense under HKCU\Software\Microsoft\Windows\CurrentVersion\Run
// (zero administrator privileges required, zero files written to C:).
func InstallAutostart(exePath string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open HKCU Run key: %w", err)
	}
	defer k.Close()

	base := strings.ToLower(filepath.Base(exePath))
	cmd := fmt.Sprintf(`"%s" daemon`, exePath)
	if strings.Contains(base, "telesense-app") {
		cmd = fmt.Sprintf(`"%s" --autostart`, exePath)
	}
	if err := k.SetStringValue(runValName, cmd); err != nil {
		return fmt.Errorf("set Run value: %w", err)
	}
	return nil
}

// UninstallAutostart removes TeleSense from HKCU\Software\Microsoft\Windows\CurrentVersion\Run.
func UninstallAutostart() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err != nil {
		if err == registry.ErrNotExist {
			return nil
		}
		return fmt.Errorf("open HKCU Run key: %w", err)
	}
	defer k.Close()

	if err := k.DeleteValue(runValName); err != nil && err != registry.ErrNotExist {
		return fmt.Errorf("delete Run value: %w", err)
	}
	return nil
}

// IsAutostartInstalled reports whether the TeleSense HKCU Run entry exists.
func IsAutostartInstalled() (bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.QUERY_VALUE)
	if err != nil {
		if err == registry.ErrNotExist {
			return false, nil
		}
		return false, err
	}
	defer k.Close()

	_, _, err = k.GetStringValue(runValName)
	if err == registry.ErrNotExist {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}
