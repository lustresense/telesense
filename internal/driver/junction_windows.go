//go:build windows

package driver

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// CreateJunctionOrSymlink creates an NTFS directory junction via mklink /J with HideWindow.
func CreateJunctionOrSymlink(linkPath, targetPath string) error {
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return fmt.Errorf("resolve target path: %w", err)
	}
	const cmdMeta = "&|^%<>;\r\n\""
	if strings.ContainsAny(linkPath, cmdMeta) || strings.ContainsAny(absTarget, cmdMeta) {
		return fmt.Errorf("junction path contains forbidden cmd metacharacter")
	}
	if _, err := os.Stat(absTarget); err != nil {
		return fmt.Errorf("target path unavailable: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
		return fmt.Errorf("create link parent dir: %w", err)
	}
	cmd := exec.Command("cmd", "/C", "mklink", "/J", linkPath, absTarget)
	cmd.SysProcAttr = &windows.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("mklink /J failed: %w: %s", err, string(out))
	}
	return nil
}

// IsJunctionOrSymlink checks via Lstat and Win32 attributes whether linkPath is a reparse point/junction.
func IsJunctionOrSymlink(linkPath string) (bool, error) {
	info, err := os.Lstat(linkPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return true, nil
	}
	ptr, err := windows.UTF16PtrFromString(linkPath)
	if err != nil {
		return false, err
	}
	attrs, err := windows.GetFileAttributes(ptr)
	if err != nil {
		return false, err
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, nil
}

// RemoveJunctionOrSymlink removes a Windows junction/reparse point only after verifying it.
// It NEVER calls os.RemoveAll to prevent deleting the target directory contents.
func RemoveJunctionOrSymlink(linkPath string) error {
	if _, err := os.Lstat(linkPath); os.IsNotExist(err) {
		return nil
	}
	ok, err := IsJunctionOrSymlink(linkPath)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("refusing to remove non-reparse path %q", linkPath)
	}
	return os.Remove(linkPath)
}
