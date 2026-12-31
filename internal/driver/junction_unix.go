//go:build !windows

package driver

import (
	"fmt"
	"os"
	"path/filepath"
)

// CreateJunctionOrSymlink creates a symlink at linkPath pointing to targetPath on Unix.
func CreateJunctionOrSymlink(linkPath, targetPath string) error {
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return fmt.Errorf("resolve target path: %w", err)
	}
	if _, err := os.Stat(absTarget); err != nil {
		return fmt.Errorf("target path unavailable: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
		return fmt.Errorf("create link parent dir: %w", err)
	}
	return os.Symlink(absTarget, linkPath)
}

// IsJunctionOrSymlink checks via Lstat whether linkPath is a symlink.
func IsJunctionOrSymlink(linkPath string) (bool, error) {
	info, err := os.Lstat(linkPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return info.Mode()&os.ModeSymlink != 0, nil
}

// RemoveJunctionOrSymlink removes linkPath only after verifying it is a symlink.
// It never calls os.RemoveAll.
func RemoveJunctionOrSymlink(linkPath string) error {
	ok, err := IsJunctionOrSymlink(linkPath)
	if err != nil {
		return err
	}
	if !ok {
		info, statErr := os.Lstat(linkPath)
		if os.IsNotExist(statErr) {
			return nil
		}
		if statErr != nil {
			return statErr
		}
		return fmt.Errorf("refusing to remove non-symlink path %q (mode %s)", linkPath, info.Mode())
	}
	return os.Remove(linkPath)
}
