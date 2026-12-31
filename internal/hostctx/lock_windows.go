//go:build windows

package hostctx

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
)

const mutexPrefix = `Local\TelesenseDaemon-`

// Lock holds a process-scoped single-instance mutex on Windows.
type Lock struct {
	mu       sync.Mutex
	handle   windows.Handle
	released bool
}

func scopedMutexName(homeDir string) string {
	norm := strings.ToLower(filepath.Clean(strings.TrimSpace(homeDir)))
	if abs, err := filepath.Abs(norm); err == nil {
		norm = strings.ToLower(filepath.Clean(abs))
	}
	sum := sha256.Sum256([]byte(norm))
	return mutexPrefix + hex.EncodeToString(sum[:8])
}

// Acquire obtains a named Windows mutex scoped to homeDir via SHA-256 prefix so
// isolated test/dev homes do not collide.
// It returns ErrAlreadyRunning if another instance already holds it.
func Acquire(homeDir string) (*Lock, error) {
	name := scopedMutexName(homeDir)
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, fmt.Errorf("utf16 mutex name: %w", err)
	}
	handle, err := windows.CreateMutex(nil, false, namePtr)
	if err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			if handle != 0 {
				_ = windows.CloseHandle(handle)
			}
			return nil, ErrAlreadyRunning
		}
		return nil, fmt.Errorf("CreateMutex %s: %w", name, err)
	}
	return &Lock{
		handle: handle,
	}, nil
}

// Release closes the Windows mutex handle.
func (l *Lock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return nil
	}
	l.released = true
	return windows.CloseHandle(l.handle)
}
