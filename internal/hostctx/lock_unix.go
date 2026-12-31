//go:build !windows

package hostctx

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// Lock holds a process-scoped single-instance lock.
type Lock struct {
	mu       sync.Mutex
	fd       int
	path     string
	released bool
}

// Acquire obtains an exclusive non-blocking flock on <homeDir>/telesense.lock.
// It returns ErrAlreadyRunning if another process already holds the lock.
// Release never unlinks the lock file to avoid inode-swap races.
func Acquire(homeDir string) (*Lock, error) {
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return nil, fmt.Errorf("create lock dir: %w", err)
	}
	lockPath := filepath.Join(homeDir, "telesense.lock")
	fd, err := unix.Open(lockPath, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", lockPath, err)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, ErrAlreadyRunning
		}
		return nil, fmt.Errorf("flock %s: %w", lockPath, err)
	}
	return &Lock{
		fd:   fd,
		path: lockPath,
	}, nil
}

// Release unlocks and closes the lock file descriptor without unlinking it.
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
	unlockErr := unix.Flock(l.fd, unix.LOCK_UN)
	closeErr := unix.Close(l.fd)
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}
