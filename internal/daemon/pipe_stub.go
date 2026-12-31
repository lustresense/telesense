//go:build !windows

package daemon

import (
	"context"
	"errors"
)

// ErrPipeUnsupported indicates Windows Named Pipes are unavailable on non-Windows hosts.
var ErrPipeUnsupported = errors.New("named pipe IPC is only supported on Windows")

// PipeName returns the logical pipe name for a user SID.
func PipeName(sid string) string {
	return `\\.\pipe\TelesenseDaemon-` + sid
}

// PipeSDDL returns the explicit SDDL DACL string used on Windows.
func PipeSDDL(sid string) string {
	return "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;" + sid + ")"
}

// SendShowUI is a stub on non-Windows platforms.
func SendShowUI() error {
	return ErrPipeUnsupported
}

// ListenShowUI blocks until ctx is cancelled on non-Windows platforms.
func ListenShowUI(ctx context.Context, _ func()) error {
	<-ctx.Done()
	return nil
}

// OpenBrowser is a no-op stub on non-Windows platforms.
func OpenBrowser(_ string) error {
	return ErrPipeUnsupported
}
