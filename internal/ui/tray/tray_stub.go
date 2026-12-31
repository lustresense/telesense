//go:build !windows

package tray

import "context"

// Config configures the system tray icon (no-op on non-Windows platforms).
type Config struct {
	Tooltip   string
	OpenUIURL func() (string, error)
	OnQuit    func()
}

// Run blocks until ctx is cancelled on non-Windows platforms.
func Run(ctx context.Context, _ Config) error {
	<-ctx.Done()
	return nil
}

// OpenBrowser is a no-op stub on non-Windows platforms.
func OpenBrowser(_ string) error {
	return nil
}
