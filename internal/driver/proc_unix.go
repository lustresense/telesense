//go:build !windows

package driver

import (
	"errors"
	"io"
	"os/exec"
	"syscall"
)

type noopCloser struct{}

func (noopCloser) Close() error { return nil }

// ConfigureProcess isolates the child in its own process group so teardown kills
// the entire descendant tree.
func ConfigureProcess(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

// AttachJobObject is a no-op on Unix because process groups handle tree teardown.
func AttachJobObject(_ int) (io.Closer, error) {
	return noopCloser{}, nil
}

// KillProcessTree terminates the process group rooted at cmd.Process.Pid.
func KillProcessTree(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	err := KillPIDTree(cmd.Process.Pid)
	if err != nil {
		if killErr := cmd.Process.Kill(); killErr != nil {
			return err
		}
		return nil
	}
	return nil
}

// KillPIDTree sends SIGKILL to the process group -pid.
func KillPIDTree(pid int) error {
	if pid <= 0 {
		return nil
	}
	err := syscall.Kill(-pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}
