//go:build windows

package driver

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const createNoWindow = 0x08000000

type jobCloser struct {
	once   sync.Once
	handle windows.Handle
}

func (j *jobCloser) Close() error {
	if j == nil {
		return nil
	}
	var err error
	j.once.Do(func() {
		if j.handle != 0 && j.handle != windows.InvalidHandle {
			h := j.handle
			j.handle = 0
			err = windows.CloseHandle(h)
		}
	})
	return err
}

// ConfigureProcess sets CREATE_NO_WINDOW and HideWindow so Windows spawns no console flash.
func ConfigureProcess(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &windows.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= createNoWindow | windows.CREATE_NEW_PROCESS_GROUP
}

// AttachJobObject assigns pid to a Job Object configured with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so closing the handle kills the whole tree.
func AttachJobObject(pid int) (io.Closer, error) {
	if pid <= 0 {
		return &jobCloser{}, nil
	}

	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("create job object: %w", err)
	}

	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	_, err = windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		_ = windows.CloseHandle(job)
		return nil, fmt.Errorf("set job object limits: %w", err)
	}

	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return nil, fmt.Errorf("open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(proc)

	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		_ = windows.CloseHandle(job)
		return nil, fmt.Errorf("assign process %d to job object: %w", pid, err)
	}

	return &jobCloser{handle: job}, nil
}

// KillProcessTree terminates cmd and all descendant processes on Windows.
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

// KillPIDTree force-terminates pid and its child tree via taskkill.
func KillPIDTree(pid int) error {
	if pid <= 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	killer := exec.CommandContext(ctx, "taskkill", "/T", "/F", "/PID", strconv.Itoa(pid))
	killer.WaitDelay = 2 * time.Second
	ConfigureProcess(killer)
	return killer.Run()
}
