//go:build windows

package daemon

import (
	"context"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	pipeCmdShowUI = "SHOW_UI\n"
	pipeBufSize   = 4096
)

// CurrentUserSID returns the current Windows user's string SID (e.g. S-1-5-21-...).
func CurrentUserSID() (string, error) {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("get token user: %w", err)
	}
	return tu.User.Sid.String(), nil
}

// PipeName returns \\.\pipe\TelesenseDaemon-<USER_SID>.
func PipeName(sid string) string {
	return `\\.\pipe\TelesenseDaemon-` + sid
}

// PipeSDDL returns the explicit least-privilege SDDL DACL for the daemon named pipe.
func PipeSDDL(sid string) string {
	return fmt.Sprintf("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;%s)", sid)
}

// OpenBrowser opens url in the default Windows browser via ShellExecute.
func OpenBrowser(url string) error {
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	target, err := windows.UTF16PtrFromString(url)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, target, nil, nil, windows.SW_SHOWNORMAL)
}

// SendShowUI connects to the current user's daemon named pipe and sends SHOW_UI.
func SendShowUI() error {
	sid, err := CurrentUserSID()
	if err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(PipeName(sid))
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(
		path,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_EXISTING,
		0,
		0,
	)
	if err != nil {
		return fmt.Errorf("connect pipe %s: %w", PipeName(sid), err)
	}
	defer windows.CloseHandle(h)

	var written uint32
	data := []byte(pipeCmdShowUI)
	if err := windows.WriteFile(h, data, &written, nil); err != nil {
		return fmt.Errorf("write SHOW_UI: %w", err)
	}
	return nil
}

// ListenShowUI serves the per-user named pipe with explicit SDDL DACL and invokes onShowUI
// whenever a client sends SHOW_UI.
func ListenShowUI(ctx context.Context, onShowUI func()) error {
	sid, err := CurrentUserSID()
	if err != nil {
		return err
	}
	sddl := PipeSDDL(sid)
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parse pipe SDDL: %w", err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}
	pipePath, err := windows.UTF16PtrFromString(PipeName(sid))
	if err != nil {
		return err
	}

	cancelEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return fmt.Errorf("create cancel event: %w", err)
	}
	defer func() { _ = windows.CloseHandle(cancelEvent) }()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = windows.SetEvent(cancelEvent)
	})
	defer stopCancel()

	for {
		if ctx.Err() != nil {
			return nil
		}
		h, err := windows.CreateNamedPipe(
			pipePath,
			windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
			windows.PIPE_UNLIMITED_INSTANCES,
			pipeBufSize,
			pipeBufSize,
			0,
			sa,
		)
		if err != nil {
			return fmt.Errorf("create named pipe: %w", err)
		}

		ioEvent, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			_ = windows.CloseHandle(h)
			return fmt.Errorf("create pipe io event: %w", err)
		}
		handles := [2]windows.Handle{ioEvent, cancelEvent}

		connectOv := &windows.Overlapped{HEvent: ioEvent}
		err = windows.ConnectNamedPipe(h, connectOv)
		connected := false
		switch err {
		case nil, windows.ERROR_PIPE_CONNECTED:
			connected = true
		case windows.ERROR_IO_PENDING:
			waitRes, waitErr := windows.WaitForMultipleObjects(handles[:], false, windows.INFINITE)
			if waitErr == nil && waitRes == windows.WAIT_OBJECT_0 {
				var transferred uint32
				if ovErr := windows.GetOverlappedResult(h, connectOv, &transferred, false); ovErr == nil || ovErr == windows.ERROR_PIPE_CONNECTED {
					connected = true
				}
			} else {
				_ = windows.CancelIoEx(h, connectOv)
				var ignored uint32
				_ = windows.GetOverlappedResult(h, connectOv, &ignored, true)
				if waitRes == windows.WAIT_OBJECT_0+1 || ctx.Err() != nil {
					_ = windows.CloseHandle(ioEvent)
					_ = windows.CloseHandle(h)
					return nil
				}
			}
		default:
			if ctx.Err() != nil {
				_ = windows.CloseHandle(ioEvent)
				_ = windows.CloseHandle(h)
				return nil
			}
		}

		if connected {
			buf := make([]byte, 256)
			var n uint32
			_ = windows.ResetEvent(ioEvent)
			readOv := &windows.Overlapped{HEvent: ioEvent}
			readErr := windows.ReadFile(h, buf, &n, readOv)
			if readErr == windows.ERROR_IO_PENDING {
				waitRes, waitErr := windows.WaitForMultipleObjects(handles[:], false, 2000)
				if waitErr == nil && waitRes == windows.WAIT_OBJECT_0 {
					readErr = windows.GetOverlappedResult(h, readOv, &n, false)
				} else {
					_ = windows.CancelIoEx(h, readOv)
					var ignored uint32
					_ = windows.GetOverlappedResult(h, readOv, &ignored, true)
					readErr = context.Canceled
				}
			}
			if readErr == nil && n > 0 {
				if strings.HasPrefix(strings.TrimSpace(string(buf[:n])), "SHOW_UI") && onShowUI != nil {
					go onShowUI()
				}
			}
			_ = windows.DisconnectNamedPipe(h)
		}

		_ = windows.CloseHandle(ioEvent)
		_ = windows.CloseHandle(h)
	}
}
