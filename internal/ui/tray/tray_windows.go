//go:build windows

package tray

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmDestroy      = 0x0002
	wmClose        = 0x0010
	wmUser         = 0x0400
	wmTrayIcon     = wmUser + 101
	wmLButtonUp    = 0x0202
	wmLButtonDbl   = 0x0203
	wmRButtonUp    = 0x0205
	wmCommand      = 0x0111
	nimAdd         = 0x00000000
	nimDelete      = 0x00000002
	nifMessage     = 0x00000001
	nifIcon        = 0x00000002
	nifTip         = 0x00000004
	idiApplication = 32512
	mfString       = 0x00000000
	mfSeparator    = 0x00000800
	tpmRightBtn    = 0x0002
	tpmBottomAlign = 0x0020
	tpmReturnCmd   = 0x0100

	cmdOpenUI = 1001
	cmdQuit   = 1002
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procRegisterClassExW    = user32.NewProc("RegisterClassExW")
	procCreateWindowExW     = user32.NewProc("CreateWindowExW")
	procDestroyWindow       = user32.NewProc("DestroyWindow")
	procDefWindowProcW      = user32.NewProc("DefWindowProcW")
	procGetMessageW         = user32.NewProc("GetMessageW")
	procTranslateMessage    = user32.NewProc("TranslateMessage")
	procDispatchMessageW    = user32.NewProc("DispatchMessageW")
	procPostQuitMessage     = user32.NewProc("PostQuitMessage")
	procPostMessageW        = user32.NewProc("PostMessageW")
	procLoadIconW           = user32.NewProc("LoadIconW")
	procRegisterWindowMsgW  = user32.NewProc("RegisterWindowMessageW")
	procCreatePopupMenu     = user32.NewProc("CreatePopupMenu")
	procAppendMenuW         = user32.NewProc("AppendMenuW")
	procDestroyMenu         = user32.NewProc("DestroyMenu")
	procGetCursorPos        = user32.NewProc("GetCursorPos")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procTrackPopupMenu      = user32.NewProc("TrackPopupMenu")
	procShellNotifyIconW    = shell32.NewProc("Shell_NotifyIconW")
	procGetModuleHandleW    = kernel32.NewProc("GetModuleHandleW")
)

type wndClassExW struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type point struct {
	X, Y int32
}

type winMsg struct {
	Hwnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type notifyIconDataW struct {
	Size             uint32
	Hwnd             windows.Handle
	ID               uint32
	Flags            uint32
	CallbackMessage  uint32
	Icon             windows.Handle
	Tip              [128]uint16
	State            uint32
	StateMask        uint32
	Info             [256]uint16
	TimeoutOrVersion uint32
	InfoTitle        [64]uint16
	InfoFlags        uint32
	GuidItem         windows.GUID
	BalloonIcon      windows.Handle
}

// Config configures the Windows system tray icon.
type Config struct {
	Tooltip   string
	OpenUIURL func() (string, error)
	OnQuit    func()
}

var (
	trayMu           sync.Mutex
	activeCfg        Config
	activeNID        notifyIconDataW
	taskbarCreatedID uint32
	wndProcOnce      sync.Once
	wndProcCB        uintptr
)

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

// Run starts the Pure-Go Win32 system tray message loop until ctx is cancelled or Quit is chosen.
func Run(ctx context.Context, cfg Config) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if cfg.Tooltip == "" {
		cfg.Tooltip = "TeleSense"
	}

	trayMu.Lock()
	activeCfg = cfg
	trayMu.Unlock()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, err := windows.UTF16PtrFromString("TeleSenseTrayWindow")
	if err != nil {
		return err
	}
	msgName, _ := windows.UTF16PtrFromString("TaskbarCreated")
	tc, _, _ := procRegisterWindowMsgW.Call(uintptr(unsafe.Pointer(msgName)))
	taskbarCreatedID = uint32(tc)

	wndProcOnce.Do(func() {
		wndProcCB = syscall.NewCallback(wndProc)
	})
	wc := wndClassExW{
		Size:      uint32(unsafe.Sizeof(wndClassExW{})),
		WndProc:   wndProcCB,
		Instance:  windows.Handle(hInst),
		ClassName: className,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwnd, _, createErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(className)),
		0,
		0, 0, 0, 0,
		0, 0,
		hInst,
		0,
	)
	if hwnd == 0 {
		return fmt.Errorf("tray create window: %w", createErr)
	}

	// Load embedded TeleSense 4-wush app icon (resource ID 1), falling back to default app icon.
	hIcon, _, _ := procLoadIconW.Call(hInst, 1)
	if hIcon == 0 {
		hIcon, _, _ = procLoadIconW.Call(0, uintptr(idiApplication))
	}
	var nid notifyIconDataW
	nid.Size = uint32(unsafe.Sizeof(nid))
	nid.Hwnd = windows.Handle(hwnd)
	nid.ID = 1
	nid.Flags = nifMessage | nifIcon | nifTip
	nid.CallbackMessage = wmTrayIcon
	nid.Icon = windows.Handle(hIcon)
	tipUTF16, _ := windows.UTF16FromString(cfg.Tooltip)
	copy(nid.Tip[:], tipUTF16)

	trayMu.Lock()
	activeNID = nid
	trayMu.Unlock()

	addTrayIcon(&nid)
	defer deleteTrayIcon(&nid)

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			procPostMessageW.Call(hwnd, wmClose, 0, 0)
		case <-stop:
		}
	}()

	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
	return nil
}

func addTrayIcon(nid *notifyIconDataW) {
	procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(nid)))
}

func deleteTrayIcon(nid *notifyIconDataW) {
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(nid)))
}

func showContextMenu(hwnd windows.Handle) {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	openTxt, _ := windows.UTF16PtrFromString("Open TeleSense UI")
	quitTxt, _ := windows.UTF16PtrFromString("Quit TeleSense")
	procAppendMenuW.Call(menu, mfString, cmdOpenUI, uintptr(unsafe.Pointer(openTxt)))
	procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	procAppendMenuW.Call(menu, mfString, cmdQuit, uintptr(unsafe.Pointer(quitTxt)))

	var pt point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(uintptr(hwnd))
	cmd, _, _ := procTrackPopupMenu.Call(
		menu,
		tpmRightBtn|tpmBottomAlign|tpmReturnCmd,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		uintptr(hwnd),
		0,
	)
	if cmd == cmdOpenUI {
		triggerOpenUI()
	} else if cmd == cmdQuit {
		trayMu.Lock()
		onQuit := activeCfg.OnQuit
		trayMu.Unlock()
		if onQuit != nil {
			onQuit()
		}
		procPostMessageW.Call(uintptr(hwnd), wmClose, 0, 0)
	}
}

func triggerOpenUI() {
	trayMu.Lock()
	fn := activeCfg.OpenUIURL
	trayMu.Unlock()
	if fn == nil {
		return
	}
	if u, err := fn(); err == nil && u != "" {
		_ = OpenBrowser(u)
	}
}

func wndProc(hwnd windows.Handle, msg uint32, wParam, lParam uintptr) uintptr {
	if taskbarCreatedID != 0 && msg == taskbarCreatedID {
		trayMu.Lock()
		nid := activeNID
		trayMu.Unlock()
		addTrayIcon(&nid)
		return 0
	}
	switch msg {
	case wmTrayIcon:
		switch uint32(lParam) {
		case wmLButtonUp, wmLButtonDbl:
			triggerOpenUI()
		case wmRButtonUp:
			showContextMenu(hwnd)
		}
		return 0
	case wmCommand:
		if wParam == cmdOpenUI {
			triggerOpenUI()
			return 0
		}
		if wParam == cmdQuit {
			trayMu.Lock()
			onQuit := activeCfg.OnQuit
			trayMu.Unlock()
			if onQuit != nil {
				onQuit()
			}
			procPostMessageW.Call(uintptr(hwnd), wmClose, 0, 0)
			return 0
		}
	case wmClose:
		procDestroyWindow.Call(uintptr(hwnd))
		return 0
	case wmDestroy:
		trayMu.Lock()
		nid := activeNID
		trayMu.Unlock()
		deleteTrayIcon(&nid)
		procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(msg), wParam, lParam)
	return ret
}
