//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/lustresense/telesense/internal/daemon"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	wmCreate          = 0x0001
	wmDestroy         = 0x0002
	wmPaint           = 0x000F
	wmClose           = 0x0010
	wmSetFont         = 0x0030
	wmCommand         = 0x0111
	wmCtlColorStatic  = 0x0138
	wmUser            = 0x0400
	wmInstallProgress = wmUser + 10
	wmInstallDone     = wmUser + 11

	wsOverlapped   = 0x00000000
	wsCaption      = 0x00C00000
	wsSysMenu      = 0x00080000
	wsMinimizeBox  = 0x00020000
	wsChild        = 0x40000000
	wsVisible      = 0x10000000
	wsTabStop      = 0x00010000
	wsExClientEdge = 0x00000200

	esAutoHScroll = 0x0080

	bsPushButton    = 0x00000000
	bsDefPushButton = 0x00000001
	bsAutoCheckBox  = 0x00000003
	bmGetCheck      = 0x00F0
	bmSetCheck      = 0x00F1
	bstChecked      = 1

	ssLeft       = 0x00000000
	ssEtchedHorz = 0x00000010

	enChange = 0x0300

	pbmSetRange32 = wmUser + 6
	pbmSetPos     = wmUser + 2

	swShow = 5

	smCxScreen = 0
	smCyScreen = 1

	colorBtnFace = 15

	mbOK              = 0x00000000
	mbYesNo           = 0x00000004
	mbIconError       = 0x00000010
	mbIconQuestion    = 0x00000020
	mbIconInformation = 0x00000040
	idYes             = 6

	bifReturnOnlyFSDirs = 0x00000001
	bifEditBox          = 0x00000010
	bifNewDialogStyle   = 0x00000040

	driveFixed = 3

	idEditDir      = 201
	idBtnBrowse    = 202
	idLblPreview   = 203
	idChkAutostart = 204
	idChkLaunch    = 205
	idProgress     = 206
	idLblStatus    = 207
	idBtnInstall   = 208
	idBtnCancel    = 209
	idLblTitle     = 210
	idLblSubtitle  = 211

	uninstallRegPath = `Software\Microsoft\Windows\CurrentVersion\Uninstall\TeleSense`
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	ole32    = windows.NewLazySystemDLL("ole32.dll")
	comctl32 = windows.NewLazySystemDLL("comctl32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procSetProcessDPIAware = user32.NewProc("SetProcessDPIAware")
	procRegisterClassExW   = user32.NewProc("RegisterClassExW")
	procCreateWindowExW    = user32.NewProc("CreateWindowExW")
	procDestroyWindow      = user32.NewProc("DestroyWindow")
	procDefWindowProcW     = user32.NewProc("DefWindowProcW")
	procGetMessageW        = user32.NewProc("GetMessageW")
	procTranslateMessage   = user32.NewProc("TranslateMessage")
	procDispatchMessageW   = user32.NewProc("DispatchMessageW")
	procPostQuitMessage    = user32.NewProc("PostQuitMessage")
	procPostMessageW       = user32.NewProc("PostMessageW")
	procSendMessageW       = user32.NewProc("SendMessageW")
	procShowWindow         = user32.NewProc("ShowWindow")
	procUpdateWindow       = user32.NewProc("UpdateWindow")
	procEnableWindow       = user32.NewProc("EnableWindow")
	procSetWindowTextW     = user32.NewProc("SetWindowTextW")
	procGetWindowTextW     = user32.NewProc("GetWindowTextW")
	procGetWindowTextLenW  = user32.NewProc("GetWindowTextLengthW")
	procGetSystemMetrics   = user32.NewProc("GetSystemMetrics")
	procLoadCursorW        = user32.NewProc("LoadCursorW")
	procLoadIconW          = user32.NewProc("LoadIconW")
	procLoadImageW         = user32.NewProc("LoadImageW")
	procDrawIconEx         = user32.NewProc("DrawIconEx")
	procMessageBoxW        = user32.NewProc("MessageBoxW")
	procBeginPaint         = user32.NewProc("BeginPaint")
	procEndPaint           = user32.NewProc("EndPaint")
	procFillRect           = user32.NewProc("FillRect")
	procGetSysColorBrush   = user32.NewProc("GetSysColorBrush")

	procCreateFontW      = gdi32.NewProc("CreateFontW")
	procCreateSolidBrush = gdi32.NewProc("CreateSolidBrush")
	procDeleteObject     = gdi32.NewProc("DeleteObject")
	procSetBkMode        = gdi32.NewProc("SetBkMode")
	procSetTextColor     = gdi32.NewProc("SetTextColor")

	procSHBrowseForFolderW  = shell32.NewProc("SHBrowseForFolderW")
	procSHGetPathFromIDList = shell32.NewProc("SHGetPathFromIDListW")

	procOleInitialize   = ole32.NewProc("OleInitialize")
	procOleUninitialize = ole32.NewProc("OleUninitialize")
	procCoTaskMemFree   = ole32.NewProc("CoTaskMemFree")

	procInitCommonControlsEx = comctl32.NewProc("InitCommonControlsEx")

	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
	procGetDriveTypeW    = kernel32.NewProc("GetDriveTypeW")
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

type rect struct {
	Left, Top, Right, Bottom int32
}

type paintStruct struct {
	HDC         windows.Handle
	FErase      int32
	RcPaint     rect
	FRestore    int32
	FIncUpdate  int32
	RgbReserved [32]byte
}

type winMsg struct {
	Hwnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	PtX     int32
	PtY     int32
}

type initCommonControlsExStruct struct {
	Size uint32
	ICC  uint32
}

type browseInfoW struct {
	HwndOwner      windows.Handle
	PidlRoot       uintptr
	PszDisplayName *uint16
	LpszTitle      *uint16
	UlFlags        uint32
	Lpfn           uintptr
	LParam         uintptr
	IImage         int32
}

type wizardState struct {
	mu           sync.Mutex
	hwnd         windows.Handle
	hEditDir     windows.Handle
	hBtnBrowse   windows.Handle
	hLblPreview  windows.Handle
	hChkAuto     windows.Handle
	hChkLaunch   windows.Handle
	hProgress    windows.Handle
	hLblStatus   windows.Handle
	hBtnInstall  windows.Handle
	hBtnCancel   windows.Handle
	hLblTitle    windows.Handle
	hLblSubtitle windows.Handle

	fontTitle  windows.Handle
	fontBody   windows.Handle
	fontSmall  windows.Handle
	brushWhite windows.Handle
	brushLine  windows.Handle
	headerIcon windows.Handle

	installing bool
	finished   bool
	statusText string
	installErr error
	result     *InstallResult
}

var activeWizard *wizardState

func main() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	for _, arg := range os.Args[1:] {
		if arg == "--uninstall" {
			runUninstall()
			return
		}
	}

	_, _, _ = procSetProcessDPIAware.Call()
	_, _, _ = procOleInitialize.Call(0)
	defer procOleUninitialize.Call()

	icc := initCommonControlsExStruct{
		Size: uint32(unsafe.Sizeof(initCommonControlsExStruct{})),
		ICC:  0x00000020 | 0x00004000, // ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES
	}
	_, _, _ = procInitCommonControlsEx.Call(uintptr(unsafe.Pointer(&icc)))

	if err := runWizardUI(); err != nil {
		showMsgBox(0, "TeleSense Setup", "Gagal membuka Setup Wizard:\n"+err.Error(), mbOK|mbIconError)
		os.Exit(1)
	}
}

func defaultInstallDir() string {
	for _, drive := range []string{`D:\`, `E:\`} {
		ptr, err := windows.UTF16PtrFromString(drive)
		if err == nil {
			dt, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(ptr)))
			if dt == driveFixed {
				return drive + "TeleSense"
			}
		}
	}
	return `C:\TeleSense`
}

func runWizardUI() error {
	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, err := windows.UTF16PtrFromString("TeleSenseSetupWizardClass")
	if err != nil {
		return err
	}
	titlePtr, err := windows.UTF16PtrFromString("TeleSense Setup Wizard")
	if err != nil {
		return err
	}

	hCursor, _, _ := procLoadCursorW.Call(0, 32512) // IDC_ARROW
	hIcon, _, _ := procLoadIconW.Call(hInst, 1)    // Embedded TeleSense 4-wush icon
	if hIcon == 0 {
		hIcon, _, _ = procLoadIconW.Call(0, 32512) // IDI_APPLICATION fallback
	}
	hHeaderIcon, _, _ := procLoadImageW.Call(hInst, 1, 1, 44, 44, 0) // IMAGE_ICON 44x44

	st := &wizardState{headerIcon: windows.Handle(hHeaderIcon)}
	activeWizard = st

	wc := wndClassExW{
		Size:       uint32(unsafe.Sizeof(wndClassExW{})),
		WndProc:    syscall.NewCallback(wizardWndProc),
		Instance:   windows.Handle(hInst),
		Icon:       windows.Handle(hIcon),
		IconSm:     windows.Handle(hIcon),
		Cursor:     windows.Handle(hCursor),
		Background: windows.Handle(colorBtnFace + 1),
		ClassName:  className,
	}
	if atom, _, callErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); atom == 0 {
		return fmt.Errorf("RegisterClassExW: %w", callErr)
	}

	const winW, winH = 560, 420
	scrW, _, _ := procGetSystemMetrics.Call(smCxScreen)
	scrH, _, _ := procGetSystemMetrics.Call(smCyScreen)
	posX := (int32(scrW) - winW) / 2
	posY := (int32(scrH) - winH) / 2
	if posX < 0 {
		posX = 40
	}
	if posY < 0 {
		posY = 40
	}

	style := uintptr(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox | wsVisible)
	hwnd, _, callErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(titlePtr)),
		style,
		uintptr(posX), uintptr(posY), winW, winH,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW: %w", callErr)
	}
	st.hwnd = windows.Handle(hwnd)

	_, _, _ = procShowWindow.Call(hwnd, swShow)
	_, _, _ = procUpdateWindow.Call(hwnd)

	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
	return nil
}

func wizardWndProc(hwnd windows.Handle, msg uint32, wParam, lParam uintptr) uintptr {
	st := activeWizard
	switch msg {
	case wmCreate:
		st.hwnd = hwnd
		st.initControls(hwnd)
		return 0

	case wmPaint:
		var ps paintStruct
		hdc, _, _ := procBeginPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
		if hdc != 0 {
			hdrRect := rect{Left: 0, Top: 0, Right: 560, Bottom: 76}
			_, _, _ = procFillRect.Call(hdc, uintptr(unsafe.Pointer(&hdrRect)), uintptr(st.brushWhite))
			if st.headerIcon != 0 {
				_, _, _ = procDrawIconEx.Call(hdc, 22, 16, uintptr(st.headerIcon), 44, 44, 0, 0, 0x0003) // DI_NORMAL
			}
			lineRect := rect{Left: 0, Top: 76, Right: 560, Bottom: 77}
			_, _, _ = procFillRect.Call(hdc, uintptr(unsafe.Pointer(&lineRect)), uintptr(st.brushLine))
			_, _, _ = procEndPaint.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&ps)))
		}
		return 0

	case wmCtlColorStatic:
		ctrl := windows.Handle(lParam)
		hdc := wParam
		if ctrl == st.hLblTitle || ctrl == st.hLblSubtitle {
			_, _, _ = procSetBkMode.Call(hdc, 1) // TRANSPARENT
			if ctrl == st.hLblTitle {
				_, _, _ = procSetTextColor.Call(hdc, 0x001F1F1F)
			} else {
				_, _, _ = procSetTextColor.Call(hdc, 0x00555555)
			}
			return uintptr(st.brushWhite)
		}
		_, _, _ = procSetBkMode.Call(hdc, 1)
		if ctrl == st.hLblPreview {
			_, _, _ = procSetTextColor.Call(hdc, 0x00665500)
		}
		b, _, _ := procGetSysColorBrush.Call(colorBtnFace)
		return b

	case wmCommand:
		id := uint16(wParam & 0xFFFF)
		code := uint16((wParam >> 16) & 0xFFFF)
		switch id {
		case idEditDir:
			if code == enChange {
				st.updatePreview()
			}
		case idBtnBrowse:
			st.onBrowse()
		case idBtnInstall:
			st.onInstallOrFinish()
		case idBtnCancel:
			if !st.isInstalling() {
				_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
			}
		}
		return 0

	case wmInstallProgress:
		pct := int(wParam)
		_, _, _ = procSendMessageW.Call(uintptr(st.hProgress), pbmSetPos, uintptr(pct), 0)
		st.mu.Lock()
		txt := st.statusText
		st.mu.Unlock()
		setWindowText(st.hLblStatus, txt)
		return 0

	case wmInstallDone:
		st.onInstallDone(wParam != 0)
		return 0

	case wmClose:
		if st.isInstalling() {
			return 0
		}
		_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
		return 0

	case wmDestroy:
		st.cleanupGDI()
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(msg), wParam, lParam)
	return ret
}

func (st *wizardState) initControls(hwnd windows.Handle) {
	st.fontTitle = createUIFont("Segoe UI", -20, 700)
	st.fontBody = createUIFont("Segoe UI", -14, 400)
	st.fontSmall = createUIFont("Segoe UI", -12, 400)
	st.brushWhite = createSolidBrush(0x00FFFFFF)
	st.brushLine = createSolidBrush(0x00DCDCDC)

	// Header texts (aligned cleanly next to the 44x44 TeleSense logo)
	st.hLblTitle = createCtrl(hwnd, 0, "STATIC", "TeleSense Setup Wizard", wsChild|wsVisible|ssLeft, 78, 14, 450, 28, idLblTitle, st.fontTitle)
	st.hLblSubtitle = createCtrl(hwnd, 0, "STATIC", fmt.Sprintf("v%s  |  Instalasi Portable Tanpa Folder Sampah di Drive C:", appVersion), wsChild|wsVisible|ssLeft, 78, 44, 450, 20, idLblSubtitle, st.fontSmall)

	// Directory section
	createCtrl(hwnd, 0, "STATIC", "Pilih Folder Instalasi (semua file & folder .telesense akan masuk ke sini):", wsChild|wsVisible|ssLeft, 24, 96, 500, 20, 0, st.fontBody)
	st.hEditDir = createCtrl(hwnd, wsExClientEdge, "EDIT", defaultInstallDir(), wsChild|wsVisible|wsTabStop|esAutoHScroll, 24, 122, 404, 28, idEditDir, st.fontBody)
	st.hBtnBrowse = createCtrl(hwnd, 0, "BUTTON", "Browse...", wsChild|wsVisible|wsTabStop|bsPushButton, 438, 122, 88, 28, idBtnBrowse, st.fontBody)
	st.hLblPreview = createCtrl(hwnd, 0, "STATIC", "", wsChild|wsVisible|ssLeft, 24, 156, 502, 20, idLblPreview, st.fontSmall)

	// Options checkboxes
	st.hChkAuto = createCtrl(hwnd, 0, "BUTTON", "Jalankan TeleSense otomatis saat Windows menyala (Startup)", wsChild|wsVisible|wsTabStop|bsAutoCheckBox, 24, 192, 490, 22, idChkAutostart, st.fontBody)
	st.hChkLaunch = createCtrl(hwnd, 0, "BUTTON", "Buka TeleSense Web Console setelah instalasi selesai", wsChild|wsVisible|wsTabStop|bsAutoCheckBox, 24, 220, 490, 22, idChkLaunch, st.fontBody)
	_, _, _ = procSendMessageW.Call(uintptr(st.hChkAuto), bmSetCheck, bstChecked, 0)
	_, _, _ = procSendMessageW.Call(uintptr(st.hChkLaunch), bmSetCheck, bstChecked, 0)

	// Progress bar + status
	st.hProgress = createCtrl(hwnd, 0, "msctls_progress32", "", wsChild|wsVisible, 24, 266, 502, 20, idProgress, 0)
	_, _, _ = procSendMessageW.Call(uintptr(st.hProgress), pbmSetRange32, 0, 100)
	st.hLblStatus = createCtrl(hwnd, 0, "STATIC", "Siap menginstal. Klik Install untuk memulai.", wsChild|wsVisible|ssLeft, 24, 294, 502, 20, idLblStatus, st.fontSmall)

	// Footer separator & buttons
	createCtrl(hwnd, 0, "STATIC", "", wsChild|wsVisible|ssEtchedHorz, 0, 330, 560, 2, 0, 0)
	st.hBtnInstall = createCtrl(hwnd, 0, "BUTTON", "Install", wsChild|wsVisible|wsTabStop|bsDefPushButton, 330, 344, 96, 30, idBtnInstall, st.fontBody)
	st.hBtnCancel = createCtrl(hwnd, 0, "BUTTON", "Batal", wsChild|wsVisible|wsTabStop|bsPushButton, 434, 344, 92, 30, idBtnCancel, st.fontBody)

	st.updatePreview()
}

func (st *wizardState) updatePreview() {
	raw := strings.TrimSpace(getWindowText(st.hEditDir))
	norm, err := NormalizeInstallDir(raw)
	if err != nil {
		setWindowText(st.hLblPreview, "Masukkan path absolut, contoh: D:\\TeleSense")
		return
	}
	setWindowText(st.hLblPreview, fmt.Sprintf("Data & .telesense: %s\\.telesense  (0 folder di C:\\Users)", norm))
}

func (st *wizardState) onBrowse() {
	picked := browseForFolder(st.hwnd, "Pilih folder tujuan instalasi TeleSense (misal D:\\TeleSense):")
	if picked == "" {
		return
	}
	norm, err := NormalizeInstallDir(picked)
	if err == nil {
		// If user picked a general folder like D:\Apps, suggest D:\Apps\TeleSense unless it already ends with TeleSense.
		if !strings.EqualFold(filepath.Base(norm), "TeleSense") {
			norm = norm + `\TeleSense`
		}
		setWindowText(st.hEditDir, norm)
	} else {
		setWindowText(st.hEditDir, picked)
	}
	st.updatePreview()
}

func (st *wizardState) onInstallOrFinish() {
	st.mu.Lock()
	finished := st.finished
	res := st.result
	st.mu.Unlock()

	if finished {
		launchChecked := isChecked(st.hChkLaunch)
		if launchChecked && res != nil && res.AppPath != "" {
			cmd := exec.Command(res.AppPath)
			cmd.Dir = res.InstallDir
			_ = cmd.Start()
		}
		_, _, _ = procDestroyWindow.Call(uintptr(st.hwnd))
		return
	}

	rawDir := getWindowText(st.hEditDir)
	normDir, err := NormalizeInstallDir(rawDir)
	if err != nil {
		showMsgBox(st.hwnd, "Folder Tidak Valid", err.Error(), mbOK|mbIconError)
		return
	}
	setWindowText(st.hEditDir, normDir)

	enableAuto := isChecked(st.hChkAuto)
	cliBin, appBin, selfBin, loadErr := loadPayloads()
	if loadErr != nil {
		showMsgBox(st.hwnd, "Payload Tidak Ditemukan", loadErr.Error(), mbOK|mbIconError)
		return
	}

	st.mu.Lock()
	st.installing = true
	st.installErr = nil
	st.mu.Unlock()

	setEnabled(st.hEditDir, false)
	setEnabled(st.hBtnBrowse, false)
	setEnabled(st.hChkAuto, false)
	setEnabled(st.hBtnInstall, false)
	setEnabled(st.hBtnCancel, false)

	go func() {
		res, err := Install(InstallOptions{
			InstallDir:      normDir,
			EnableAutostart: enableAuto,
			CLIBinary:       cliBin,
			AppBinary:       appBin,
			SelfBinary:      selfBin,
		}, func(pct int, msg string) {
			st.mu.Lock()
			st.statusText = msg
			st.mu.Unlock()
			_, _, _ = procPostMessageW.Call(uintptr(st.hwnd), wmInstallProgress, uintptr(pct), 0)
		})

		if err == nil {
			if enableAuto {
				_ = daemon.InstallAutostart(res.AppPath)
			}
			_ = registerUninstallEntry(res)
		}

		st.mu.Lock()
		st.installing = false
		st.result = res
		st.installErr = err
		if err == nil {
			st.finished = true
		}
		st.mu.Unlock()

		okFlag := uintptr(1)
		if err != nil {
			okFlag = 0
		}
		_, _, _ = procPostMessageW.Call(uintptr(st.hwnd), wmInstallDone, okFlag, 0)
	}()
}

func (st *wizardState) onInstallDone(ok bool) {
	st.mu.Lock()
	err := st.installErr
	res := st.result
	st.mu.Unlock()

	if !ok {
		setEnabled(st.hEditDir, true)
		setEnabled(st.hBtnBrowse, true)
		setEnabled(st.hChkAuto, true)
		setEnabled(st.hBtnInstall, true)
		setEnabled(st.hBtnCancel, true)
		setWindowText(st.hLblStatus, "Instalasi gagal.")
		msg := "Terjadi kesalahan saat instalasi."
		if err != nil {
			msg = err.Error()
		}
		showMsgBox(st.hwnd, "Instalasi Gagal", msg, mbOK|mbIconError)
		return
	}

	setWindowText(st.hLblStatus, fmt.Sprintf("Selesai di %s! Klik Selesai untuk buka http://127.0.0.1:18790/ui", res.InstallDir))
	setWindowText(st.hBtnInstall, "Selesai")
	setEnabled(st.hBtnInstall, true)
	setEnabled(st.hBtnCancel, false)
}

func (st *wizardState) isInstalling() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.installing
}

func (st *wizardState) cleanupGDI() {
	for _, h := range []windows.Handle{st.fontTitle, st.fontBody, st.fontSmall, st.brushWhite, st.brushLine} {
		if h != 0 {
			_, _, _ = procDeleteObject.Call(uintptr(h))
		}
	}
}

func loadPayloads() (cliBin, appBin, selfBin []byte, err error) {
	cliBin = embeddedCLIBinary
	appBin = embeddedAppBinary
	exePath, exeErr := os.Executable()
	if exeErr == nil && exePath != "" {
		if raw, rerr := os.ReadFile(exePath); rerr == nil {
			selfBin = raw
		}
		exeDir := filepath.Dir(exePath)
		if len(cliBin) == 0 {
			for _, name := range []string{"telesense-windows-amd64.exe", "telesense.exe"} {
				if raw, rerr := os.ReadFile(filepath.Join(exeDir, name)); rerr == nil && len(raw) > 0 {
					cliBin = raw
					break
				}
			}
		}
		if len(appBin) == 0 {
			for _, name := range []string{"telesense-app-windows-amd64.exe", "telesense-app.exe"} {
				if raw, rerr := os.ReadFile(filepath.Join(exeDir, name)); rerr == nil && len(raw) > 0 {
					appBin = raw
					break
				}
			}
		}
	}
	if len(cliBin) == 0 || len(appBin) == 0 {
		return nil, nil, nil, fmt.Errorf("file telesense.exe atau telesense-app.exe tidak tersedia di dalam paket setup")
	}
	return cliBin, appBin, selfBin, nil
}

func registerUninstallEntry(res *InstallResult) error {
	if res == nil || res.UninstallPath == "" {
		return nil
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, uninstallRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	_ = k.SetStringValue("DisplayName", "TeleSense")
	_ = k.SetStringValue("DisplayVersion", appVersion)
	_ = k.SetStringValue("Publisher", "Lustresense")
	_ = k.SetStringValue("InstallLocation", res.InstallDir)
	_ = k.SetStringValue("UninstallString", fmt.Sprintf(`"%s" --uninstall`, res.UninstallPath))
	_ = k.SetDWordValue("NoModify", 1)
	_ = k.SetDWordValue("NoRepair", 1)
	return nil
}

func runUninstall() {
	exePath, err := os.Executable()
	if err != nil {
		return
	}
	installDir := filepath.Dir(exePath)
	ans := showMsgBox(0, "Uninstall TeleSense",
		fmt.Sprintf("Hapus instalasi TeleSense dari:\n%s ?", installDir),
		mbYesNo|mbIconQuestion)
	if ans != idYes {
		return
	}
	removeData := showMsgBox(0, "Hapus Data .telesense?",
		"Apakah kamu juga ingin menghapus folder data .telesense (database obrolan, memori, dan pengaturan)?\n\nPilih No untuk menyimpan data kamu.",
		mbYesNo|mbIconQuestion) == idYes

	_ = daemon.UninstallAutostart()
	_ = registry.DeleteKey(registry.CURRENT_USER, uninstallRegPath)
	if err := UninstallFiles(installDir, removeData); err != nil {
		showMsgBox(0, "Uninstall TeleSense", "Sebagian file gagal dihapus (pastikan TeleSense sudah ditutup dari tray):\n"+err.Error(), mbOK|mbIconError)
		return
	}
	showMsgBox(0, "Uninstall TeleSense", "TeleSense berhasil dihapus dari perangkat ini.", mbOK|mbIconInformation)
}

func browseForFolder(owner windows.Handle, title string) string {
	titlePtr, _ := windows.UTF16PtrFromString(title)
	displayBuf := make([]uint16, windows.MAX_PATH)
	bi := browseInfoW{
		HwndOwner:      owner,
		PszDisplayName: &displayBuf[0],
		LpszTitle:      titlePtr,
		UlFlags:        bifReturnOnlyFSDirs | bifNewDialogStyle | bifEditBox,
	}
	pidl, _, _ := procSHBrowseForFolderW.Call(uintptr(unsafe.Pointer(&bi)))
	if pidl == 0 {
		return ""
	}
	defer procCoTaskMemFree.Call(pidl)

	pathBuf := make([]uint16, windows.MAX_PATH*2)
	ok, _, _ := procSHGetPathFromIDList.Call(pidl, uintptr(unsafe.Pointer(&pathBuf[0])))
	if ok == 0 {
		return ""
	}
	return windows.UTF16ToString(pathBuf)
}

func createCtrl(parent windows.Handle, exStyle uintptr, className, text string, style uintptr, x, y, w, h int32, id uintptr, font windows.Handle) windows.Handle {
	clsPtr, _ := windows.UTF16PtrFromString(className)
	txtPtr, _ := windows.UTF16PtrFromString(text)
	hInst, _, _ := procGetModuleHandleW.Call(0)
	hwnd, _, _ := procCreateWindowExW.Call(
		exStyle,
		uintptr(unsafe.Pointer(clsPtr)),
		uintptr(unsafe.Pointer(txtPtr)),
		style,
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		uintptr(parent), id, hInst, 0,
	)
	if hwnd != 0 && font != 0 {
		_, _, _ = procSendMessageW.Call(hwnd, wmSetFont, uintptr(font), 1)
	}
	return windows.Handle(hwnd)
}

func createUIFont(face string, height, weight int32) windows.Handle {
	facePtr, _ := windows.UTF16PtrFromString(face)
	h, _, _ := procCreateFontW.Call(
		uintptr(height), 0, 0, 0,
		uintptr(weight),
		0, 0, 0,
		1, // DEFAULT_CHARSET
		0, 0,
		5, // CLEARTYPE_QUALITY
		0,
		uintptr(unsafe.Pointer(facePtr)),
	)
	return windows.Handle(h)
}

func createSolidBrush(colorRef uint32) windows.Handle {
	h, _, _ := procCreateSolidBrush.Call(uintptr(colorRef))
	return windows.Handle(h)
}

func setWindowText(hwnd windows.Handle, text string) {
	p, _ := windows.UTF16PtrFromString(text)
	_, _, _ = procSetWindowTextW.Call(uintptr(hwnd), uintptr(unsafe.Pointer(p)))
}

func getWindowText(hwnd windows.Handle) string {
	n, _, _ := procGetWindowTextLenW.Call(uintptr(hwnd))
	buf := make([]uint16, n+2)
	_, _, _ = procGetWindowTextW.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return windows.UTF16ToString(buf)
}

func setEnabled(hwnd windows.Handle, enabled bool) {
	v := uintptr(0)
	if enabled {
		v = 1
	}
	_, _, _ = procEnableWindow.Call(uintptr(hwnd), v)
}

func isChecked(hwnd windows.Handle) bool {
	r, _, _ := procSendMessageW.Call(uintptr(hwnd), bmGetCheck, 0, 0)
	return r == bstChecked
}

func showMsgBox(owner windows.Handle, title, text string, flags uintptr) int32 {
	tPtr, _ := windows.UTF16PtrFromString(title)
	mPtr, _ := windows.UTF16PtrFromString(text)
	r, _, _ := procMessageBoxW.Call(uintptr(owner), uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), flags)
	return int32(r)
}
