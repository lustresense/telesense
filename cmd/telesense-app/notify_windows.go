//go:build windows

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	appUser32        = windows.NewLazySystemDLL("user32.dll")
	appProcMsgBoxW   = appUser32.NewProc("MessageBoxW")
)

func showStartupError(title, msg string) {
	tPtr, _ := windows.UTF16PtrFromString(title)
	mPtr, _ := windows.UTF16PtrFromString(msg)
	_, _, _ = appProcMsgBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), 0x00000010) // MB_OK | MB_ICONERROR
}
