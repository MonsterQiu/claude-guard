//go:build windows

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

const attachParentProcess = ^uintptr(0) // ATTACH_PARENT_PROCESS ((DWORD)-1)

var (
	modKernel32Console = windows.NewLazySystemDLL("kernel32.dll")
	procAttachConsole  = modKernel32Console.NewProc("AttachConsole")
)

func hasValidStdHandle(stdID uint32) bool {
	h, err := windows.GetStdHandle(stdID)
	if err != nil || h == 0 || h == windows.InvalidHandle {
		return false
	}
	_, err = windows.GetFileType(h)
	return err == nil
}

// attachParentConsoleIfNeeded attaches a Windows GUI-subsystem binary to its parent
// console when invoked for CLI subcommands, re-binding only missing/invalid stdio
// handles so redirected pipes and files are never clobbered.
func attachParentConsoleIfNeeded() {
	inValid := hasValidStdHandle(windows.STD_INPUT_HANDLE)
	outValid := hasValidStdHandle(windows.STD_OUTPUT_HANDLE)
	errValid := hasValidStdHandle(windows.STD_ERROR_HANDLE)
	if inValid && outValid && errValid {
		return
	}

	r1, _, err := procAttachConsole.Call(attachParentProcess)
	if r1 == 0 && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return
	}

	if !inValid {
		if f, err := os.OpenFile("CONIN$", os.O_RDWR, 0); err == nil {
			os.Stdin = f
			_ = windows.SetStdHandle(windows.STD_INPUT_HANDLE, windows.Handle(f.Fd()))
		}
	}
	if !outValid {
		if f, err := os.OpenFile("CONOUT$", os.O_RDWR, 0); err == nil {
			os.Stdout = f
			_ = windows.SetStdHandle(windows.STD_OUTPUT_HANDLE, windows.Handle(f.Fd()))
		}
	}
	if !errValid {
		if f, err := os.OpenFile("CONOUT$", os.O_RDWR, 0); err == nil {
			os.Stderr = f
			_ = windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(f.Fd()))
		}
	}
}
