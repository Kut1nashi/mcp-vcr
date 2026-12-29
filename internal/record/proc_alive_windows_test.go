//go:build windows

package record_test

import (
	"syscall"
	"unsafe"
)

const processQueryLimitedInformation = 0x1000
const stillActive = 259

var (
	kernel32Test        = syscall.NewLazyDLL("kernel32.dll")
	procGetExitCodeTest = kernel32Test.NewProc("GetExitCodeProcess")
)

func processAlive(pid int) bool {
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(h)

	var code uint32
	r, _, _ := procGetExitCodeTest.Call(uintptr(h), uintptr(unsafe.Pointer(&code)))
	if r == 0 {
		return false
	}
	return code == stillActive
}
