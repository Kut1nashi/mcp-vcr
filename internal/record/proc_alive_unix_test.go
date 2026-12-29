//go:build !windows

package record_test

import "syscall"

func processAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}
