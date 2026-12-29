//go:build !windows

package proc

import (
	"os/exec"
	"syscall"
)

func configureSysProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

func attachProcessTree(cmd *exec.Cmd) (func() error, error) {
	if cmd == nil || cmd.Process == nil {
		return nil, nil
	}
	pgid := cmd.Process.Pid
	return func() error {
		// Send SIGKILL to the entire process group (negative pgid).
		if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil && err != syscall.ESRCH {
			return err
		}
		return nil
	}, nil
}
