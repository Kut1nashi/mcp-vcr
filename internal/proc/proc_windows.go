//go:build windows

package proc

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"
)

const (
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose        = 0x2000
	processSetQuota                     = 0x0100
	processTerminate                    = 0x0001
	createNewProcessGroup               = 0x00000200
)

var (
	kernel32                     = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW         = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = kernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = kernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject       = kernel32.NewProc("TerminateJobObject")
)

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInformationStruct struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

func configureSysProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNewProcessGroup,
	}
}

// attachProcessTree binds cmd to a Windows Job Object configured with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so descendants are terminated cleanly.
func attachProcessTree(cmd *exec.Cmd) (func() error, error) {
	if cmd == nil || cmd.Process == nil {
		return nil, fmt.Errorf("process not started")
	}

	job, _, err := procCreateJobObjectW.Call(0, 0)
	if job == 0 {
		return nil, fmt.Errorf("CreateJobObjectW failed: %w", err)
	}

	info := jobObjectExtendedLimitInformationStruct{
		BasicLimitInformation: jobObjectBasicLimitInformation{
			LimitFlags: jobObjectLimitKillOnJobClose,
		},
	}

	r, _, err := procSetInformationJobObject.Call(
		job,
		uintptr(jobObjectExtendedLimitInformation),
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Sizeof(info)),
	)
	if r == 0 {
		_ = syscall.CloseHandle(syscall.Handle(job))
		return nil, fmt.Errorf("SetInformationJobObject failed: %w", err)
	}

	procHandle, err := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = syscall.CloseHandle(syscall.Handle(job))
		return nil, fmt.Errorf("OpenProcess(%d) failed: %w", cmd.Process.Pid, err)
	}

	r, _, assignErr := procAssignProcessToJobObject.Call(job, uintptr(procHandle))
	_ = syscall.CloseHandle(procHandle)
	if r == 0 {
		_ = syscall.CloseHandle(syscall.Handle(job))
		return nil, fmt.Errorf("AssignProcessToJobObject failed: %w", assignErr)
	}

	jobHandle := syscall.Handle(job)
	return func() error {
		// Explicitly terminate remaining processes in the job before closing handle.
		_, _, _ = procTerminateJobObject.Call(uintptr(jobHandle), 1)
		return syscall.CloseHandle(jobHandle)
	}, nil
}
