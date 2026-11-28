//go:build windows

package sandbox

// sandbox_windows.go —— Job Object 限制子进程。
//
// 顺序：OpenProcess → CreateJobObject → SetInformationJobObject（内存/进程数）
// → SetInformationJobObject（CPU 速率）→ AssignProcessToJobObject。
// 失败任一步都返回降级原因，不假装成功；已创建的句柄由 Close 释放。
//
// 已知窗口：进程已经跑起来才被放进 Job，理论上存在极短的"未约束"窗口。
// 彻底消除需要 CreateProcess(CREATE_SUSPENDED)，超出 stdlib exec.Cmd 能力，
// 在 ADR-0007 里记为已知限制。

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	processSetQuota                    = 0x0100
	processTerminate                   = 0x0001
	jobObjectExtendedLimitInformation  = 9
	jobObjectCPURateControlInformation = 15

	limitProcessMemory = 0x00000100
	limitJobMemory     = 0x00000200
	limitActiveProcess = 0x00000008
	limitKillOnClose   = 0x00002000

	cpuRateControlEnable = 0x1
)

var (
	kernel32                     = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW         = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = kernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = kernel32.NewProc("AssignProcessToJobObject")
	procOpenProcess              = kernel32.NewProc("OpenProcess")
	procCloseHandle              = kernel32.NewProc("CloseHandle")
)

type joBasicLimit struct {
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

type joExtendedLimit struct {
	Basic                 joBasicLimit
	IoInfo                [6]uint64 // Read/Write/Other × OperationCount/TransferCount
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

type joCPURate struct {
	ControlFlags uint32
	CpuRate      uint32
}

type jobHandle struct {
	pid     int
	job     syscall.Handle
	proc    syscall.Handle
	applied []string
	reason  string
}

func (h *jobHandle) PID() int          { return h.pid }
func (h *jobHandle) Applied() []string { return h.applied }
func (h *jobHandle) Degraded() string  { return h.reason }
func (h *jobHandle) Close() error {
	if h.job != 0 {
		procCloseHandle.Call(uintptr(h.job))
		h.job = 0
	}
	if h.proc != 0 {
		procCloseHandle.Call(uintptr(h.proc))
		h.proc = 0
	}
	return nil
}

func constrainPlatform(pid int, spec Spec) (Handle, []string, string) {
	h := &jobHandle{pid: pid}
	if spec.MemoryMB <= 0 && spec.ProcessLimit <= 0 && spec.CPUPercent <= 0 {
		h.reason = "未请求任何限制"
		return h, nil, h.reason
	}

	proc, _, err := procOpenProcess.Call(processSetQuota|processTerminate, 0, uintptr(pid))
	if proc == 0 {
		h.reason = "OpenProcess 失败: " + err.Error()
		return h, nil, h.reason
	}
	h.proc = syscall.Handle(proc)

	job, _, jerr := procCreateJobObjectW.Call(0, 0)
	if job == 0 {
		h.reason = "CreateJobObject 失败: " + jerr.Error()
		return h, nil, h.reason
	}
	h.job = syscall.Handle(job)

	var ext joExtendedLimit
	flags := uint32(limitKillOnClose)
	if spec.MemoryMB > 0 {
		flags |= limitProcessMemory | limitJobMemory
		ext.ProcessMemoryLimit = uintptr(spec.MemoryMB) << 20
		ext.JobMemoryLimit = uintptr(spec.MemoryMB) << 20
	}
	if spec.ProcessLimit > 0 {
		flags |= limitActiveProcess
		ext.Basic.ActiveProcessLimit = uint32(spec.ProcessLimit)
	}
	ext.Basic.LimitFlags = flags
	ok, _, serr := procSetInformationJobObject.Call(
		uintptr(h.job), jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&ext)), unsafe.Sizeof(ext))
	if ok == 0 {
		h.reason = "SetInformationJobObject(extended) 失败: " + serr.Error()
	} else {
		if spec.MemoryMB > 0 {
			h.applied = append(h.applied, fmt.Sprintf("memory=%dMB", spec.MemoryMB))
		}
		if spec.ProcessLimit > 0 {
			h.applied = append(h.applied, fmt.Sprintf("procs=%d", spec.ProcessLimit))
		}
	}

	if spec.CPUPercent > 0 {
		rate := uint32(spec.CPUPercent * 100) // CpuRate 以 1/10000 为单位
		if rate > 10000 {
			rate = 10000
		}
		cpu := joCPURate{ControlFlags: cpuRateControlEnable, CpuRate: rate}
		okCPU, _, cerr := procSetInformationJobObject.Call(
			uintptr(h.job), jobObjectCPURateControlInformation,
			uintptr(unsafe.Pointer(&cpu)), unsafe.Sizeof(cpu))
		if okCPU == 0 {
			h.reason = appendWin(h.reason, "CPU 速率限制失败: "+cerr.Error())
		} else {
			h.applied = append(h.applied, fmt.Sprintf("cpu=%d%%", spec.CPUPercent))
		}
	}

	okAssign, _, aerr := procAssignProcessToJobObject.Call(uintptr(h.job), uintptr(h.proc))
	if okAssign == 0 {
		h.reason = appendWin(h.reason, "AssignProcessToJobObject 失败: "+aerr.Error())
	} else {
		h.applied = append(h.applied, "job.assigned")
	}
	return h, h.applied, h.reason
}

func appendWin(a, b string) string {
	if a == "" {
		return b
	}
	return a + "；" + b
}
