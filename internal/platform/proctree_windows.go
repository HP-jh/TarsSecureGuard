//go:build windows

package platform

// v3.0.1 Tier 1 Windows 平台执行器（[TIER1_PROC_TIMEOUT] 进程树清理）：
// 子进程绑定 Job Object（JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE），超时时
// TerminateJobObject 清理整棵进程树；宿主意外退出时 Job 句柄关闭同样兜底清场。
// Job Object 创建/绑定失败（如父进程已在不允许嵌套的 Job 中）时降级为
// 单进程 Kill，功能不缺失、只弱化孙进程清理。

import (
	"os/exec"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	modkernel32               = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW      = modkernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObj  = modkernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObj = modkernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject    = modkernel32.NewProc("TerminateJobObject")
	procCloseHandle           = modkernel32.NewProc("CloseHandle")
	procOpenProcess           = modkernel32.NewProc("OpenProcess")
)

const (
	jobObjectExtendedLimitInfoClass = 9
	jobObjectLimitKillOnJobClose    = 0x00002000
	processSetQuota                 = 0x0100
	processTerminate                = 0x0001
)

type ioCounters struct {
	ReadOperationCount, WriteOperationCount, OtherOperationCount,
	ReadTransferCount, WriteTransferCount, OtherTransferCount uint64
}

type jobObjectBasicLimitInfo struct {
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

type jobObjectExtendedLimitInfo struct {
	BasicLimitInformation jobObjectBasicLimitInfo
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// newKillOnCloseJob 建一个"句柄关闭即杀"的 Job；失败返回 0（调用方降级为单进程 Kill）。
func newKillOnCloseJob() syscall.Handle {
	h, _, _ := procCreateJobObjectW.Call(0, 0)
	if h == 0 {
		return 0
	}
	job := syscall.Handle(h)
	info := jobObjectExtendedLimitInfo{}
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	procSetInformationJobObj.Call(
		uintptr(job), jobObjectExtendedLimitInfoClass,
		uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	return job
}

// assignToJob 把已启动的进程绑进 Job。os.Process 无公开句柄，按 pid 重开。
func assignToJob(job syscall.Handle, pid int) bool {
	if job == 0 || pid <= 0 {
		return false
	}
	hProc, _, _ := procOpenProcess.Call(processSetQuota|processTerminate, 0, uintptr(pid))
	if hProc == 0 {
		return false
	}
	defer procCloseHandle.Call(hProc)
	r, _, _ := procAssignProcessToJobObj.Call(uintptr(job), hProc)
	return r != 0
}

func pidOf(cmd *exec.Cmd) int {
	if cmd == nil || cmd.Process == nil {
		return 0
	}
	return cmd.Process.Pid
}

// AttachKillTree 在 cmd.Start 成功后把进程绑进 KillOnClose Job，返回幂等的强杀函数：
// 绑定成功则清整棵进程树，失败降级为单进程 Kill。sidecar 与 tier1 共用这一份实现
// （此前同款代码在 sidecar_hub_windows.go 与 tier1_windows.go 各写了一遍）。
func AttachKillTree(cmd *exec.Cmd) func() {
	job := newKillOnCloseJob()
	if !assignToJob(job, pidOf(cmd)) && job != 0 {
		procCloseHandle.Call(uintptr(job))
		job = 0
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			if job != 0 {
				procTerminateJobObject.Call(uintptr(job), 1)
				procCloseHandle.Call(uintptr(job))
				return
			}
			if cmd != nil && cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		})
	}
}

// Tier1ExecCmd 启动命令并以 deadline 看护：超时清理整棵进程树。
// 返回 timedOut 表示是否因超时被强制清理。
func Tier1ExecCmd(cmd *exec.Cmd, timeout time.Duration) (timedOut bool, err error) {
	ApplyHiddenWindow(cmd)
	job := newKillOnCloseJob()

	if err = cmd.Start(); err != nil {
		if job != 0 {
			procCloseHandle.Call(uintptr(job))
		}
		return false, err
	}
	if !assignToJob(job, pidOf(cmd)) && job != 0 {
		procCloseHandle.Call(uintptr(job))
		job = 0
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
		if job != 0 {
			procCloseHandle.Call(uintptr(job))
		}
		return false, err
	case <-time.After(timeout):
		if job != 0 {
			procTerminateJobObject.Call(uintptr(job), 1)
			procCloseHandle.Call(uintptr(job))
		} else {
			_ = cmd.Process.Kill()
		}
		<-done
		return true, nil
	}
}
