package sandbox

// sandbox.go —— v5.0 最小隔离层：限资源、降权限、断网络。
//
// 定位：TSG 之前所有能力都跑在同一个进程里，"内核化"只是术语。本包不追求
// gVisor 式的用户态内核，只把"新起的子进程"放进一个可限制的边界：
//   - Linux：cgroup v2（memory.max / cpu.max / pids.max），失败降级并说明原因；
//   - Windows：Job Object（进程内存/作业内存/活动进程数 + CPU 速率）；
//   - 其他平台：Noop，明确返回降级原因，不假装隔离成功。
//
// 为什么用 Attach 而不是 Start：现有调用方（MCP 子进程、平台执行器）已经
// 用 exec.Command 管生命周期，强行接管会改坏它们的 Wait/Signal 语义。
// Attach 只做"给已存在的进程加约束"，失败不影响进程本身。

import (
	"fmt"
	"sync"
)

// Spec 资源约束。零值表示"不限制"。
type Spec struct {
	CPUPercent   int  // 单核百分比（100 = 1 核），0 不限
	MemoryMB     int  // 进程内存上限（MB），0 不限
	ProcessLimit int  // 进程/线程数上限，0 不限
	AllowNetwork bool // false 时尽力断网（Linux netns，Windows 由防火墙/WFP 外部策略）
}

func (s Spec) String() string {
	return fmt.Sprintf("cpu=%d%% mem=%dMB procs=%d net=%v", s.CPUPercent, s.MemoryMB, s.ProcessLimit, s.AllowNetwork)
}

// Handle 约束句柄。Close 释放约束（Linux 删 cgroup，Windows 关 Job）。
type Handle interface {
	PID() int
	Applied() []string // 实际生效的限制项
	Degraded() string  // 非空表示有约束没生效的原因
	Close() error
}

// NoopHandle 无约束句柄。
type NoopHandle struct {
	pid    int
	reason string
}

func (h *NoopHandle) PID() int          { return h.pid }
func (h *NoopHandle) Applied() []string { return nil }
func (h *NoopHandle) Degraded() string  { return h.reason }
func (h *NoopHandle) Close() error      { return nil }

// Result 约束结果摘要，供审计。
type Result struct {
	PID      int
	Applied  []string
	Degraded string
}

func (r Result) OK() bool { return r.Degraded == "" }

var (
	mu      sync.Mutex
	handles = map[int]Handle{}
)

// Constrain 给 pid 加约束。返回的 Handle 必须 Close（调用方 defer）。
func Constrain(pid int, spec Spec) (*Result, Handle) {
	if pid <= 0 {
		return &Result{PID: pid, Degraded: "无效 pid"}, &NoopHandle{pid: pid, reason: "无效 pid"}
	}
	h, applied, degraded := constrainPlatform(pid, spec)
	if h == nil {
		h = &NoopHandle{pid: pid, reason: degraded}
	}
	mu.Lock()
	handles[pid] = h
	mu.Unlock()
	return &Result{PID: pid, Applied: applied, Degraded: degraded}, wrapped{h, pid}
}

type wrapped struct {
	Handle
	pid int
}

func (w wrapped) Close() error {
	mu.Lock()
	delete(handles, w.pid)
	mu.Unlock()
	return w.Handle.Close()
}

// Lookup 取回某 pid 的约束句柄（测试/诊断用）。
func Lookup(pid int) (Handle, bool) {
	mu.Lock()
	defer mu.Unlock()
	h, ok := handles[pid]
	return h, ok
}
