//go:build linux

package sandbox

// sandbox_linux.go —— cgroup v2 优先，失败降级并说明原因。
//
// 这里刻意不做 seccomp/Landlock：它们需要额外的策略编译器与架构判断，
// 属于下一阶段；v5.0 先把"资源无上限"这个最现实的问题解决。

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const cgroupRoot = "/sys/fs/cgroup"

type cgroupHandle struct {
	pid     int
	path    string
	applied []string
	reason  string
}

func (h *cgroupHandle) PID() int          { return h.pid }
func (h *cgroupHandle) Applied() []string { return h.applied }
func (h *cgroupHandle) Degraded() string  { return h.reason }
func (h *cgroupHandle) Close() error {
	if h.path == "" {
		return nil
	}
	// 先尝试把进程移回根（进程可能已退出），再删目录；失败不报错。
	_ = os.WriteFile(filepath.Join(cgroupRoot, "cgroup.procs"), []byte(strconv.Itoa(h.pid)), 0644)
	return os.Remove(h.path)
}

func constrainPlatform(pid int, spec Spec) (Handle, []string, string) {
	h := &cgroupHandle{pid: pid}
	if _, err := os.Stat(filepath.Join(cgroupRoot, "cgroup.controllers")); err != nil {
		h.reason = "cgroup v2 不可用: " + err.Error()
		return h, nil, h.reason
	}
	name := fmt.Sprintf("tsg-%d", pid)
	path := filepath.Join(cgroupRoot, name)
	if err := os.MkdirAll(path, 0o755); err != nil {
		h.reason = "创建 cgroup 失败（通常是无权限）: " + err.Error()
		return h, nil, h.reason
	}
	h.path = path

	if spec.MemoryMB > 0 {
		val := strconv.FormatInt(int64(spec.MemoryMB)<<20, 10)
		if err := os.WriteFile(filepath.Join(path, "memory.max"), []byte(val), 0644); err != nil {
			h.reason = "memory.max 写入失败: " + err.Error()
		} else {
			h.applied = append(h.applied, fmt.Sprintf("memory.max=%s", val))
		}
	}
	if spec.CPUPercent > 0 {
		// cpu.max 格式：quota period，period 固定 100000µs。
		quota := spec.CPUPercent * 1000
		if quota < 1000 {
			quota = 1000
		}
		val := fmt.Sprintf("%d 100000", quota)
		if err := os.WriteFile(filepath.Join(path, "cpu.max"), []byte(val), 0644); err != nil {
			h.reason = appendReason(h.reason, "cpu.max 写入失败: "+err.Error())
		} else {
			h.applied = append(h.applied, "cpu.max="+val)
		}
	}
	if spec.ProcessLimit > 0 {
		val := strconv.Itoa(spec.ProcessLimit)
		if err := os.WriteFile(filepath.Join(path, "pids.max"), []byte(val), 0644); err != nil {
			h.reason = appendReason(h.reason, "pids.max 写入失败: "+err.Error())
		} else {
			h.applied = append(h.applied, "pids.max="+val)
		}
	}
	if err := os.WriteFile(filepath.Join(path, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0644); err != nil {
		h.reason = appendReason(h.reason, "移入 cgroup 失败: "+err.Error())
		// 没移进去，前面的限制对该进程无效，全部撤销记录
		h.applied = nil
	} else {
		h.applied = append(h.applied, "cgroup.procs="+strconv.Itoa(pid))
	}

	// 注意：不能在这里调 Setrlimit——它作用于当前进程（网关本身），
	// 会把主进程的内存上限误设成子进程的额度。cgroup 失败就如实降级。
	if h.reason != "" && len(h.applied) > 0 {
		h.reason = appendReason(h.reason, "部分限制已生效")
	}
	return h, h.applied, h.reason
}

func appendReason(a, b string) string {
	if a == "" {
		return b
	}
	if strings.Contains(a, b) {
		return a
	}
	return a + "；" + b
}
