//go:build linux && !android

package platform

// linux_ebpf.go —— L1 优化项：eBPF 就绪探针。
//
// 范围声明：只探针，不挂载任何程序、不引入任何第三方库（零依赖约束）。
// 回答的问题是"这台内核上未来能不能挂 eBPF 传感器"：
//   - 内核 >= 4.13：bpf(2) 与 tracepoint 生态的实用稳定线；
//   - /sys/kernel/btf/vmlinux：CO-RE（一次编译到处运行）的前提；
//   - /sys/kernel/tracing：tracefs 挂载点（老内核在 debugfs 下，仅作提示）。
// 全部是纯文件读取，root 与否都能跑，不改任何系统状态。

import (
	"context"
	"os"
	"strconv"
	"strings"
)

func (linuxProvider) EBPFProbe(ctx context.Context) EBPFReadiness {
	r := EBPFReadiness{}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		r.Kernel = strings.TrimSpace(string(b))
		r.KernelOK = kernelAtLeast(r.Kernel, 4, 13)
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err == nil {
		r.BTF = true
	}
	if st, err := os.Stat("/sys/kernel/tracing"); err == nil && st.IsDir() {
		r.Tracefs = true
	} else if st, err := os.Stat("/sys/kernel/debug/tracing"); err == nil && st.IsDir() {
		r.Tracefs = true
		r.Note = "tracefs 位于 debugfs（老内核布局），建议挂载到 /sys/kernel/tracing"
	}
	if b, err := os.ReadFile("/proc/sys/kernel/unprivileged_bpf_disabled"); err == nil {
		r.UnprivDisabled = strings.TrimSpace(string(b))
	}
	r.Ready = r.KernelOK && r.BTF && r.Tracefs
	if !r.Ready && r.Note == "" {
		switch {
		case !r.KernelOK:
			r.Note = "内核低于 4.13，不建议挂 eBPF 传感器"
		case !r.BTF:
			r.Note = "无 BTF（/sys/kernel/btf/vmlinux 缺失），只能用非 CO-RE 方式"
		case !r.Tracefs:
			r.Note = "tracefs 不可用（可能未挂载 debugfs/tracing）"
		}
	}
	return r
}

// kernelAtLeast 宽松比较 "5.15.0-52-generic" 这类版本串是否 >= (maj, min)。
// 解析失败按不满足处理（fail-close：宁可低估能力，不虚报）。
func kernelAtLeast(v string, maj, min int) bool {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return false
	}
	m1, err1 := strconv.Atoi(strings.TrimLeft(parts[0], "v"))
	m2, err2 := strconv.Atoi(strings.Fields(parts[1])[0])
	if err1 != nil || err2 != nil {
		return false
	}
	if m1 != maj {
		return m1 > maj
	}
	return m2 >= min
}
