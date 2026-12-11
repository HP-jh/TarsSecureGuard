//go:build darwin

package platform

import (
	"strconv"
	"strings"
	"syscall"
)

// PhysicalMemoryGB macOS：syscall.Sysctl("hw.memsize") 取物理内存字节数。
//
// 旧实现走 runCmd("sysctl", "-n", "hw.memsize")，但那需要网关的命令白名单通道；
// 内存总量是纯只读常量，不该为此占一条白名单条目，改为直接读 sysctl。
func PhysicalMemoryGB() float64 {
	out, err := syscall.Sysctl("hw.memsize")
	if err != nil {
		return 0
	}
	b, err := strconv.ParseFloat(strings.TrimRight(strings.TrimSpace(out), "\x00"), 64)
	if err != nil || b <= 0 {
		return 0
	}
	return b / 1024 / 1024 / 1024
}
