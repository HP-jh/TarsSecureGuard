//go:build windows

package platform

import (
	"os/exec"
	"syscall"
)

// ApplyHiddenWindow 在 Windows 上为子进程设置 HideWindow，避免弹出控制台窗口
func ApplyHiddenWindow(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
}
