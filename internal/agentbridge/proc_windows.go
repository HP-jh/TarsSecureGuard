//go:build windows

package agentbridge

// proc_windows.go —— Windows 下隐藏窗口并复用 platform 的 Job Object 清理进程树。

import (
	"os/exec"

	"github.com/HP-jh/TarsSecureGuard/internal/platform"
)

func prepareCmd(cmd *exec.Cmd) {
	platform.ApplyHiddenWindow(cmd)
}

func attachKillTree(cmd *exec.Cmd) func() {
	return platform.AttachKillTree(cmd)
}
