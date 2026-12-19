//go:build !windows

package agentbridge

// proc_unix.go —— Unix 下让外部智能体自成进程组，超时/取消时清整棵进程树。

import (
	"os/exec"
	"sync"
	"syscall"
)

func prepareCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func attachKillTree(cmd *exec.Cmd) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			if cmd == nil || cmd.Process == nil {
				return
			}
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
		})
	}
}
