//go:build windows

package main

// sidecarHub 平台层（Windows）：
//   - sidecarPrepareOS：隐藏窗口；manifest.User 在 Windows 上无对应降权机制
//     （无 setuid），审计说明后按当前权限运行——绝不提权
//   - sidecarAttachOS：绑定 Job Object（KILL_ON_JOB_CLOSE），强杀用
//     TerminateJobObject 清整棵进程树；宿主崩溃时 Job 句柄关闭同样兜底清场

import (
	"fmt"
	"github.com/HP-jh/TarsSecureGuard/internal/platform"
	"os/exec"
)

// sidecarPrepareOS 在 cmd.Start 前设置进程属性。
func sidecarPrepareOS(cmd *exec.Cmd, m *sidecarModule) error {
	platform.ApplyHiddenWindow(cmd)
	if m.User != "" {
		auditLog("SIDECAR_PRIVILEGE_KEEP", "sidecarHub", fmt.Sprintf(
			"模块 %s manifest 指定 user=%q：Windows 无 setuid 机制，按当前用户运行（传输层 token 鉴权不受影响）",
			m.ID, m.User))
	}
	return nil
}

// sidecarAttachOS 在 cmd.Start 成功后返回进程树强杀函数（幂等）。
// Job 创建/绑定失败时降级为单进程 Kill——与 tier1 共用 internal/platform 那一份实现。
func sidecarAttachOS(cmd *exec.Cmd, m *sidecarModule) func() {
	return platform.AttachKillTree(cmd)
}
