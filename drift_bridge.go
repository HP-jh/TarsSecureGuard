package main

// driftbridge.go —— 把 shell 包的行为漂移信号接到审计与事件流。
//
// 只告警不阻断：首用/突发的特权命令都可能是合法运维，但必须留痕让人看见。
// ASI10「失控代理」的缺口在这里补上第一层——不是检测"它坏了"，
// 而是检测"它的行为分布变了"。

import (
	"fmt"
	"strings"

	"github.com/HP-jh/TarsSecureGuard/internal/shell"
)

func initAgentShellDrift(sh *shell.Shell) {
	sh.SetDriftHook(func(ev shell.DriftEvent) {
		auditLogT("SHELL_DRIFT_"+strings.ToUpper(ev.Kind), "*", "", ev.Caller,
			fmt.Sprintf("cmd=%s kind=%s count=%d role=%s ip=%s trust=%s",
				ev.Command, ev.Kind, ev.Count, ev.Role, ev.IP, ev.Trust.String()))
		sseEmitIntercept("warn", "智能体行为漂移", ev.Kind+": "+ev.Command, ev.IP, "/api/agent/shell")
	})
}
