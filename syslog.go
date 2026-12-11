package main

// ===================== 系统日志：根包只剩策略与命名 =====================
//
// 平台写入口（unix 走 log/syslog、windows 走 eventcreate）在 v5.5.71 搬进
// internal/platform。根包保留的是"一条事件要同时落到哪几条通道"的策略：
// 系统日志 + 按前缀的文件日志 + 内存日志。这三条通道各有各的宿主，
// 把它们缝在一起的胶水必须留在根包，否则 platform 就得反向依赖网关。

import (
	"fmt"

	"github.com/HP-jh/TarsSecureGuard/internal/platform"
)

// 类型与常量沿用原名（别名，值只有一份，定义在 internal/platform）：
// 调用点遍及 self_protect、waf、审计链，没有理由为了搬家改一圈名字。
type SyslogLevel = platform.SyslogLevel

const (
	SyslogInfo  = platform.SyslogInfo
	SyslogWarn  = platform.SyslogWarn
	SyslogError = platform.SyslogError
	SyslogAudit = platform.SyslogAudit
)

// syslogInit 初始化系统日志（平台实现）
func syslogInit() { platform.SyslogInit() }

// syslogClose 关闭系统日志句柄（平台实现）
func syslogClose() { platform.SyslogClose() }

// syslogWrite 写一条系统日志（平台实现）
func syslogWrite(level SyslogLevel, msg string) { platform.SyslogWrite(level, msg) }

// syslogAuto 在关键事件点自动写系统日志 + 文件日志 + 审计日志
func syslogAuto(level SyslogLevel, event, detail string) {
	line := fmt.Sprintf("[%s] %s", event, detail)
	// 1) 系统日志
	syslogWrite(level, line)
	// 2) 本地文件日志（已有）
	prefix := "tars"
	if level == SyslogAudit {
		prefix = "audit"
	}
	fileLog(prefix, line)
	// 3) 内存日志（已有）
	logMsg(line)
}

// syslogWrapStartup 启动时统一写系统日志
func syslogWrapStartup() {
	syslogAuto(SyslogInfo, "STARTUP", fmt.Sprintf("TarsSecureGuard v%s starting", version))
}

// syslogWrapShutdown 关闭时统一写系统日志
func syslogWrapShutdown(reason string) {
	syslogAuto(SyslogInfo, "SHUTDOWN", fmt.Sprintf("TarsSecureGuard shutting down: %s", reason))
}

// syslogWrapWAF WAF 拦截时写系统日志
func syslogWrapWAF(ip, reason string) {
	syslogAuto(SyslogWarn, "WAF_BLOCK", fmt.Sprintf("IP=%s reason=%s", ip, reason))
}

// syslogWrapAudit 审计事件写系统日志
func syslogWrapAudit(event, actor, detail string) {
	syslogAuto(SyslogAudit, event, fmt.Sprintf("actor=%s %s", actor, detail))
}
