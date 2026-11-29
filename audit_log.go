package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

func auditLog(action, user, detail string) {
	cfgMu.RLock()
	enabled := cfg.Security.AuditLogEnabled
	cfgMu.RUnlock()
	if !enabled {
		return
	}
	// v4.6.3：user/detail 可被请求体/工具参数影响——落盘前统一清洗
	// R3：再叠一层值层清洗，防真实密钥经审计 detail 泄漏
	line := fmt.Sprintf("[%s] ACTION=%s USER=%s IP=%s DETAIL=%s",
		time.Now().Format("2006-01-02 15:04:05"),
		kernel.SanitizeField(action), kernel.SanitizeField(user), "-",
		scrubSecretValues(kernel.SanitizeField(detail)))
	fileLog("audit", line)
	logMsg("[AUDIT] " + line)
	// v3.2.2 审计升级：同步落结构化 JSONL 哈希链条目（tenant 感知变体见 auditLogT）
	auditV2Write(action, "*", "", user, "", detail, "")
	syslogWrapAudit(action, user, detail)
	// v5.0 接线：审计同时推一份到 SSE，前端审计面板才有实时流。
	sseEmitAudit(action, kernel.SanitizeField(user), scrubSecretValues(kernel.SanitizeField(detail)))
}
func logMsg(s string) {
	// 日志行不能被请求路径/工具参数里的换行伪造：统一转义再落内存与文件。
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", "\\r"), "\n", "\\n")
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), s)
	mu.Lock()
	logs = append(logs, line)
	if len(logs) > 500 {
		logs = logs[len(logs)-500:]
	}
	mu.Unlock()
	// 运行日志同步落盘：logs/tars-YYYY-MM-DD.log（新增，内存仍保留最近 500 条）
	fileLog("tars", line)
}
