package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/core/audit"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

// ===================== 审计入口（ADR-0013 / 刀 3 核心层） =====================
//
// v5.5.83：审计从"一个函数里连着调五个通道"改成"构造一个 Event → 有序分发给五个 sink"。
//
// 为什么值得改：
//   - 原来同一条 detail 被 scrubSecretValues 算三次（文本行一次、SSE 再一次），
//     scrub 规则一变动，几个通道的可见内容就可能出现细微差异；
//   - 原来一个通道 panic 会打断后面所有通道（syslog 崩了，SSE 就收不到），
//     审计最怕"部分成功还看起来正常"；
//   - 通道顺序原来是隐含在代码行序里，现在显式登记，顺序成为可读的约定。
//
// 输出必须逐字节不变：文本行格式、JSONL 链字段、syslog 内容、SSE 载荷全部保持原样。

// auditEventText 组装"给人看"的那一行。格式与原实现逐字符一致。
func auditEventText(e audit.Event) string {
	action := e.SafeAction
	if action == "" {
		action = kernel.SanitizeField(e.Action)
	}
	return fmt.Sprintf("[%s] ACTION=%s USER=%s IP=%s DETAIL=%s",
		e.Time.Format("2006-01-02 15:04:05"), action, e.SafeActor, "-", e.SafeDetail)
}

// auditFanout 五条通道，顺序即约定：文本先落、内存次之、链再次、syslog、SSE 最后。
var auditFanout = audit.NewFanout([]audit.Sink{
	audit.SinkFunc{N: "filelog", F: func(e audit.Event) {
		fileLog("audit", auditEventText(e))
	}},
	audit.SinkFunc{N: "memlog", F: func(e audit.Event) {
		logMsg("[AUDIT] " + auditEventText(e))
	}},
	audit.SinkFunc{N: "chain", F: func(e audit.Event) {
		auditV2Write(e.Action, "*", "", e.Actor, "", e.Detail, "")
	}},
	audit.SinkFunc{N: "syslog", F: func(e audit.Event) {
		syslogWrapAudit(e.Action, e.Actor, e.Detail)
	}},
	audit.SinkFunc{N: "sse", F: func(e audit.Event) {
		sseEmitAudit(e.Action, e.SafeActor, e.SafeDetail)
	}},
}, func(name string, r any) {
	// 通道失败必须留痕：审计的失败如果静默，等于给自己发了一张"看起来完整"的证书。
	logMsg("[AUDIT_SINK_FAIL] " + name + ": " + fmt.Sprint(r))
})

// auditLog 全仓唯一审计入口（签名不变，调用点零改动）。
func auditLog(action, user, detail string) {
	cfgMu.RLock()
	enabled := cfg.Security.AuditLogEnabled
	cfgMu.RUnlock()
	if !enabled {
		return
	}
	// v4.6.3：user/detail 可被请求体/工具参数影响——展示通道统一清洗；
	// R3：再叠一层值层清洗，防真实密钥经审计 detail 泄漏。
	// 原值同时保留：JSONL 哈希链与 syslog 走原文（取证、篡改检测要按落盘原文算）。
	auditFanout.Emit(audit.Event{
		Action:     action,
		Actor:      user,
		Detail:     detail,
		SafeAction: kernel.SanitizeField(action),
		SafeActor:  kernel.SanitizeField(user),
		SafeDetail: scrubSecretValues(kernel.SanitizeField(detail)),
		Time:       time.Now(),
	})
}

// auditSinkNames 供自检/状态端点查看当前注册了哪些审计通道。
func auditSinkNames() []string { return auditFanout.Names() }

func logMsg(s string) {
	// 日志行不能被请求路径/工具参数里的换行伪造：统一转义再落内存与文件。
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", "\\r"), "\n", "\\n")
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), s)
	logMu.Lock()
	logs = append(logs, line)
	if len(logs) > 500 {
		logs = logs[len(logs)-500:]
	}
	logMu.Unlock()
	// 运行日志同步落盘：logs/tars-YYYY-MM-DD.log（新增，内存仍保留最近 500 条）
	fileLog("tars", line)
}
