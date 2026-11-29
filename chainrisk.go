package main

// chainrisk.go —— v5.5 L3-2：链式越权（读敏感源 + 写外部目的）。
//
// 单看每一步都合法：读内部知识库没问题，发一个 URL 请求也没问题。
// 但"刚读了敏感数据，紧接着把数据往外发"这个组合，本身就是外泄的形状——
// 尤其中间没有任何人工确认。这一步不做语义推理，只做时间窗内的配对：
//
//	读敏感源（10 分钟内） → 外写目的 ⇒ CHAIN_RISK 告警（放行，不阻断）
//
// 为什么只告警：合法的数据搬运（导出报告、检索后调外部 API）很常见，
// 阻断会直接把正常业务打断。告警的价值是让它出现在审计和面板里，
// 由人判断；下一次升级（P2）可以在此基础上接 challenge 二次确认。
//
// 记录粒度是"主体"（用户名），不是请求 ID：跨请求的链才叫链式。

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

const chainWindow = 10 * time.Minute

// 读敏感源：文件内容、记忆、配置（可能含密钥）、安全检查、上下文包。
var chainSensitiveReads = map[string]string{
	"tars_file_read":          "文件内容",
	"tars_memory_get":         "长期记忆",
	"tars_config_get":         "网关配置",
	"tars_security_status":    "安全状态",
	"tars_context_pack_load":  "上下文包",
	"tars_shared_memory_get":  "共享记忆",
	"tars_shared_info_search": "共享信息",
	"kb.search":               "知识库检索",
	"kb.get":                  "知识库条目",
}

// 外写目的：出站请求、连接器、外部 MCP。
func chainExternalWrite(name string) bool {
	switch name {
	case "tars_fetch_url", "tars_external_mcp":
		return true
	}
	return strings.HasPrefix(name, "conn_") || strings.HasPrefix(name, "custom_")
}

type chainMark struct {
	source string
	at     time.Time
}

var (
	chainMu    sync.Mutex
	chainReads = map[string]chainMark{}
)

// markSensitiveRead 记录一次敏感读取（成功之后调用，失败不算数据到手）。
func markSensitiveRead(actor, what string) {
	chainMu.Lock()
	defer chainMu.Unlock()
	if len(chainReads) > 8192 { // 防内存无界：超限整体清空，只丢统计不丢功能
		chainReads = map[string]chainMark{}
	}
	chainReads[actor] = chainMark{source: what, at: time.Now()}
}

// chainRiskOf 判断这次外写是否紧跟在敏感读取之后。返回命中说明。
func chainRiskOf(actor, tool string) (string, bool) {
	chainMu.Lock()
	m, ok := chainReads[actor]
	chainMu.Unlock()
	if !ok {
		return "", false
	}
	if time.Since(m.at) > chainWindow {
		return "", false
	}
	return fmt.Sprintf("10 分钟内读过「%s」，紧接着调用外写工具 %s", m.source, tool), true
}

// noteToolChainRisk 在工具执行前做配对判定，命中即落审计 + 事件流。
// 调用方按 chainRiskWarn() 决定是否记录（关闭时直接跳过）。
func noteToolChainRisk(actor, tenant, tool string) {
	if !chainRiskWarn() {
		return
	}
	why, hit := chainRiskOf(actor, tool)
	if !hit {
		return
	}
	auditLogT("CHAIN_RISK", tenant, "", actor, "tool="+tool+" "+why)
	sseEmitIntercept("warn", "链式越权风险", tool, "", "/api/tools/"+tool)
}

// chainRiskWarn 链式越权告警开关（nil=开启，与 DLP 的默认立场一致）。
func chainRiskWarn() bool {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if cfg.Security.ChainRiskWarn == nil {
		return true
	}
	return *cfg.Security.ChainRiskWarn
}

// toolResultFailed 工具"业务失败"仍会以 success=true + result.error 返回，
// 那种情况下数据并没有到手，不能记成敏感读取。
func toolResultFailed(out interface{}) bool {
	if m, ok := out.(map[string]interface{}); ok {
		if _, has := m["error"]; has {
			return true
		}
	}
	return false
}
