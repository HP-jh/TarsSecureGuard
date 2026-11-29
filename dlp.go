package main

// dlp.go —— v5.2 工具出站参数 DLP（数据外泄的最后一道动作闸）。
//
// 为什么需要它：WAF 扫的是"用户输入"，tripwire 出站扫的是"模型回复"，
// 两者之间有一个空档——模型可以调用带外发能力的工具，把密钥/PII/会话数据
// 塞进 URL、查询串或 MCP 参数里。2026 年的 MCP 安全实践反复强调：
// 注入不一定表现为一句恶意提示，更常见的是"让 agent 用合法工具把数据带出去"。
// 只在模型输出上做检测，会漏掉这条路径。
//
// 本文件的位置：在守门人（gatekeeper）判定之前，对"会把数据送到进程外"的工具
// 参数做一次出站扫描。命中高危秘密形状或当前进程真实密钥值时直接拒绝；
// PII/邮箱等弱信号只记录不拦截，避免把正常业务请求误杀。
//
// 边界：
//   - 只扫描会出站的工具（fetch / search / MCP / 连接器 / 自定义 HTTP）；
//   - 不记录参数原文，只记录命中标签与工具名；
//   - 不是"防住一切"的承诺：能改二进制的对手不在威胁模型内，这里保证
//     "模型/第三方内容驱动的外发"必须经过这一层。

import (
	"encoding/json"
	"strings"

	"github.com/HP-jh/TarsSecureGuard/tripwire"
)

// dlpOutboundTool 判断工具是否具备把参数送出本机的能力。
// 这里用"能力分类"而不是逐个工具名硬编码：未知的自定义/连接器/MCP 一律按出站处理，
// 新增工具不会因为忘记登记而绕过。
func dlpOutboundTool(name string) bool {
	if strings.HasPrefix(name, "conn_") || strings.HasPrefix(name, "mcp:") {
		return true
	}
	switch name {
	case "tars_fetch_url", "tars_web_search", "tars_external_mcp",
		"tars_openapi_operation", "tars_model_chat", "tars_agent_run":
		return true
	}
	// 用户自定义 HTTP 工具（名称任意，注册表里存在即具备出站能力）
	if _, ok := findCustomTool(name); ok {
		return true
	}
	return false
}

// dlpEnabled 默认开启；配置 security.dlpEnabled=false 才关闭（显式关闭需审计）。
func dlpEnabled() bool {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if cfg.Security.DLPEnabled != nil {
		return *cfg.Security.DLPEnabled
	}
	return true
}

type dlpVerdict struct {
	Blocked bool
	Label   string
	Reason  string
}

// dlpInspectArgs 对工具参数做一次出站 DLP。
//
// 判定顺序（从严到宽）：
//  1. 当前进程真实密钥值出现在参数里 → 直接拒绝（最高置信，零误报）；
//  2. tripwire 出站扫描命中 Critical/High 的秘密形状（AK/SK、私钥、JWT、
//     带凭据 URL、信用卡等）→ 拒绝；
//  3. 其余（邮箱、PII 聚类等弱信号）→ 放行，由调用方决定是否记录。
func dlpInspectArgs(tool string, args map[string]interface{}) dlpVerdict {
	if !dlpOutboundTool(tool) || args == nil {
		return dlpVerdict{}
	}
	// 参数里的身份对象/确认令牌不参与扫描（它们由服务端注入，不是模型内容）。
	safe := make(map[string]interface{}, len(args))
	for k, v := range args {
		if k == "_tsgIdentity" || k == "confirm_token" {
			continue
		}
		safe[k] = v
	}
	b, err := json.Marshal(safe)
	if err != nil {
		return dlpVerdict{}
	}
	text := string(b)
	if len(text) > 1<<20 { // 超大参数只取前 1MB 做形状扫描，避免拖慢热路径
		text = text[:1<<20]
	}

	// 1) 真实密钥值精确匹配：只比较长度 >= 8 的值，短值噪声太大。
	for _, secret := range collectSecretValues() {
		if len(secret) >= 8 && strings.Contains(text, secret) {
			return dlpVerdict{
				Blocked: true,
				Label:   "configured_secret",
				Reason:  "工具参数包含当前进程的真实密钥值，已按 DLP 出站规则拒绝",
			}
		}
	}

	// 2) 秘密/PII 形状扫描（tripwire 自带解码重扫，覆盖 base64/URL 编码）。
	res := tripwire.Scan(text, tripwire.ScanConfig{
		Direction:    tripwire.DirectionOutbound,
		Source:       tripwire.SourceTool,
		MinSeverity:  tripwire.SeverityHigh,
		DecodeRescan: true,
	})
	for _, f := range res.Findings {
		if f.Kind != tripwire.KindExfiltration {
			continue
		}
		switch f.Label {
		case "email", "pii_cluster", "phone", "date", "address":
			continue // 弱信号不拦截：正常业务参数里常见
		}
		if f.Severity >= tripwire.SeverityHigh {
			return dlpVerdict{
				Blocked: true,
				Label:   f.Label,
				Reason:  "工具参数命中出站敏感数据形状（" + f.Label + "），已按 DLP 规则拒绝",
			}
		}
	}
	return dlpVerdict{}
}
