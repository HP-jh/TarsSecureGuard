package main

// ===================== WAF 字段扫描与请求体扫描 =====================

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var wafFieldRuleNames = wafURLRuleNames

// wafFieldExtraShell 字段层扩展：分号/&& 串接的常见 shell 命令。
//
// 为什么不并进全局 wafRules：全局规则也跑在聊天正文上，而聊天里讨论代码
// 出现 "; cat file" 完全正常，合并会大面积误杀代码问答。
// 字段名本身就是 cmd/query/path 时，这种串接是高信号，值得单独一条。
// wafFieldExtraSSTI 字段层 SSTI 探针：模板表达式里的算术/属性访问。
// 刻意收窄——只匹配 {{...*...}} 这类"算一下"的探针和 ${a.b} 属性链，
// 不匹配 "jinja {{ variable }} 怎么写" 这种正常文档查询。
var wafFieldExtraSSTI = regexp.MustCompile(`\{\{[^}]{0,40}[*+][^}]{0,40}\}\}|\$\{[^}]{0,60}\.[^}]{0,60}\}|\$\{\s*\d+\s*[*+]\s*\d+\s*\}`)

var wafFieldExtraShell = regexp.MustCompile("(?i)(;|&&)\\s*(cat|ls|id|whoami|uname|head|tail|env|base64|nc|python3?|perl|php|chmod|chown|wget|curl|kill|ps|ss|netstat)\\b")

// wafSuspiciousKey 字段名归一化后命中即视为可疑。
var wafSuspiciousKey = map[string]bool{
	"q": true, "query": true, "search": true, "keyword": true, "term": true,
	"sql": true, "cmd": true, "command": true, "exec": true,
	"path": true, "file": true, "filename": true, "url": true, "uri": true, "href": true,
	"expr": true, "expression": true, "code": true, "input": true,
	"payload": true, "filter": true, "where": true, "template": true,
}

const (
	wafFieldMaxValue      = 8192      // 单个字段值扫描窗口（v5.5.14 起不再截断整值）
	wafFieldWindowOverlap = 1024      // 相邻窗口重叠字节，覆盖跨窗边界的攻击串
	wafFieldMaxCount      = 64        // 单请求最多扫多少个可疑字段（超出即拒，不再静默放行）
	wafFieldMaxDepth      = 32        // JSON 嵌套层级上限（超出即拒，递归有界）
	wafFieldBodyMax       = 256 << 10 // body 超过 256KB 不做字段解析（避免大 JSON 解析开销）
)

// wafMatchFieldValue 匹配单个字段值：窗口化覆盖全值 + 全角归一 + HTML 实体反转义 + 确定性规则。
//
// v5.5.14 修了 URL 侧的 8KB 截断盲区，字段值侧还留着同一处：旧实现 `v = v[:8192]`
// 只扫头部，攻击者在可疑键的值前面垫 8KB 填充、payload 放尾部就整条漏掉。这里改成
// 分窗扫描（窗口 8KB、相邻重叠 1KB），扫描量仍受 body 上限 256KB 约束，成本同阶。
func wafMatchFieldValue(v string) string {
	if v == "" {
		return ""
	}
	if len(v) <= wafFieldMaxValue {
		return wafMatchFieldWindow(v)
	}
	step := wafFieldMaxValue - wafFieldWindowOverlap
	for off := 0; ; off += step {
		end := off + wafFieldMaxValue
		if end >= len(v) {
			return wafMatchFieldWindow(v[off:])
		}
		if hit := wafMatchFieldWindow(v[off:end]); hit != "" {
			return hit
		}
	}
}

// wafFieldWindows 切出覆盖整段字段值的窗口：
// ≤8KB 单窗；更长则按 8KB 窗口、1KB 重叠连续前进，任何 ≤1KB 的攻击串必完整落在某个窗口内。
func wafFieldWindows(v string) []string {
	if len(v) <= wafFieldMaxValue {
		return []string{v}
	}
	step := wafFieldMaxValue - wafFieldWindowOverlap
	out := make([]string, 0, 1+(len(v)-wafFieldMaxValue+step-1)/step)
	for off := 0; ; off += step {
		end := off + wafFieldMaxValue
		if end >= len(v) {
			out = append(out, v[off:])
			return out
		}
		out = append(out, v[off:end])
	}
}

// wafMatchFieldWindow 对单个 ≤8KB 窗口做匹配：URL 规则走同一套归一化，
// 命令注入 / 模板注入 / base64 与 rot13 夹带都在本窗口内判定。
func wafMatchFieldWindow(win string) string {
	if f := foldFullWidth(win); f != win {
		win = f
	}
	if hit := wafMatchURLWindow(win); hit != "" {
		return hit
	}
	if wafFieldExtraShell.MatchString(win) {
		return "命令注入"
	}
	if wafFieldExtraSSTI.MatchString(win) {
		return "模板注入"
	}
	// 编码绕过：base64 / rot13 夹带的载荷在明文规则下看不见。
	// 只对字段值做（可疑键已筛过一轮），每窗最多解 2 个候选，成本可控。
	for _, cand := range b64Candidate.FindAllString(win, 2) {
		dec, err := base64.StdEncoding.DecodeString(cand)
		if err != nil {
			dec, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(cand, "="))
		}
		if err == nil && len(dec) >= 8 {
			if hit := wafMatchURL(string(dec)); hit != "" {
				return "编码绕过(base64)/" + hit
			}
		}
	}
	if hit := wafMatchURL(rot13(win)); hit != "" {
		return "编码绕过(rot13)/" + hit
	}
	return ""
}

// wafScanFields 解析 JSON 或 form 编码体，只扫可疑键字符串值。
// 解析失败/非结构化 → 返回空（不阻断），由调用方的严格档兜底。
// 超量、嵌套过深 → 返回明确原因（fail-closed）：这些形状只可能是扫描器或攻击者。
func wafScanFields(b []byte, contentType string) string {
	if len(b) == 0 || len(b) > wafFieldBodyMax {
		return ""
	}
	ct := strings.ToLower(contentType)
	switch {
	case strings.Contains(ct, "application/json") || (len(b) > 0 && (b[0] == '{' || b[0] == '[')):
		return wafScanJSONFields(b)
	case strings.Contains(ct, "application/x-www-form-urlencoded"):
		return wafScanFormFields(string(b))
	default:
		return ""
	}
}

// wafSuspiciousFieldName form 编码里数组型字段名会带 "[]"（q[]=），
// 名字后缀不影响后端的解读，所以判断可疑键时先削掉 [] 再比。
func wafSuspiciousFieldName(k string) bool {
	name := strings.ToLower(k)
	for strings.HasSuffix(name, "[]") {
		name = strings.TrimSuffix(name, "[]")
	}
	return name != "" && wafSuspiciousKey[name]
}

// wafScanJSONFields 走整棵 JSON 树。
// v5.5.18：旧实现只走 map[string]interface{}，数组一律跳过——
// {"filters":[{"q":"' OR 1=1--"}]} 与顶层数组 [{"q":"..."}] 是完整免检区；
// 层级与可疑字段数超限时旧实现静默 return ""（等于放行），这里改为明确拒绝。
func wafScanJSONFields(b []byte) string {
	var root interface{}
	if err := json.Unmarshal(b, &root); err != nil {
		return ""
	}
	count := 0
	var walk func(v interface{}, prefix string, depth int, sus bool) string
	walk = func(v interface{}, prefix string, depth int, sus bool) string {
		if depth > wafFieldMaxDepth {
			return "JSON 嵌套过深"
		}
		switch val := v.(type) {
		case map[string]interface{}:
			for k, sub := range val {
				if hit := walk(sub, prefix+k+".", depth+1, sus || wafSuspiciousFieldName(k)); hit != "" {
					return hit
				}
			}
		case []interface{}:
			for i, sub := range val {
				if hit := walk(sub, prefix+"["+strconv.Itoa(i)+"].", depth+1, sus); hit != "" {
					return hit
				}
			}
		case string:
			if !sus {
				return ""
			}
			count++
			if count > wafFieldMaxCount {
				return "字段超量: 超过 64 个可疑字段"
			}
			if hit := wafMatchFieldValue(val); hit != "" {
				return "字段 " + strings.TrimSuffix(prefix, ".") + ": " + hit
			}
		}
		return ""
	}
	return walk(root, "", 0, false)
}

func wafScanFormFields(s string) string {
	vals, err := url.ParseQuery(s)
	if err != nil {
		return ""
	}
	count := 0
	for k, vs := range vals {
		if !wafSuspiciousFieldName(k) {
			continue
		}
		for _, v := range vs {
			count++
			if count > wafFieldMaxCount {
				return "字段超量: 超过 64 个可疑字段"
			}
			if hit := wafMatchFieldValue(v); hit != "" {
				return "字段 " + k + ": " + hit
			}
		}
	}
	return ""
}

// ===================== 新增检测规则（v1.0.2 功能强化） =====================

// scannerUABlacklist：常见扫描器 / 渗透工具的 User-Agent 特征（小写子串匹配）

func wafScanHeaders(r *http.Request) string {
	for _, h := range wafPathOverrideHeaders {
		if len(r.Header.Values(h)) > 0 {
			return "路径覆盖头: " + h
		}
	}
	for _, h := range wafMethodOverrideHeaders {
		if len(r.Header.Values(h)) > 0 {
			return "方法覆盖头: " + h
		}
	}
	total := 0
	for _, h := range wafScannedHeaderList() {
		for _, v := range r.Header.Values(h) {
			if v == "" {
				continue
			}
			if len(v) > scanHeaderValueMax {
				return "请求头超长: " + h
			}
			total += len(v)
			if total > scanHeaderBudget {
				return "请求头超量: " + h
			}
			if hit := wafMatchURL(v); hit != "" {
				return "请求头 " + h + ": " + hit
			}
		}
	}
	return ""
}

func wafCheckURL(r *http.Request) string {
	scanQuery := r.URL.RawQuery
	if decoded, err := url.QueryUnescape(scanQuery); err == nil {
		scanQuery = decoded
	}
	scanTarget := r.URL.Path + " " + scanQuery
	if len(scanTarget) > scanURLTotal {
		return "URL 超长"
	}
	return wafMatchURL(scanTarget)
}

func wafCheck(r *http.Request) string {
	// v2.0.0：security-core 强制加载，无开关；wafEnabled() 只用于状态展示。
	// v5.5.84：这里原来有一句 `if !wafEnabled() { return "" }`，是一条能被内存态
	// 绕过的"关闭分支"，与硬约束"防护层不能加关闭分支"直接冲突。配置载入层
	// （config.go）本来就会把 false 纠正回 true，防护层自己不该再留出口。
	// 1) 速率限制
	if !allowRequest(kernel.ClientIP(r)) {
		return "请求频率超限"
	}
	// 2) 异常 HTTP 方法检测（新增）：白名单之外的方法直接拦截
	if !allowedHTTPMethods[r.Method] {
		return "异常 HTTP 方法: " + r.Method
	}
	// 3) User-Agent 黑名单检测（新增）：扫描器 UA 直接拦截
	if hit := scannerUAMatch(r.Header.Get("User-Agent")); hit != "" {
		return "扫描器 User-Agent: " + hit
	}
	// 4) 敏感路径探测检测（新增）：本系统自身路由豁免，其余命中即拦截
	if !isOwnAppRoute(r.URL.Path) {
		if hit := sensitivePathMatch(r.URL.Path); hit != "" {
			return "敏感路径探测: " + hit
		}
	}
	// 4.5) Host 头注入检测（v4.7.1）：拒绝含换行符/空字节的 Host 头，
	// 防止 HTTP 响应分割、缓存投毒、虚拟主机混淆等攻击向量
	if host := r.Host; strings.ContainsAny(host, "\r\n\x00") {
		return "Host 头注入"
	}
	// 4.55) 全请求头 CRLF/NULL 注入检测（v4.7.5）：v4.7.1 只检查了 Host，
	// 但攻击者可通过 X-Forwarded-For / X-Real-IP / Authorization / Cookie 等
	// 任意头注入 CRLF/NULL，造成响应分割、缓存投毒、日志注入。Go 标准库
	// 已禁止 header value 含 \r\n，但仍有中间件层/反代层被攻击的可能；
	// 在 WAF 兜底再检查一次，成本极低。
	for k, vs := range r.Header {
		for _, v := range vs {
			if strings.ContainsAny(v, "\r\n\x00") {
				return "请求头 CRLF/NULL 注入: " + k
			}
		}
	}
	// 4.56) 受关注请求头的内容检测（v5.5.14）：CRLF 检查只看控制字符，
	// 头里的攻击载荷一直没人扫。Referer / Origin / X-Forwarded-* 是攻击者
	// 可控且会被下游记录/拼接/路由的头，X-Original-URL / X-Rewrite-URL 更是
	// 直接改写请求目标路径（OWASP WSTG：绕过前置访问控制的经典手法）。
	if reason := wafScanHeaders(r); reason != "" {
		return reason
	}
	// 4.6) HTTP 请求走私检测（v4.7.1）：同时存在 Content-Length 与
	// Transfer-Encoding 头是经典走私攻击向量，前端可能按一个长度解析、
	// 后端按另一个解析，导致绕过访问控制
	if r.ContentLength >= 0 && r.Header.Get("Transfer-Encoding") != "" {
		return "HTTP 请求走私: CL+TE 双重头"
	}
	// 5) 大文件上传检测（新增）：Content-Length 超过 maxBodyBytes 直接拦截
	if r.ContentLength > maxBodyBytes {
		return "请求体过大"
	}
	// 6) 路径与查询串检测（所有模式都查；查询串先解码再扫，防编码穿越）
	if reason := wafCheckURL(r); reason != "" {
		return reason
	}
	// 7) 请求体扫描：v5.5 起由 security profile 决定"查多深"，不再只有 strict 一刀切。
	//    balanced（默认）保持 v5.4 行为：chat 扫 messages、工具扫参数值、
	//    其余端点仅在 mode=strict 时全文扫描；strict/relaxed 见 secprofile.go。
	plan := secScanPlan(r.URL.Path)
	if !plan.Scan && !plan.Fields {
		return ""
	}
	if r.Body != nil {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				return "请求体过大"
			}
			return ""
		}
		r.Body = io.NopCloser(bytes.NewReader(b))
		if plan.Scan {
			if reason := wafScanBody(b, plan.Deep, plan.Chat, plan.ChatNormal); reason != "" {
				return reason
			}
		} else if plan.Fields {
			if reason := wafScanFields(b, r.Header.Get("Content-Type")); reason != "" {
				return reason
			}
		}
	}
	return ""
}

// wafScanBody：normal 模式只扫描工具调用参数中的字符串值（降低聊天内容误报）；
// chat 端点提取 messages[].content 用 strict 规则扫描（PromptInjection/PII/XSS/SQLi）；
// strict 模式扫描整个请求体。
// b64Candidate 疑似 base64 片段（长度 ≥20，允许尾部 padding）

func wafScanBody(b []byte, strict bool, isChat bool, chatNormal bool) string {
	hit := wafScanBodyCore(b, strict, isChat, chatNormal)
	rustGuardCompare(b, hit, strict)
	return hit
}

func wafScanBodyCore(b []byte, strict bool, isChat bool, chatNormal bool) string {
	if strict {
		return wafMatch(string(b), true)
	}
	// chat 端点：提取 messages[].content 用 strict 规则扫描（成本极低，已走 ASCII 预筛）
	if isChat {
		var req struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if json.Unmarshal(b, &req) == nil && len(req.Messages) > 0 {
			for _, m := range req.Messages {
				// relaxed 档：chat 内容降为 normal 规则（保留 XSS/SQLi/路径类拦截，
				// 去掉最吵的 prompt-injection deep 扫描）——这是"少误报"的实际落点。
				var reason string
				if chatNormal {
					reason = wafMatch(m.Content, false)
				} else {
					reason = wafMatchDeep(m.Content)
				}
				if reason != "" {
					return reason
				}
			}
			return ""
		}
		// 畸形/非标准 chat 请求体（无 messages 字段）：退回全文深度扫描，
		// 否则攻击者只要把 payload 放进别的字段就能绕过 content 提取。
		if chatNormal {
			return wafMatch(string(b), false)
		}
		return wafMatchDeep(string(b))
	}
	// 工具端点扫描
	var m map[string]interface{}
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	var sb strings.Builder
	if t, _ := m["tool"].(string); t != "" {
		sb.WriteString(t)
		sb.WriteByte('\n')
	}
	scanMap := func(mp map[string]interface{}) {
		for _, v := range mp {
			if s, ok := v.(string); ok {
				sb.WriteString(s)
				sb.WriteByte('\n')
			}
		}
	}
	// /api/tools/ 的调用参数直接位于顶层（{"path":...}）
	scanMap(m)
	if args, ok := m["args"].(map[string]interface{}); ok {
		scanMap(args)
	}
	if params, ok := m["params"].(map[string]interface{}); ok {
		if arguments, ok := params["arguments"].(map[string]interface{}); ok {
			scanMap(arguments)
		}
	}
	return wafMatch(sb.String(), false)
}

// WAF 拦截事件必须进防篡改审计链，否则"发生过拦截"本身不可证。
// 但攻击者可以用洪水把审计撑爆，所以按 IP 做 60 秒窗口抑制：
// 窗口首条必记，之后每 10 条记一次并带累计次数。
