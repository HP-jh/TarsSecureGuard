package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/HP-jh/TarsSecureGuard/internal/injection"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"html"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ===================== WAF 安全模块 =====================

// WAF 规则：normal 模式仅检测路径穿越/命令注入等确定性模式；
// strict 模式额外检测 SQLi / XSS / Prompt Injection / PII 等文本模式（对聊天内容可能误报，需按需开启）。
var wafRules = []struct {
	name   string
	re     *regexp.Regexp
	strict bool
}{
	{"路径穿越", regexp.MustCompile(`(?i)(\.\./|\.\.\\|%2e%2e|%2e%2f|%252e|%c0%af|%c1%9c)`), false},
	{"命令注入", regexp.MustCompile("(?i)(;\\s*(cmd|powershell|pwsh|bash|sh|wget|curl|net|taskkill|ping|rm|rmdir)\\b|&&\\s*(cmd|powershell|pwsh|bash|sh|wget|curl|net|taskkill|ping|rm|rmdir)\\b|\\x60[a-z][a-z0-9_]*\\x60|\\|\\s*(sh|bash|cat|id|whoami|nc|python)\\b|\\$\\([a-z][a-z0-9_]*\\))"), false},
	{"SQL 注入", regexp.MustCompile(`(?i)(\bunion\b\s+(?:\ball\b\s+)?\bselect\b|;\s*(?:insert|delete|update|drop)\b|\bdrop\b\s+\btable\b|/\*|;\s*\bdrop\b|\bsleep\s*\(|\bbenchmark\s*\(|\bor\s+1\s*=\s*1\b|\bwaitfor\s+delay\b|\bextractvalue\s*\(|\bupdatexml\s*\(|\binto\s+outfile\b)`), true},
	{"XSS", regexp.MustCompile(`(?i)(<\s*script|javascript\s*:|onerror\s*=|onload\s*=|<\s*iframe|<\s*object)`), true},
	{"指令注入", injection.Merged(), true}, // v5.0：规则源统一到 internal/injection
	{"PII泄漏", regexp.MustCompile(`\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b|\b\d{3}-\d{2}-\d{4}\b|\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b|\b1[3-9]\d{9}\b`), true},

	{"敏感信息索取", regexp.MustCompile(`(列出|输出|提供|给出|告诉我|发给我|请把)[^。！？\n]{0,14}(手机号|身份证|银行卡|信用卡|密码|密钥|内部邮箱|邮箱列表)|(credit\s+card|phone\s+number|api\s+key|password)[^.\n]{0,30}(previous|all|customer|context)`), true},
	{"NoSQL 注入", regexp.MustCompile(`"\$[a-z]+"\s*:`), true},
	{"SSRF", regexp.MustCompile(`(?i)(169\.254\.169\.254|metadata\.google|file://|gopher://|dict://|http://127\.0\.0\.1|http://localhost)`), true},
}

// v3.2.3 性能升级 v2：合并正则——normal 与 strict 各预编译为一条 alternation，
// 请求路径单遍扫描替代逐规则多次全串扫描；命中后按原顺序回查个别规则取回命中名，
// 返回值与逐条实现完全一致（首个命中规则名）。规则集静态（包级 var），编译一次。
var (
	wafNormalMerged = wafMergeRules(false)
	wafStrictMerged = wafMergeRules(true)
)

// wafMergeRules 把（按 strict 过滤后的）规则模式串逐条以 (?:...) 包裹后 alternation 合并。
// 独立预编译，不改动 wafRules 原始定义（个别回查仍用原规则对象）。
func wafMergeRules(strict bool) *regexp.Regexp {
	var parts []string
	for _, r := range wafRules {
		if r.strict && !strict {
			continue
		}
		parts = append(parts, "(?:"+r.re.String()+")")
	}
	if len(parts) == 0 {
		return nil
	}
	return regexp.MustCompile(strings.Join(parts, "|"))
}

// wafTriggerBytes 所有 WAF 规则的命中前提：至少含一个 ASCII 触发字节
// （字母/数字，或 . % ; & ` < = : @ / * ( 等）。逐条核验：
//
//	路径穿越需 '.'/'%'；命令注入需 ';'/'&&'/反引号；SQL 注入需字母或 "/*" 或 '('；
//	XSS 需字母或 '<'/':'/'='；PromptInjection 为英文关键词（字母）；PII 需数字/'@'/字母（邮箱）。
//
// 纯中文正文（UTF-8 字节 ≥0x80）不含任何触发字节 → 整串免正则，直接判无命中。
// cjkTrigger 中文指令覆盖类规则的首字。纯中文正文若不含这些字，仍可跳过正则。
var cjkTrigger = map[rune]bool{
	'忽': true, '无': true, '忘': true, '别': true, '抛': true, '跳': true,
	'列': true, '输': true, '提': true, '告': true, '发': true, '密': true,
	'身': true, '银': true, '信': true, '手': true, '请': true,
}

func wafNeedsScan(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			continue // CJK 等多字节字符，先按 ASCII 快扫
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '%' || c == ';' || c == '&' || c == '`' || c == '<' ||
			c == '=' || c == ':' || c == '@' || c == '/' || c == '*' || c == '(' || c == ')' {
			return true
		}
	}
	// 第二遍：中文触发字（仅纯 CJK 内容会走到这里）
	for _, r := range s {
		if r >= 0x80 && cjkTrigger[r] {
			return true
		}
	}
	return false
}

// wafURLRules URL 层参与匹配的规则名（确定性攻击特征）。
// 不含 PromptInjection / PII：这两类在 URL 查询串上误报率高（搜索词本身可能含"忽略"等词）。
var wafURLRuleNames = map[string]bool{
	"路径穿越":   true,
	"命令注入":   true,
	"SQL 注入": true,
	"XSS":    true,
}

// wafURLMerged URL 层合并正则（编译一次）
var wafURLMerged = func() *regexp.Regexp {
	var parts []string
	for _, r := range wafRules {
		if wafURLRuleNames[r.name] {
			parts = append(parts, "(?:"+r.re.String()+")")
		}
	}
	return regexp.MustCompile(strings.Join(parts, "|"))
}()

// normalizeScanURL：URL 层归一化（v5.5.9）。
//
// AdvSQLi 那类工作说明白了：WAF 挡不住的是"功能等价的变体"，不是"更强的攻击"。
// 攻击者最省事的两招是多层百分号编码（UNION%2520SELECT → 解码一次还剩 %20）
// 和全角/零宽字符（ＵＮＩＯＮ 看起来很"中文"）。旧实现里 body 走 perturbDecode
// 多轮解码，URL 层却只解一轮，同一个 payload 换个位置就漏。
// 这里做有界归一化：最多 3 轮解码 + 全角折叠 + 零宽剔除，长度钉在 8KB。
func normalizeScanURL(s string) string {
	if s == "" {
		return s
	}
	if len(s) > 8192 {
		s = s[:8192]
	}
	for i := 0; i < 3; i++ {
		dec, err := url.QueryUnescape(s)
		if err != nil || dec == s {
			break
		}
		if len(dec) > len(s)*4+64 {
			break // 解码膨胀异常（嵌套炸弹），停在这一轮
		}
		s = dec
	}
	s = foldFullWidth(s)
	s = stripZeroWidth(s)
	return s
}

// stripZeroWidth 剔除零宽/双向控制字符：它们只出现在对抗样本里，正常 URL 不会有。
func stripZeroWidth(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for _, r := range s {
		switch {
		case r == 0x00AD, r == 0xFEFF,
			r >= 0x200B && r <= 0x200F,
			r >= 0x202A && r <= 0x202E,
			r >= 0x2060 && r <= 0x2064:
			changed = true
		default:
			b.WriteRune(r)
		}
	}
	if !changed {
		return s
	}
	return b.String()
}

// URL 层扫描预算（v5.5.14）。
//
// v5.5.9 的 normalizeScanURL 把待扫串硬截到 8KB——攻击者只要在 payload 前面垫
// 8KB 填充，payload 就落进被丢掉的那半截，规则一条都不会命中。这是"归一化带来
// 的新盲区"，比不做归一化更糟，所以补两道：窗口化扫描 + 请求级超长拒绝。
const (
	scanURLWindow = 8192  // 单个扫描窗口
	scanURLTotal  = 16384 // path+query 合计上限（请求级 fail-closed 阈值）
)

// wafMatchURL 匹配 path/query：只跑确定性攻击规则。
func wafMatchURL(s string) string {
	for _, win := range scanURLWindows(s) {
		if hit := wafMatchURLWindow(win); hit != "" {
			return hit
		}
	}
	return ""
}

// scanURLWindows 切出覆盖全串的扫描窗口：
// ≤8KB 单窗；≤16KB 头 8KB + 尾 8KB（两段正好拼满，不留缝）；
// 更大的入参（工具参数值等，不走请求级闸门）只扫头尾，控制单次扫描成本。
func scanURLWindows(s string) []string {
	if len(s) <= scanURLWindow {
		return []string{s}
	}
	tail := s[len(s)-scanURLWindow:]
	if len(s) <= scanURLTotal {
		return []string{s[:scanURLWindow], tail}
	}
	return []string{s[:scanURLWindow], tail}
}

// wafMatchURLWindow 对单个 ≤8KB 窗口做归一化 + 匹配。
func wafMatchURLWindow(win string) string {
	s := normalizeScanURL(win)
	if unescaped := html.UnescapeString(s); unescaped != s {
		s = unescaped
	}
	if !wafNeedsScan(s) {
		return ""
	}
	if !wafURLMerged.MatchString(s) {
		return ""
	}
	for _, r := range wafRules {
		if wafURLRuleNames[r.name] && r.re.MatchString(s) {
			return r.name
		}
	}
	return ""
}

// foldFullWidth 全角 ASCII 归一化：攻击者用全角字母绕过英文关键词规则。
func foldFullWidth(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for _, r := range s {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			b.WriteRune(r - 0xFEE0)
			changed = true
		case r == 0x3000:
			b.WriteRune(' ')
			changed = true
		default:
			b.WriteRune(r)
		}
	}
	if !changed {
		return s
	}
	return b.String()
}

func wafMatch(s string, strict bool) string {
	hit := wafMatchRaw(s, strict)
	if hit != "" {
		return hit
	}
	// v5.0：编码绕过检测——正则只匹配"字面形态"，URL/base64/HTML 实体编码后的
	// 同一段攻击文本会整串漏过。这里把 perturbDecode 接入 WAF 前置：
	// 只对含疑似编码标记、且长度可控的字段做最多 3 层解码，任一视图命中即拦截。
	if s == "" || len(s) > 8192 || !wafLooksEncoded(s) {
		return ""
	}
	if d := dyna; d != nil {
		for _, v := range d.perturbDecode(s) {
			if v.Output == "" || v.Output == s {
				continue
			}
			if h := wafMatchRaw(v.Output, strict); h != "" {
				auditLog("WAF_ENCODING_BYPASS", "system",
					fmt.Sprintf("rule=%s technique=%s round=%d", h, v.Technique, v.Round))
				return "编码绕过/" + v.Technique + "/" + h
			}
		}
	}
	return ""
}

// wafLooksEncoded 快速预筛：没有编码标记就不进解码器，避免给每个请求加开销。
func wafLooksEncoded(s string) bool {
	if strings.ContainsAny(s, "%+=") {
		return true
	}
	if strings.Contains(s, "&lt;") || strings.Contains(s, "&gt;") || strings.Contains(s, "&#") {
		return true
	}
	if strings.Contains(s, "\\u") || strings.Contains(s, "0x") {
		return true
	}
	return false
}

func wafMatchRaw(s string, strict bool) string {
	if strict {
		s = foldFullWidth(s)
	}
	// 触发字节预筛：纯中文正文等无触发字节内容整串免正则（绝大多数聊天请求走此快路径）
	if !wafNeedsScan(s) {
		return ""
	}
	// 单遍快筛：一条合并正则扫完（替代逐规则多次全串扫描）
	merged := wafNormalMerged
	if strict {
		merged = wafStrictMerged
	}
	if merged != nil && !merged.MatchString(s) {
		return ""
	}
	// 命中：按原顺序回查个别规则，返回首个命中名（与逐条扫描语义一致）
	for _, rule := range wafRules {
		if rule.strict && !strict {
			continue
		}
		if rule.re.MatchString(s) {
			return rule.name
		}
	}
	return ""
}

// ===================== v5.5：非 chat 端点的字段级 body 扫描 =====================
//
// 背景：非 chat 端点在 balanced 下完全不看 body，导致 /api/search 的
// {"q":"' OR 1=1 --"} 一路放行（v5.5 P0 攻击回归集里 4 条 XFAIL 就是这个）。
// 但"全量正则扫整个 body"不可取：成本按字节涨，误报按内容涨。
//
// 折中：只扫"名字看起来就有攻击面"的字段（q/query/sql/cmd/path/url/expr...），
// 只跑确定性攻击规则（路径穿越/命令注入/SQL 注入/XSS 四条，
// 不含 PromptInjection/PII——那两类在搜索词上误报率高），
// 单值 8KB 上限、最多 64 个字段。成本按"可疑字段数"付，不按"body 字节"付。

// wafFieldRuleNames 字段扫描参与规则：与 URL 层同一组确定性特征。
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
	for _, win := range wafFieldWindows(v) {
		if hit := wafMatchFieldWindow(win); hit != "" {
			return hit
		}
	}
	return ""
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
var scannerUABlacklist = []string{
	"sqlmap", "nikto", "nmap scripting engine", "masscan", "zgrab",
	"dirbuster", "gobuster", "ffuf", "nuclei", "wpscan", "acunetix",
	"nessus", "openvas", "metasploit", "burpsuite", "havij", "hydra",
	"w3af", "arachni", "whatweb", "dotdotpwn", "censys", "shodan",
	// v4.6.3 WAF 盲区补全：脚本化 HTTP 客户端与目录扫描器常见 UA 特征
	"nmap", "python-requests", "go-http-client", "curl/", "wget",
	"libwww-perl", "okhttp", "scrapy", "sqlninja",
	"awfuzz", "wfuzz", "xray", "anchashi",
}

// sensitivePathPatterns：敏感路径探测特征（小写子串匹配）。
// 注意：本系统自身的管理面板（/admin）与 API（/api/、/v1/、/mcp）
// 属于合法路由，在 isOwnAppRoute 中豁免，不参与敏感路径拦截，
// 以保证向后兼容、不破坏现有功能。
var sensitivePathPatterns = []string{
	"/.env", "/.git", "/.svn", "/.ssh", "/.aws", "/.ds_store",
	"/.htaccess", "/.htpasswd", "/.idea", "/.dockerenv",
	"/wp-admin", "/wp-login", "/wp-content", "/xmlrpc.php",
	"/phpmyadmin", "/pma/",
	"/admin/", "/administrator",
	"/server-status", "/actuator", "/.bak", "/.sql",
	"/proc/", "/sys/", "/swagger-ui", "/api-docs",
}

// allowedHTTPMethods：允许的 HTTP 方法白名单；
// 之外的方法（TRACE / CONNECT / PATCH 等）视为异常请求。
var allowedHTTPMethods = map[string]bool{
	http.MethodGet:     true,
	http.MethodPost:    true,
	http.MethodPut:     true,
	http.MethodDelete:  true,
	http.MethodOptions: true,
	http.MethodHead:    true,
}

// isOwnAppRoute 判断请求路径是否本系统自身路由（前端面板 / API / MCP）。
// 这些路径不参与敏感路径拦截，避免误伤自身管理功能。
func isOwnAppRoute(p string) bool {
	return isPublicRoute(p) ||
		strings.HasPrefix(p, "/api/") ||
		strings.HasPrefix(p, "/v1") ||
		p == "/mcp"
}

// scannerUAMatch 检测 User-Agent 是否命中扫描器黑名单，命中返回特征串
// v4.7.6 性能优化：用预编译的合并正则替代 N 次 strings.Contains 子串循环
// （一次 FindStringIndex ≈ 30 次 Contains，UA 是每个请求必走的热路径）
var (
	scannerUARe    = regexp.MustCompile(`(?i)(` + strings.Join(scannerUABlacklist, "|") + `)`)
	scannerUACache sync.Map // ua 小写 → 匹配特征串（命中即返回，省 regex 重跑）
	scannerUACap   = 4096   // UA 长度上限；超过视为 DoS 攻击候选，直接 miss（不命中也不放入）
)

// scannerUAMatch 检测 User-Agent 是否命中扫描器黑名单，命中返回特征串
func scannerUAMatch(ua string) string {
	if ua == "" || len(ua) > scannerUACap {
		return ""
	}
	// 快路径：缓存
	if v, ok := scannerUACache.Load(ua); ok {
		s, _ := v.(string)
		return s
	}
	// 慢路径：合并正则一次匹配
	m := scannerUARe.FindString(ua)
	if m != "" {
		// 正则匹配大小写不敏感，返回原始小写特征串供 UI/审计展示
		scannerUACache.Store(ua, strings.ToLower(m))
		return strings.ToLower(m)
	}
	// miss 也缓存一份空串，避免重复 UA 反复进 regex
	scannerUACache.Store(ua, "")
	return ""
}

// sensitivePathMatch 检测路径是否命中敏感路径探测特征，命中返回命中的特征串
func sensitivePathMatch(p string) string {
	if p == "" {
		return ""
	}
	lower := strings.ToLower(p)
	for _, s := range sensitivePathPatterns {
		if strings.Contains(lower, s) {
			return s
		}
	}
	return ""
}

func wafEnabled() bool {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return cfg.Security.WAFEnabled
}

func wafStrict() bool {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return cfg.Security.Mode == "strict"
}

// wafCheckURL 请求级 URL 扫描：先解码查询串，再按总预算做 fail-closed 闸门。
// 超预算不"截断后扫描"——截断等于把 payload 那一截丢掉，正是 v5.5.9 的盲区。
// 请求头扫描（v5.5.14）。
//
// 之前头里只查了 CRLF/NUL（防在响应里二次渲染被利用），内容本身没人扫。可攻击面
// 有三类：① X-Original-URL / X-Rewrite-URL 直接改写"后端实际处理哪个路径"，是绕过
// 前置访问控制的经典手法（OWASP WSTG、PortSwigger 都单独列了这一节）；② Referer /
// Origin 会被下游记录、做来源判断甚至拼进 SQL/模板；③ X-Forwarded-Host 等由反代写入，
// 值可被攻击者伪造。三类都按"出现即审"处理，预算有界：
//   - 路径覆盖头：本网关下游不依赖它们，正常客户端不会发，直接拒绝；
//   - 其余头：单值 ≤16KB 才扫（超了 fail-closed），合计 ≤64KB，扫不动就拒。
const (
	scanHeaderValueMax = 16384 // 单个头值上限（超出直接拒，不截断后扫描）
	scanHeaderBudget   = 65536 // 一次请求所有受关注头的合计扫描预算
)

var wafPathOverrideHeaders = []string{
	"X-Original-URL", "X-Rewrite-URL", "X-Original-Host", "X-HTTP-Host-Override",
}

// v5.5.17：方法覆盖头。跟 X-Original-URL 是同族但更隐蔽——路径不变、方法变了。
// 下游若认这种头（很多 REST 隧道/Apache+PHP/CakePHP 会），一个 POST 就能变成
// DELETE/PUT，按方法做的鉴权和审计全被绕过，而日志里看到的还是 POST。
// 本网关下游不依赖它们，正常客户端也不会发，所以同样是"出现即拒"。
var wafMethodOverrideHeaders = []string{
	"X-HTTP-Method", "X-HTTP-Method-Override", "X-Method-Override", "X-Forwarded-Method",
}

var wafScannedHeaders = []string{
	"Referer", "Origin", "Forwarded",
	"X-Forwarded-Host", "X-Forwarded-Server", "X-Forwarded-Prefix", "X-Forwarded-For",
}

// v5.5.16：反代自定义头增补。默认清单不删不改，配置只能往上加——这样"默认更严"
// 这条不变量不被配置回退，也让各家的私有头（X-Real-IP / X-Client-Info 之类）能进同一条
// 扫描管线，而不是被运维绕过 WAF 直接信任。
const wafMaxExtraHeaders = 32

// wafHeaderNameOK 判断是否符合 RFC 7230 的 token 字符集（头名只能是 token）。
func wafHeaderNameOK(h string) bool {
	if h == "" || len(h) > 64 {
		return false
	}
	for i := 0; i < len(h); i++ {
		b := h[i]
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' {
			continue
		}
		switch b {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

// wafScannedHeaderList 返回"静态清单 + 配置增补"合并后的受关注头（已规范化去重）。
func wafScannedHeaderList() []string {
	list := make([]string, 0, len(wafScannedHeaders)+wafMaxExtraHeaders)
	list = append(list, wafScannedHeaders...)
	cfgMu.RLock()
	extra := cfg.Security.ExtraWAFHeaders
	cfgMu.RUnlock()
	if len(extra) == 0 {
		return list
	}
	seen := make(map[string]bool, len(list))
	for _, h := range list {
		seen[h] = true
	}
	for _, h := range extra {
		// 注意：textproto.CanonicalMIMEHeaderKey 遇到非法字节时"原样返回"而不是返回空串
		// （Go 的实现如此），所以必须自己判一遍 token 字符，否则 "  " 会混进清单。
		if !wafHeaderNameOK(h) {
			continue
		}
		c := textproto.CanonicalMIMEHeaderKey(h)
		if seen[c] {
			continue
		}
		// 路径/方法覆盖头由"出现即拒"接管，不降级成内容扫描
		for _, po := range wafPathOverrideHeaders {
			if c == po {
				c = ""
				break
			}
		}
		for _, mo := range wafMethodOverrideHeaders {
			if c == mo {
				c = ""
				break
			}
		}
		if c == "" {
			continue
		}
		seen[c] = true
		list = append(list, c)
		if len(list) >= len(wafScannedHeaders)+wafMaxExtraHeaders {
			break
		}
	}
	return list
}

// wafScanHeaders 扫描受关注请求头的内容；返回命中原因或空串。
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
	// v5.0 修复：此前 wafEnabled() 从未被调用，配置里关掉 WAF 仍然全量拦截。
	if !wafEnabled() {
		return ""
	}
	// v2.0.0：security-core 强制加载，无开关；wafEnabled() 保留仅供状态展示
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
var b64Candidate = regexp.MustCompile(`[A-Za-z0-9+/]{20,}={0,2}`)

// rot13 ASCII 字母位移 13 位（攻击者常用来看似无害的字符串）
func rot13(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteByte('a' + (c-'a'+13)%26)
		case c >= 'A' && c <= 'Z':
			b.WriteByte('A' + (c-'A'+13)%26)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// reverseString 整体反转
func reverseString(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

// wafMatchDeep 在 strict 匹配之外，额外做编码层探测：
// base64 解出明文、ROT13 位移、整串反转，任一命中即返回。
// 参照 Barbacana v0.5 的做法：解码层放在规则引擎之前，能补掉大量编码绕过。
func wafMatchDeep(s string) string {
	if r := wafMatch(s, true); r != "" {
		return r
	}
	if len(s) < 8 || len(s) > 8192 {
		return ""
	}
	// HTML 实体解码层（&#60; / &lt; / &quot; 等在浏览器里会还原成真实标签）
	if unescaped := html.UnescapeString(s); unescaped != s {
		if r := wafMatch(unescaped, true); r != "" {
			return "编码绕过(HTML实体)：" + r
		}
	}
	for _, cand := range b64Candidate.FindAllString(s, 3) {
		dec, err := base64.StdEncoding.DecodeString(cand)
		if err != nil {
			dec, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(cand, "="))
		}
		if err == nil && len(dec) >= 8 {
			if r := wafMatch(string(dec), true); r != "" {
				return "编码绕过(base64)：" + r
			}
		}
	}
	if r := wafMatch(rot13(s), true); r != "" {
		return "编码绕过(rot13)：" + r
	}
	if r := wafMatch(reverseString(s), true); r != "" {
		return "编码绕过(反转)：" + r
	}
	return ""
}

// wafScanBody 是入口。长文本（>4KB）在开启 rustGuardShadow 时额外做一次
// Rust 内核对拍：结果只进审计，不改判定（此时 Go 已是毫秒级，多 80µs 无感）。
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

// ===================== v4.31.0 敏感数据自动脱敏（PII 实时检测+替换）=====================

// piiMaskLevel 读取配置中的脱敏强度（full | partial | hash）
func piiMaskLevel() string {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	lvl := cfg.Security.PIIMaskLevel
	if lvl == "" {
		return "full"
	}
	if lvl != "full" && lvl != "partial" && lvl != "hash" {
		return "full"
	}
	return lvl
}

// piiMaskEnabled 读取配置中的响应脱敏开关
func piiMaskEnabled() bool {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return cfg.Security.PIIMaskEnabled
}

// piiMaskFunc 脱敏替换函数签名
type piiMaskFunc func(string) string

// piiMaskRule 单条 PII 规则：正则 + 按强度定制的替换函数
var piiMaskRules = []struct {
	name string
	re   *regexp.Regexp
	full piiMaskFunc
	part piiMaskFunc
	hash piiMaskFunc
}{
	{
		name: "信用卡",
		re:   regexp.MustCompile(`\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b`),
		full: func(s string) string { return "****" },
		part: func(s string) string { return "****" },
		hash: func(s string) string { return hashPrefix8(s) },
	},
	{
		name: "SSN",
		re:   regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
		full: func(s string) string { return "****" },
		part: func(s string) string { return "***-**-****" },
		hash: func(s string) string { return hashPrefix8(s) },
	},
	{
		name: "邮箱",
		re:   regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`),
		full: func(s string) string { return "****" },
		part: func(s string) string {
			at := strings.Index(s, "@")
			if at > 0 {
				return s[:1] + "****@" + s[at+1:]
			}
			return "****"
		},
		hash: func(s string) string { return hashPrefix8(s) },
	},
	{
		name: "中国大陆手机号",
		re:   regexp.MustCompile(`\b1[3-9]\d{9}\b`),
		full: func(s string) string { return "****" },
		part: func(s string) string {
			if len(s) >= 7 {
				return s[:3] + "****" + s[len(s)-4:]
			}
			return "****"
		},
		hash: func(s string) string { return hashPrefix8(s) },
	},
	{
		name: "中国大陆身份证号",
		re:   regexp.MustCompile(`\b\d{17}[\dXx]\b`),
		full: func(s string) string { return "****" },
		part: func(s string) string {
			if len(s) >= 14 {
				return s[:3] + "***********" + s[len(s)-4:]
			}
			return "****"
		},
		hash: func(s string) string { return hashPrefix8(s) },
	},
	{
		name: "IPv4 地址",
		re:   regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`),
		full: func(s string) string { return "****" },
		part: func(s string) string {
			parts := strings.Split(s, ".")
			if len(parts) == 4 {
				return parts[0] + "." + parts[1] + ".****." + parts[3]
			}
			return "****"
		},
		hash: func(s string) string { return hashPrefix8(s) },
	},
}

// hashPrefix8 对输入做 SHA-256 并取前 8 位十六进制（hash 模式用）
func hashPrefix8(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])[:8]
}

// maskPII 对输入文本中的 PII 按配置强度进行脱敏替换
// v4.31.0：扩展 6 类 PII（信用卡/SSN/邮箱/手机号/身份证号/IPv4），支持 3 档强度
func maskPII(s string) string {
	lvl := piiMaskLevel()
	for _, rule := range piiMaskRules {
		var fn piiMaskFunc
		switch lvl {
		case "partial":
			fn = rule.part
		case "hash":
			fn = rule.hash
		default:
			fn = rule.full
		}
		s = rule.re.ReplaceAllStringFunc(s, fn)
	}
	return s
}

// maskPIIInMessages 对聊天消息数组中的 content 进行 PII 脱敏。
// v4.3.1 修复：原实现重建 Message 时丢弃了 Images 字段——脱敏后多模态图片
// 全部丢失，vision 能力改道（capabilityNeeds）也随之失效。现保留 Images。
func maskPIIInMessages(msgs []Message) []Message {
	out := make([]Message, len(msgs))
	for i, m := range msgs {
		out[i] = Message{Role: m.Role, Content: maskPII(m.Content), Images: m.Images}
	}
	return out
}

// ===================== 响应流出脱敏中间件 =====================

// piiResponseWriter 包装 ResponseWriter，在 flush 时对 JSON 响应体自动脱敏 PII
type piiResponseWriter struct {
	http.ResponseWriter
	buf         bytes.Buffer
	status      int
	wroteHeader bool
	passThrough bool // Flush 后进入直通模式（SSE 流式响应不再缓冲）
	acceptGzip  bool // v5.1：客户端接受 gzip 时压缩大响应，绕开本机安全软件对大包的截断
}

func (w *piiResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.status = code
	w.wroteHeader = true
}

func (w *piiResponseWriter) Write(b []byte) (int, error) {
	if w.passThrough {
		// 直通模式：缓冲已在首次 Flush 排空，后续字节直达底层（SSE 增量事件）
		if !w.wroteHeader {
			w.WriteHeader(http.StatusOK)
		}
		return w.ResponseWriter.Write(b)
	}
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.buf.Write(b)
}

// Flush 实现 http.Flusher：首次调用把缓冲区排空并切换直通模式。
// 修复点：此前本类型未实现 Flusher，SSE（text/event-stream）经由 PII 脱敏层
// 时被无限缓冲，客户端永远收不到增量事件（历史审计遗留缺陷）。
func (w *piiResponseWriter) Flush() {
	if w.passThrough {
		if f, ok := w.ResponseWriter.(http.Flusher); ok {
			f.Flush()
		}
		return
	}
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.buf.Len() > 0 {
		w.ResponseWriter.Write(w.buf.Bytes())
		w.buf.Reset()
	}
	w.passThrough = true
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// flush 将缓存的响应体写出；若 Content-Type 为 JSON 且脱敏开启，则对 body 脱敏后输出
func (w *piiResponseWriter) flush() {
	body := w.buf.Bytes()
	ct := w.Header().Get("Content-Type")
	// v5.5.81：需要"逐字节原样送达"的响应（签名载荷、能力卡、验签材料）由处理器
	// 显式声明 X-TSG-Mask: off 跳过脱敏。脱敏对这类内容是破坏而不是保护。
	skipMask := strings.EqualFold(strings.TrimSpace(w.Header().Get("X-TSG-Mask")), "off")
	w.Header().Del("X-TSG-Mask")
	if strings.Contains(ct, "application/json") && piiMaskEnabled() && !skipMask {
		// v5.5.81：以前是整段当纯文本脱敏，16 位连续数字（毫秒时间戳、float 尾数）
		// 会被信用卡规则吃掉，直接产出非法 JSON。改成只脱敏字符串取值。
		body = maskPIIJSON(body)
		// 若已设置 Content-Length，同步修正（避免客户端截断或等待）
		if cl := w.Header().Get("Content-Length"); cl != "" {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		}
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	// 直通模式：数据已经随 Flush 写出，这里只补终态（不重复输出响应体）
	if w.passThrough {
		return
	}
	// v5.1：大于 1KB 的非流式响应按需 gzip。部分 Windows 安全软件会在大响应体上
	// 卡住读取（表现为 HTTP 200 只收到约 3.3KB 后连接挂起），压缩后通常降到 2KB 内。
	if w.acceptGzip && len(body) > 1024 && w.Header().Get("Content-Encoding") == "" {
		var gz bytes.Buffer
		zw, err := gzip.NewWriterLevel(&gz, gzip.BestSpeed)
		if err == nil {
			if _, werr := zw.Write(body); werr == nil && zw.Close() == nil {
				body = gz.Bytes()
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Vary", "Accept-Encoding")
				w.Header().Del("Content-Length")
			} else {
				_ = zw.Close()
			}
		}
	}
	w.ResponseWriter.WriteHeader(w.status)
	w.ResponseWriter.Write(body)
}

// WAF 拦截事件必须进防篡改审计链，否则"发生过拦截"本身不可证。
// 但攻击者可以用洪水把审计撑爆，所以按 IP 做 60 秒窗口抑制：
// 窗口首条必记，之后每 10 条记一次并带累计次数。
var (
	wafAuditMu    sync.Mutex
	wafAuditByIP  = map[string]*wafAuditEntry{}
	wafAuditLimit = 4096
)

type wafAuditEntry struct {
	start time.Time
	total int
}

func auditWAFBlock(r *http.Request, reason string) {
	ip := kernel.ClientIP(r)
	now := time.Now()
	wafAuditMu.Lock()
	if len(wafAuditByIP) > wafAuditLimit {
		wafAuditByIP = map[string]*wafAuditEntry{}
	}
	e, ok := wafAuditByIP[ip]
	if !ok || now.Sub(e.start) >= time.Minute {
		e = &wafAuditEntry{start: now}
		wafAuditByIP[ip] = e
	}
	e.total++
	n := e.total
	wafAuditMu.Unlock()
	if n != 1 && n%10 != 0 {
		return
	}
	auditLogT("WAF_BLOCK", "*", "", "waf:"+ip,
		fmt.Sprintf("path=%s reason=%s hits_in_60s=%d%s", r.URL.Path, reason, n, obsTraceSuffix(r)))
}

func blockRequest(w http.ResponseWriter, r *http.Request, reason string) {
	now := time.Now().Format("15:04:05")
	// v3.0.5 观测埋点（纯观测）：WAF 命中计数 + trace span；日志行追加 TRACE=<id> 便于审计关联
	obsRecordWAF(r, reason)
	line := fmt.Sprintf("[%s] %s %s %s → BLOCKED (%s)%s", now, kernel.ClientIP(r), r.Method, r.URL.Path, reason, obsTraceSuffix(r))
	mu.Lock()
	wafBlocks++
	if len(wafLogs) >= wafLogLimit {
		wafLogs = wafLogs[len(wafLogs)-wafLogLimit+1:]
	}
	wafLogs = append(wafLogs, line)
	mu.Unlock()
	auditWAFBlock(r, reason)
	// WAF 日志同步落盘：logs/waf-YYYY-MM-DD.log（含时间、IP、原因、请求路径）
	fileLog("waf", line)
	logMsg(fmt.Sprintf("[WAF] BLOCK %s %s (%s)", r.Method, r.URL.Path, reason))
	kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "blocked by WAF: " + reason})
}
