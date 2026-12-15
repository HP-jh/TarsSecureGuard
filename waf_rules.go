package main

// ===================== WAF 规则表与匹配原语 =====================

import (
	"encoding/base64"
	"fmt"
	"github.com/HP-jh/TarsSecureGuard/internal/injection"
	"html"
	"net/url"
	"regexp"
	"strings"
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
	// 快路径：绝大多数正常文本不含零宽字符，先扫一遍避免每请求都分配 Builder。
	changed := false
	for _, r := range s {
		if r == 0x00AD || r == 0xFEFF ||
			(r >= 0x200B && r <= 0x200F) ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2060 && r <= 0x2064) {
			changed = true
			break
		}
	}
	if !changed {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == 0x00AD, r == 0xFEFF,
			r >= 0x200B && r <= 0x200F,
			r >= 0x202A && r <= 0x202E,
			r >= 0x2060 && r <= 0x2064:
		default:
			b.WriteRune(r)
		}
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
// 窗口直接切片遍历（≤8KB 单窗；更大取头尾两个 8KB 窗口），不分配 []string。
func wafMatchURL(s string) string {
	if len(s) <= scanURLWindow {
		return wafMatchURLWindow(s)
	}
	if hit := wafMatchURLWindow(s[:scanURLWindow]); hit != "" {
		return hit
	}
	return wafMatchURLWindow(s[len(s)-scanURLWindow:])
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
	// 快路径：ASCII/中文正文不含全角 ASCII 或全角空格时原串返回，不分配 Builder。
	needsFold := false
	for _, r := range s {
		if (r >= 0xFF01 && r <= 0xFF5E) || r == 0x3000 {
			needsFold = true
			break
		}
	}
	if !needsFold {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			b.WriteRune(r - 0xFEE0)
		case r == 0x3000:
			b.WriteRune(' ')
		default:
			b.WriteRune(r)
		}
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
