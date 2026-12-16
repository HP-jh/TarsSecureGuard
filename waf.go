package main

// ===================== WAF 请求校验与拦截 =====================

import (
	"fmt"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"net/http"
	"net/textproto"
	"regexp"
	"strings"
	"sync"
	"time"
)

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
	cfgMu.RLock()
	extra := cfg.Security.ExtraWAFHeaders
	if len(extra) == 0 {
		cfgMu.RUnlock()
		return wafScannedHeaders // 只读全局清单：无增补时避免每请求复制切片
	}
	extraCopy := append([]string(nil), extra...)
	cfgMu.RUnlock()

	list := make([]string, 0, len(wafScannedHeaders)+wafMaxExtraHeaders)
	list = append(list, wafScannedHeaders...)
	seen := make(map[string]bool, len(list))
	for _, h := range list {
		seen[h] = true
	}
	for _, h := range extraCopy {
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
	wafLogMu.Lock()
	wafBlocks++
	if len(wafLogs) >= wafLogLimit {
		wafLogs = wafLogs[len(wafLogs)-wafLogLimit+1:]
	}
	wafLogs = append(wafLogs, line)
	wafLogMu.Unlock()
	auditWAFBlock(r, reason)
	// WAF 日志同步落盘：logs/waf-YYYY-MM-DD.log（含时间、IP、原因、请求路径）
	fileLog("waf", line)
	logMsg(fmt.Sprintf("[WAF] BLOCK %s %s (%s)", r.Method, r.URL.Path, reason))
	kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "blocked by WAF: " + reason})
}
