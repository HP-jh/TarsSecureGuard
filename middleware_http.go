package main

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

func gatewayMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// v5.1 稳定性：慢请求采样。以前 slowSampler 初始化了但没人 Observe，
		// 单请求超过 500ms 不会留下任何审计线索。
		stageMark("L5.obs.slow")
		reqStart := time.Now()
		defer func() {
			if slowSampler != nil {
				// 查询串里可能有 ?key= / ?code= / ?token=，绝不原样进观测存储。
				slowSampler.Observe("http:"+r.URL.Path, reqStart, r.Method+" "+redactedQuery(r.URL.RawQuery))
			}
		}()
		stageMark("L5.panic")
		// v3.0.0 E 线：panic recovery 全覆盖（handler panic 不再拖垮进程）
		defer func() {
			if p := recover(); p != nil {
				logMsg(fmt.Sprintf("[PANIC] %s %s: %v", r.Method, r.URL.Path, p))
				auditLog("PANIC_RECOVERED", "system", fmt.Sprintf("%s %s: %v", r.Method, r.URL.Path, p))
				kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "internal error（已恢复并审计）"})
			}
		}()
		stageMark("L1.honeypot")
		// v3.9.0 动态防护：蜜罐路由优先拦截
		if dyna != nil && dyna.cfg.Enabled && dyna.isHoneypotPath(r.URL.Path) {
			dyna.handleHoneypot(w, r)
			return
		}
		stageMark("L1.shadow")
		// v3.9.0 影子规则流水线（只记录不阻断）
		if dyna != nil && dyna.cfg.Enabled {
			hits := dyna.runShadowPipeline(r)
			for _, h := range hits {
				auditLog("SHADOW_HIT", h.ClientIP, fmt.Sprintf("%s:%s", h.RuleID, h.Path))
			}
			stageMark("L1.anomaly")
			// v5.5.8：把散落的命中累计成风险分。单条只加分，堆到阈值才升级处置；
			// 默认只观察（AnomalyBlock=false），打开后 challenge → ban 才真的拦。
			if len(hits) > 0 {
				ip := kernel.ClientIP(r)
				level := ""
				for _, h := range hits {
					if lv := anomaly.observe(ip, h.RuleID); anomalyRank(lv) > anomalyRank(level) {
						level = lv
					}
				}
				if level != "" {
					auditLog("ANOMALY_SCORE", ip, fmt.Sprintf("level=%s rules=%d path=%s", level, len(hits), r.URL.Path))
					if dyna.cfg.AnomalyBlock {
						if level == "ban" {
							ipRepPenalty(ip, 50, "anomaly", r.URL.Path)
							markIPBanned(ip)
							firewallBanIP(ip)
							sseEmitIntercept("block", "风险分封禁", "累计风险分超过封禁阈值", ip, r.URL.Path)
							blockRequest(w, r, "累计风险分超过封禁阈值（动态防护）")
							return
						}
						if tok := challengeIssue(ip, r.URL.Path, "累计风险分超过确认阈值"); tok != "" {
							writeChallenge(w, "累计风险分超过确认阈值（动态防护）", tok)
							return
						}
					}
				}
			}
		}
		stageMark("L1.honeytoken")
		// v7 蜜令牌检测（接线补全）：请求携带了页面埋下的蜜令牌 → 爬虫回传，
		// 拦截并联动 IP 信誉（checkHoneyToken 内部已审计 DYNADEF_HONEY_TOKEN）
		if dyna != nil && dyna.checkHoneyToken(r) {
			ip := kernel.ClientIP(r)
			ipRepPenalty(ip, 40, "honey-token", r.URL.Path)
			sseEmitIntercept("block", "蜜令牌拦截", "请求携带蜜令牌（爬虫回传特征）", ip, r.URL.Path)
			blockRequest(w, r, "honey token triggered（蜜令牌：爬虫回传特征）")
			return
		}
		stageMark("L5.obs.hourly")
		// 请求量按小时统计（新增）：供 /api/stats/history 查询
		recordHourlyRequest()
		stageMark("L5.headers")
		setSecurityHeaders(w, r)
		stageMark("L3.bodylimit")
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		}
		stageMark("L1.ban")
		// 0) dynamic-ban / os-link 档位：处于封禁期的 IP 直接拒绝
		if isBanned(kernel.ClientIP(r)) {
			sseEmitIntercept("block", "IP封禁拦截", "IP处于动态封禁期（security.firewall.policy）", kernel.ClientIP(r), r.URL.Path)
			blockRequest(w, r, "IP 处于动态封禁期（security.firewall.policy）")
			return
		}
		stageMark("L1.waf")
		// 1) WAF 检测（含速率限制与请求体扫描；security-core 永远启用，无开关）
		// v3.0.0 B 线：WAF 命中联动 IP 信誉扣分（-30，安全评审裁定 6）
		if reason := wafCheck(r); reason != "" {
			ip := kernel.ClientIP(r)
			// 频率超限不是"内容命中"，应返回 429 而不是 403：
			// 客户端据此区分"被限流"与"被判定为攻击"，也避免把正常客户端打成攻击者。
			if reason == "请求频率超限" {
				auditLog("RATE_LIMIT_BLOCK", ip, "path="+r.URL.Path)
				sseEmitIntercept("block", "限流拦截", reason, ip, r.URL.Path)
				kernel.WriteJSONStatus(w, http.StatusTooManyRequests, map[string]string{
					"error": "429 Too Many Requests: " + reason,
					"hint":  "窗口内请求数超过上限，请降低频率后重试",
				})
				return
			}
			// v5.5 L1：字段级中信号命中先给一次人工确认机会，不是直接判死。
			// 高信号命中（路径穿越/扫描器/chat 注入/封禁）不走这条，见 challengeEligible。
			confirmed := false
			// v5.5 L0：影子模式优先——中信号命中先观察 7 天，不进阻断路径。
			if challengeEligible(reason) && shadowFieldsEnabled() {
				auditLogT("WAF_SHADOW_HIT", "", "", "user", "path="+r.URL.Path+" rule="+reason)
				sseEmitIntercept("observe", "WAF影子命中", reason, ip, r.URL.Path)
				confirmed = true
			} else if challengeEligible(reason) {
				if challengeVerify(r.Header.Get("X-TSG-Confirm"), ip, r.URL.Path, reason) {
					auditLogT("WAF_CHALLENGE_PASS", "", "", "user", "path="+r.URL.Path+" rule="+reason)
					sseEmitIntercept("warn", "WAF确认放行", reason, ip, r.URL.Path)
					confirmed = true
				} else if tok := challengeIssue(ip, r.URL.Path, reason); tok != "" {
					auditLogT("WAF_CHALLENGE_ISSUED", "", "", "user", "path="+r.URL.Path+" rule="+reason)
					sseEmitIntercept("challenge", "WAF待确认", reason, ip, r.URL.Path)
					writeChallenge(w, reason, tok)
					return
				}
				// 令牌签发失败（表满/随机失败）→ 落到下面的直接拦，fail-closed
			}
			if !confirmed {
				ipRepPenalty(ip, 30, "waf", reason)
				markIPBanned(ip)
				firewallBanIP(ip) // 按防火墙档位施加封禁副作用（passive 档为 no-op）
				syslogWrapWAF(ip, reason)
				sseEmitIntercept("block", "WAF拦截", reason, ip, r.URL.Path)
				blockRequest(w, r, reason)
				return
			}
		}
		stageMark("L1.cors")
		// 2) 跨域预检：仅放行受信任同源
		if r.Method == http.MethodOptions {
			if o := r.Header.Get("Origin"); o != "" && !isTrustedOrigin(o) {
				kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		stageMark("L2.public")
		// 3) 入站鉴权（静态前端页面放行，API 一律校验）
		if isPublicRoute(r.URL.Path) {
			statsMu.Lock()
			totalReq++
			statsMu.Unlock()
			recordResponseTime(time.Now(), func() { next.ServeHTTP(w, r) })
			return
		}
		stageMark("L2.auth")
		id, ok := identityFromRequest(r)
		if !ok {
			obsStage(r.Context(), "auth", "401 未授权")
			statsMu.Lock()
			failReq++
			statsMu.Unlock()
			w.Header().Set("WWW-Authenticate", `Bearer realm="TarsSecureGuard"`)
			// v4.7.4 小白化：401 走 i18n + hint 字段，告诉用户怎么填密钥
			i18nErrorJSONWithHint(w, r, http.StatusUnauthorized, "err.unauthorized", "err.unauthorized.hint")
			return
		}
		// v3.0.4 RBAC 矩阵（[RBAC_MATRIX]：角色×端点类逐格判定，替换 v3.0.0 的
		// isAdminRoute+readonly 两段式判定；写方法二次判定在 rbacCheck 内）
		// v5.0：统一策略入口（policy.Decide）——rbac 仍由原矩阵判定，但结论统一成
		// Decision{layer, code, reason}，审计多一行 POLICY_DECIDE，便于按 code 聚合。
		stageMark("L2.policy")
		dec := policyDecideHTTP(id, r.Method, r.URL.Path)
		if !dec.Allowed() {
			obsStage(r.Context(), "rbac", dec.Reason)
			auditLogT("ACCESS_DENIED", id.Tenant, "", id.Name, r.URL.Path+" "+dec.Reason+obsTraceSuffix(r))
			auditPolicyDecision(id, "http", r.Method+" "+r.URL.Path, dec)
			kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "权限不足: " + dec.Reason})
			return
		}
		// v3.0.4 [MT_QUOTA] chat 类请求前置配额检查（租户/用户/组三层日配额）
		stageMark("L2.quota")
		if routeClass(r.URL.Path) == "chat" {
			if ok, why := quotaCheck(id.Tenant, id.Name, id.Groups); !ok {
				obsStage(r.Context(), "quota", why)
				auditLogT("QUOTA_EXCEEDED", id.Tenant, strings.Join(id.Groups, ","), id.Name, why+obsTraceSuffix(r))
				kernel.WriteJSONStatus(w, http.StatusTooManyRequests, map[string]string{"error": "配额超限: " + why})
				return
			}
		}
		name := id.Name
		// v3.0.0 B 线：分层速率限制（IP×端点类 / Key×端点类 / IP 总量三维令牌桶，
		// 超限 429 + 审计 + IP 信誉扣分）
		stageMark("L1.ratelimit")
		if !rateLimitMiddleware(w, r, name, id.Tenant) {
			return
		}
		statsMu.Lock()
		totalReq++
		statsMu.Unlock()
		stageMark("L3.pii")
		recordResponseTime(time.Now(), func() {
			// v4.31.0：响应流出自动脱敏——用 piiResponseWriter 替代 statusWriter
			sw := &piiResponseWriter{ResponseWriter: w, acceptGzip: strings.Contains(r.Header.Get("Accept-Encoding"), "gzip")}
			next.ServeHTTP(sw, r)
			sw.flush()
			// v3.0.0 B 线：扫描型 404 突发联动 IP 信誉扣分（每分钟至多 -10）
			if sw.status == http.StatusNotFound {
				ipRepPenalty(kernel.ClientIP(r), 10, "scan404", "")
			}
		})
	})
}

// recordResponseTime（新增）：包裹业务处理并累计耗时，供 /api/stats 计算平均响应时间

func recordResponseTime(start time.Time, serve func()) {
	serve()
	statsMu.Lock()
	respTotalMs += time.Since(start).Milliseconds()
	respSamples++
	statsMu.Unlock()
}

// redactedQuery 保留参数名、丢掉参数值，用于日志/观测标签。

func redactedQuery(raw string) string {
	if raw == "" {
		return ""
	}
	v, err := url.ParseQuery(raw)
	if err != nil {
		return "<unparsed-query>"
	}
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"=<redacted>")
	}
	return strings.Join(out, "&")
}

func setSecurityHeaders(w http.ResponseWriter, r *http.Request) {
	// CORS：只对受信任同源回显，绝不使用 *
	if o := r.Header.Get("Origin"); isTrustedOrigin(o) {
		w.Header().Set("Access-Control-Allow-Origin", o)
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS, DELETE")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")
		// WebView2/Chromium 的私有网络访问（PNA）：tauri.localhost 视为公网源，
		// 访问 127.0.0.1 会先发带 Access-Control-Request-Private-Network 的预检，
		// 不回这个头浏览器会直接 ERR_FAILED，表现为页面一直骨架屏。
		if r.Header.Get("Access-Control-Request-Private-Network") == "true" {
			w.Header().Set("Access-Control-Allow-Private-Network", "true")
		}
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	// v4.3.0 纵深防御默认：零值/未显式配置时启用 CSP（admin 若显式禁用，
	// 会因 CustomPolicy/ReportURI 非空而保持关闭；applyCSPHeaders 层仍字面尊重 Enabled）
	// setSecurityHeaders 每请求都会执行。默认 CSP 兜底正常在 loadConfig 已补齐，
	// 这里先用 RLock 快路径确认，只有确实需要修复时才升级写锁，避免每请求独占 cfgMu。
	cfgMu.RLock()
	needDefaultCSP := !cfg.Security.CSP.Enabled && cfg.Security.CSP.CustomPolicy == "" && cfg.Security.CSP.ReportURI == ""
	cfgMu.RUnlock()
	if needDefaultCSP {
		cfgMu.Lock()
		if !cfg.Security.CSP.Enabled && cfg.Security.CSP.CustomPolicy == "" && cfg.Security.CSP.ReportURI == "" {
			cfg.Security.CSP.Enabled = true
			// 只有真的改动才发布快照：这是请求路径，不能每请求复制一份配置
			publishCfgLocked()
		}
		cfgMu.Unlock()
	}
	// v4.34.0 CSP 策略自动生成：由 applyCSPHeaders 根据前端资源推导并设置
	applyCSPHeaders(w, r)
	// v4.6.4 权限策略：管理界面声明不需要摄像头/麦克风/定位/USB 等敏感能力
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
}

func isTrustedOrigin(o string) bool {
	if o == "" {
		return false
	}
	u, err := url.Parse(o)
	if err != nil {
		return false
	}
	// v3.2.1：Tauri 桌面客户端窗口 origin——macOS/Linux 为 tauri://localhost，
	// Windows 为 http(s)://tauri.localhost。仅窗口 origin 本身受信，鉴权链（API key/RBAC）照常执行；
	// 网关仅监听 127.0.0.1，本机任意进程本可直连，此信任不扩大远程攻击面。
	if u.Scheme == "tauri" && u.Host == "localhost" {
		return true
	}
	if (u.Scheme == "http" || u.Scheme == "https") && u.Host == "tauri.localhost" {
		return true
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	switch u.Host {
	case "127.0.0.1:" + strconv.Itoa(port), "localhost:" + strconv.Itoa(port), "[::1]:" + strconv.Itoa(port):
		return true
	}
	return false
}
