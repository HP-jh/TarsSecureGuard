package main

import (
	"encoding/json"
	"fmt"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/platform"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ===================== 前端 =====================
func handleFrontend(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path == "/" || path == "/index.html" || path == "/admin" {
		data, err := fs.ReadFile(frontendFS, "frontend/index.html")
		if err != nil {
			http.Error(w, "Frontend not found", http.StatusInternalServerError)
			return
		}
		// v4.27.0：首次启动时注入标记，前端据此显示引导页
		html := string(data)
		if desktopWelcomeNeeded() && !onboardingCompleted {
			html = strings.Replace(html, "<body", "<body data-first-run=\"1\"", 1)
		}
		// v7 蜜令牌注入（接线补全）：HTML 出口埋一次性令牌，
		// 抓取回传者会在 gatewayMiddleware 的 checkHoneyToken 处被标记
		if dyna != nil {
			html = dyna.injectHoneyToken(html)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write([]byte(html))
		return
	}
	// v5.5.83：拆出来的样式与脚本（/app.css、/app.N.name.js）单独出站。
	if data, ctype, ok := frontendAsset(path); ok {
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Cache-Control", "no-store")
		w.Write(data)
		return
	}
	if path == "/i18n.js" {
		data, err := fs.ReadFile(frontendFS, "frontend/i18n.js")
		if err != nil {
			http.Error(w, "i18n.js not found", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(data)
		return
	}
	http.NotFound(w, r)
}

// ===================== 状态 =====================
func statusPayload() map[string]interface{} {
	uptime := time.Since(startTime).Milliseconds()
	ms := getModels()
	statsMu.Lock()
	total, succ, fail := totalReq, successReq, failReq
	statsMu.Unlock()
	wafLogMu.Lock()
	blocks := wafBlocks
	wafLogMu.Unlock()
	cfgMu.RLock()
	mode := cfg.Security.Mode
	cfgMu.RUnlock()
	payload := map[string]interface{}{
		"version":     version,
		"shield_mode": mode,
		"offline":     false,
		"stats": map[string]interface{}{
			"totalRequest":   total,
			"successRequest": succ,
			"failRequest":    fail,
			"wafBlockCount":  blocks,
			"uptime":         uptime,
		},
		"device": getDeviceInfo(),
		"models": ms,
		// v5.5.58：权限三档现状（模式、观察期"本会被拦"计数、L3 口径）。
		// 首屏提示卡用它写"有 N 个外部工具本会被拦"，不新增页面。
		"permTier": permTierStats(),
		// v5.5.59：管理面 9 个子面的静态说明（策略页展示，不是权限判定）。
		"adminScopes": adminScopeSummary(),
	}
	// v5.5.28：智能体受限 shell 的执行计数。重点看 detached——它表示
	// "已经超时返回、但进程内命令还在后台跑"的条数（v5.5.26 的已知取舍），
	// 现在从"心里知道"变成状态接口可查。
	if agentShell != nil {
		payload["agent_shell"] = agentShell.Stats()
	}
	return payload
}
func handleStatus(w http.ResponseWriter, r *http.Request) {
	payload := statusPayload()
	ms := getModels()
	running := 0
	for _, m := range ms {
		if m.Status == "online" {
			running++
		}
	}
	delete(payload, "models")
	payload["models_total"] = len(ms)
	payload["models_running"] = running
	// v5.1：状态接口默认只回摘要（模型列表单独 /api/models 分页取），
	// 避免 5 秒轮询拖着 8KB 的模型目录；老客户端可显式 ?with_models=1 保持兼容。
	if r.URL.Query().Get("with_models") == "1" {
		payload["models"] = ms
	}
	kernel.WriteJSON(w, payload)
}

// ===================== v4.27.0 首次启动引导 =====================
//
// 安全边界：引导写接口只在“首次启动 + 本机回环”两个条件同时成立时开放。
// 旧实现把 /api/onboarding/ 整个前缀列为公共路由，且不检查是否首次启动，
// 任何本机/局域网进程都能 POST /api/onboarding/apikey 把管理密钥改成自己的值，
// 然后以 global_admin 身份进入管理面——这是完整的鉴权绕过。
var (
	onboardingMu        sync.Mutex
	onboardingCompleted bool
)

func onboardingFromLoopback(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func onboardingOpen(r *http.Request) bool {
	if !onboardingFromLoopback(r) {
		return false
	}
	// v5.8.0：自动密钥后 isFirstRun=false，但双击首次轻量欢迎仍需要 demo/complete
	if !isFirstRun() && !desktopWelcomeNeeded() {
		return false
	}
	onboardingMu.Lock()
	defer onboardingMu.Unlock()
	return !onboardingCompleted
}

// onboardingWriteOriginOK：引导写接口的跨源闸门。
// 浏览器发起的写请求必带 Origin；DNS 重绑定场景下 Origin 是攻击者域名，
// 与 Host 白名单形成双保险（非浏览器客户端不带 Origin，按本机进程放行）。
func onboardingWriteOriginOK(r *http.Request) bool {
	o := r.Header.Get("Origin")
	return o == "" || isTrustedOrigin(o)
}

// onboardingJSONBody：引导接口只收 application/json。
// 旧实现不校验 Content-Type，text/plain 属于 CORS 简单请求、不触发预检，
// 恶意页面可以「无预检」把 JSON 文本打到本机端口。强制 JSON 后，浏览器必须先
// 预检，而预检的 Origin 会在中间件层被拒。
func onboardingJSONBody(r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.EqualFold(strings.TrimSpace(ct), "application/json")
}

func validOnboardingKey(k string) bool {
	if len(k) < 32 || len(k) > 256 {
		return false
	}
	for _, c := range k {
		if c <= 0x20 || c == 0x7f {
			return false
		}
	}
	return k != apiKeyDefault && k != "CHANGE-ME-GENERATE-UUID"
}

func handleOnboardingStatus(w http.ResponseWriter, r *http.Request) {
	onboardingMu.Lock()
	done := onboardingCompleted
	onboardingMu.Unlock()
	cfgMu.RLock()
	keyAuto := cfg.Security.APIKeyGenerated && !desktopIsWeakKey(cfg.Security.APIKey)
	cfgMu.RUnlock()
	kernel.WriteJSON(w, map[string]interface{}{
		"firstRun":      isFirstRun() || desktopWelcomeNeeded(),
		"completed":     done,
		"keyAuto":       keyAuto,
		"welcomeDone":   desktopWelcomeDone(),
		"semanticGuard": semanticGuardModeView(),
		"version":       version,
	})
}

func handleOnboardingAPIKey(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if !onboardingWriteOriginOK(r) {
		auditLog("ONBOARDING_CROSS_ORIGIN_BLOCK", kernel.ClientIP(r), "origin="+r.Header.Get("Origin")+" path="+r.URL.Path)
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "跨源写入被拒绝（onboarding 只接受本机同源请求）"})
		return
	}
	if !onboardingOpen(r) {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "onboarding 已关闭或非本机请求"})
		return
	}
	var body struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if !onboardingJSONBody(r) {
		kernel.WriteJSONStatus(w, http.StatusUnsupportedMediaType, map[string]string{
			"error": "onboarding 只接受 application/json",
			"hint":  "text/plain 属于 CORS 简单请求，不触发预检；强制 JSON 让浏览器必须先预检",
		})
		return
	}
	if !validOnboardingKey(body.Key) {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "key 需 32-256 字符、不含空白/控制字符、且不能是默认占位值"})
		return
	}
	cfgMu.RLock()
	alreadyAuto := cfg.Security.APIKeyGenerated && !desktopIsWeakKey(cfg.Security.APIKey)
	cfgMu.RUnlock()
	if alreadyAuto {
		// 首次启动已自动生成强随机密钥：引导页不再允许通过免鉴权接口改写密钥，
		// 如需轮换请在已登录的设置页走管理员轮换接口。
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "已自动生成本机安全密钥，无需手动设置；如需更换请在设置页轮换"})
		return
	}
	cfgMu.Lock()
	cfg.Security.APIKey = body.Key
	cfg.Security.APIKeyGenerated = false
	cfgMu.Unlock()
	saveConfig()
	auditLog("ONBOARDING_KEY_SET", "system", "首次启动设置管理密钥（仅本机回环开放）")
	kernel.WriteJSON(w, map[string]interface{}{"ok": true})
}

func handleOnboardingDemo(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if !onboardingWriteOriginOK(r) {
		auditLog("ONBOARDING_CROSS_ORIGIN_BLOCK", kernel.ClientIP(r), "origin="+r.Header.Get("Origin")+" path="+r.URL.Path)
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "跨源写入被拒绝（onboarding 只接受本机同源请求）"})
		return
	}
	if !onboardingOpen(r) {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "onboarding 已关闭或非本机请求"})
		return
	}
	// 一键 Demo：开启必要模块 + 触发一次模型发现
	cfgMu.Lock()
	cfg.Modules["chatApi"] = true
	cfg.Modules["cloudModels"] = true
	cfg.Modules["builtinTools"] = true
	cfg.Modules["webSearch"] = true
	cfg.Modules["stats"] = true
	cfg.Security.WAFEnabled = true
	cfg.Security.Mode = "normal"
	cfgMu.Unlock()
	saveConfig()
	// 异步触发模型发现（不阻塞响应）
	go refreshDiscoveredModels()
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "message": "Demo 模式已开启"})
}

func handleOnboardingComplete(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if !onboardingWriteOriginOK(r) {
		auditLog("ONBOARDING_CROSS_ORIGIN_BLOCK", kernel.ClientIP(r), "origin="+r.Header.Get("Origin")+" path="+r.URL.Path)
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "跨源写入被拒绝（onboarding 只接受本机同源请求）"})
		return
	}
	if !onboardingOpen(r) {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "onboarding 已关闭或非本机请求"})
		return
	}
	onboardingMu.Lock()
	onboardingCompleted = true
	onboardingMu.Unlock()
	desktopMarkWelcomeDone()
	kernel.WriteJSON(w, map[string]interface{}{"ok": true})
}
func handleFallback(w http.ResponseWriter, r *http.Request) {
	kernel.WriteJSON(w, map[string]interface{}{
		"enabled":     true,
		"threshold":   3,
		"target":      "local",
		"autoRecover": true,
		"history":     []interface{}{},
	})
}
func handleWAFLogs(w http.ResponseWriter, r *http.Request) {
	wafLogMu.Lock()
	l := append([]string(nil), wafLogs...)
	wafLogMu.Unlock()
	if l == nil {
		l = []string{} // 空切片必须编码为 []，不能是 null；面板会原样渲染 JSON
	}
	kernel.WriteJSON(w, map[string]interface{}{"logs": l})
}
func handleLogs(w http.ResponseWriter, r *http.Request) {
	logMu.Lock()
	l := append([]string(nil), logs...)
	logMu.Unlock()
	if l == nil {
		l = []string{}
	}
	kernel.WriteJSON(w, map[string]interface{}{"logs": l})
}
func handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	// v3.0.4 [MT_AUDIT_ISOLATION]：审计按租户硬隔离——
	//   global_admin/global_auditor 可查全部（?tenant=x 定向跨租户查询，记 AUDIT_CROSS_TENANT_ACCESS）
	//   admin/auditor 仅本租户；team_lead 仅本租户本组；user/readonly 矩阵层已拒
	id, ok := identityFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	qTenant := r.URL.Query().Get("tenant")
	qGroup := r.URL.Query().Get("group")
	tenant, groups, cross := auditTenantScope(id, qTenant, qGroup)
	if cross {
		auditLogT("AUDIT_CROSS_TENANT_ACCESS", tenant, qGroup, id.Name,
			fmt.Sprintf("global 角色跨租户查询审计日志 tenant=%s group=%s", tenant, qGroup))
	}
	// 读取当日审计日志文件
	lines := []string{}
	if platform.LogFileDir() != "" {
		name := filepath.Join(platform.LogFileDir(), fmt.Sprintf("audit-%s.log", time.Now().Format("2006-01-02")))
		if data, err := os.ReadFile(name); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.TrimSpace(line) != "" {
					lines = append(lines, line)
				}
			}
			// 限制返回最近 500 条
			if len(lines) > 500 {
				lines = lines[len(lines)-500:]
			}
		}
	}
	// [MT_AUDIT_ISOLATION] 行级强制过滤：非本租户行绝不出网（旧行 TENANT 缺失按 system 处理）
	lines = filterAuditLines(lines, tenant, groups, id.Global)
	auditLogT("AUDIT_LOG_VIEW", id.Tenant, strings.Join(id.Groups, ","), id.Name,
		fmt.Sprintf("查看审计日志 %d 条（租户=%s）", len(lines), tenant))
	kernel.WriteJSON(w, map[string]interface{}{"logs": lines, "count": len(lines), "tenant": tenant})
}

// validateConfigValue v2.0.0 值域校验：安全与档位类配置拒绝非法值。
// handleConfig POST 与 set_config 内置工具共用，防止绕过（安全模块不可关的铁律在值层也封死）。
func validateConfigValue(path string, val interface{}) bool {
	s, _ := val.(string)
	switch path {
	case "security.mode":
		return s == "normal" || s == "strict"
	case "semanticGuard.degrade":
		_, ok := val.(bool)
		return ok
	case "audit.anchor.enabled":
		_, ok := val.(bool)
		return ok
	case "audit.anchor.url":
		s, ok := val.(string)
		if !ok || len(s) > 2048 || strings.ContainsAny(s, "\r\n\x00") {
			return false
		}
		if strings.TrimSpace(s) == "" {
			return true // 空 URL = 仅本地签名检查点
		}
		u, err := url.Parse(s)
		return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
	case "audit.anchor.intervalMinutes":
		f, ok := val.(float64)
		return ok && f >= 1 && f <= 1440 && f == float64(int(f))
	case "security.firewall.policy":
		return s == fwPolicyPassive || s == fwPolicyDynamicBan || s == fwPolicyOSLink
	case "security.firewall.banDuration":
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 || d > 24*time.Hour {
			return false
		}
	case "direct.transport":
		return s == "native" || s == "grpc-sidecar"
	case "search.engine":
		return s == "builtin" || s == "serper"
	// v5.5.59：权限档口径只接受枚举值，写错一律拒（不做"猜你想写什么"）
	case "permTier.l3":
		return s == "deny" || s == "confirm"
	case "permTier.mode":
		return s == "observe" || s == "auto" || s == "off"
	// v5.5.89：组网开关与身份标签。NodeID/AgentID/Endpoint 不允许换行，
	// 避免把发现包/能力卡当成日志注入通道；level 只接受 0-4。
	case "mesh.enabled", "mesh.autoDiscover", "mesh.requirePQ":
		_, ok := val.(bool)
		return ok
	case "mesh.nodeId", "mesh.agentId":
		if _, ok := val.(string); !ok {
			return false
		}
		v := val.(string)
		return len(v) <= 64 && !strings.ContainsAny(v, "\r\n")
	case "mesh.endpoint":
		if _, ok := val.(string); !ok {
			return false
		}
		v := val.(string)
		return len(v) <= 255 && !strings.ContainsAny(v, "\r\n")
	case "mesh.level":
		f, ok := val.(float64)
		return ok && f >= 0 && f <= 4 && f == float64(int(f))
	// v3.0.1 Tier 1：开关必须是布尔；TTL 数值域 0-86400（读取时 60-3600 clamp，0=默认 300）
	case "tier1.enabled":
		_, ok := val.(bool)
		return ok
	case "tier1.cacheTtlSeconds":
		f, ok := val.(float64)
		return ok && f >= 0 && f <= 86400
	case "gatewayPolicy.mode":
		s, ok := val.(string)
		return ok && validGatewayPolicyMode(strings.ToLower(s))
	case "gatewayPolicy.cacheMode":
		s, ok := val.(string)
		return ok && validGatewayCacheMode(strings.ToLower(s))
	case "gatewayPolicy.timeoutMs":
		f, ok := val.(float64)
		return ok && f >= 0 && f <= 280000 && f == float64(int(f))
	case "gatewayPolicy.maxRetries":
		f, ok := val.(float64)
		return ok && f >= 0 && f <= 4 && f == float64(int(f))
	case "gatewayPolicy.fallbackModel", "modelLibrary.query":
		s, ok := val.(string)
		return ok && len(s) <= 128 && !strings.ContainsAny(s, "\r\n")
	case "modelLibrary.autoUpdate":
		_, ok := val.(bool)
		return ok
	case "modelLibrary.updateHours":
		f, ok := val.(float64)
		return ok && f >= 1 && f <= 168 && f == float64(int(f))
	case "modelLibrary.maxModels":
		f, ok := val.(float64)
		return ok && f >= 20 && f <= 1000 && f == float64(int(f))
	}
	if strings.HasPrefix(path, "providers.") {
		switch {
		case strings.HasSuffix(path, ".apiKey"), strings.HasSuffix(path, ".baseUrl"):
			if _, ok := val.(string); !ok {
				return false
			}
			s := val.(string)
			// 密钥/地址长度上限，禁止换行注入；允许空串表示清除
			return len(s) <= 4096 && !strings.ContainsAny(s, "\r\n")
		case strings.HasSuffix(path, ".enabled"):
			_, ok := val.(bool)
			return ok
		}
	}
	return true
}
func handleConfig(w http.ResponseWriter, r *http.Request) {
	// POST：批量保存白名单配置（{ "security.mode": "strict", "search.engine": "serper" }）
	if r.Method == http.MethodPost {
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			// v4.7.4 小白化：错误走 i18n，中英文自动匹配
			i18nErrorJSON(w, r, http.StatusBadRequest, "err.invalidrequest")
			return
		}
		cfgMu.Lock()
		cfgJSON, _ := json.Marshal(cfg)
		var root map[string]interface{}
		json.Unmarshal(cfgJSON, &root)
		applied := 0
		// 拒绝项先暂存、解锁后再落审计——auditLog 内部会取 cfgMu 读锁，
		// 持写锁期间调用会自死锁并把写锁一起拖死（教训：锁区内禁止任何取读锁的调用）
		var rejected []string
		for path, val := range body {
			if !isConfigPathAllowed(path) {
				// v3.0.4 [ZT_CHANGE_AUDIT]：白名单外路径（含 tenants/users/security.apiKey/
				// 白名单类安全项）不允许经 API 修改——拒绝并审计，绝不静默跳过
				rejected = append(rejected, fmt.Sprintf("%s=… 不在 API 可修改白名单（零信任：租户/用户/密钥/白名单项仅 config.json 管理）", path))
				continue
			}
			// v2.0.0 值域校验（共享函数，与 set_config 工具同一条防线）
			if !validateConfigValue(path, val) {
				rejected = append(rejected, fmt.Sprintf("%s=%v 非法（值域校验拒绝）", path, val))
				continue
			}
			setJSONPath(root, path, val)
			applied++
		}
		data, _ := json.Marshal(root)
		err := json.Unmarshal(data, &cfg)
		cfgMu.Unlock()
		for _, rj := range rejected {
			auditLog("CONFIG_REJECTED", "-", rj)
		}
		if err != nil {
			// v4.7.4 小白化：错误走 i18n
			i18nErrorJSON(w, r, http.StatusBadRequest, "err.invalidconfig")
			return
		}
		if applied > 0 {
			// v5.8.2：V3Config 段（semanticGuard / audit / mesh / permTier 等）运行时读的是
			// v3cfg 快照；改完 cfg 必须从同一份 JSON 重建快照，否则配置接口返回 applied=1
			// 但热路径仍读到旧值（E2E 发现：切 semanticGuard.degrade 后安全总览不变）。
			loadV3Config(data)
			// 档位类配置变更后立即对齐（不等热重载轮询）；
			// 必须在 cfgMu.Unlock() 之后调用——reconcile 内部会再取读锁，持写锁时调用会自死锁
			saveConfig()
			reconcileModuleWorkers()
			firewallReconcile()
			logMsg(fmt.Sprintf("[CONFIG] 已保存 %d 项配置", applied))
		}
		uname, _, _ := userFromRequest(r)
		auditLog("CONFIG_CHANGE", uname, fmt.Sprintf("修改 %d 项配置", applied))
		kernel.WriteJSON(w, map[string]interface{}{"success": true, "applied": applied})
		return
	}
	cfgMu.RLock()
	eng := cfg.Search.Engine
	hasKey := cfg.Search.APIKey != ""
	cloudOpen := cfg.Cloud.OpenAI.Name
	cloudDeep := cfg.Cloud.DeepSeek.Name
	extServers := cfg.MCP.ExternalServers
	wafOn := cfg.Security.WAFEnabled
	mode := cfg.Security.Mode
	apiKeySet := cfg.Security.APIKey != ""
	auditOn := cfg.Security.AuditLogEnabled
	users := append([]User(nil), cfg.Users...)
	cfgMu.RUnlock()
	// 脱敏用户 Key
	for i := range users {
		users[i].APIKey = "***"
	}
	ctools := customToolList()
	for i := range ctools { // secretHeaders 脱敏
		for k := range ctools[i].SecretHeaders {
			ctools[i].SecretHeaders[k] = "***"
		}
	}
	kernel.WriteJSON(w, map[string]interface{}{
		"server": map[string]interface{}{
			"port":       port,
			"listenAddr": "127.0.0.1",
		},
		"modules":      moduleStatusSummary(),
		"firewall":     firewallStatusSnapshot(),
		"direct":       directConfigSummary(),
		"customTools":  ctools,
		"customAgents": customAgentList(),
		"localModels":  getLocalModelList(),
		"fallback": map[string]interface{}{
			"enable":      true,
			"maxRetries":  3,
			"autoRecover": true,
		},
		"security": map[string]interface{}{
			"wafEnabled":      wafOn,
			"mode":            mode,
			"apiKeySet":       apiKeySet,
			"auditLogEnabled": auditOn,
		},
		"search": map[string]interface{}{
			"engine": eng,
			"apiKey": hasKey,
		},
		"cloud": map[string]interface{}{
			"openai":   cloudOpen,
			"deepseek": cloudDeep,
		},
		"mcp": map[string]interface{}{
			"externalServers": extServers,
		},
		"users": users,
		"tools": toolNames(),
	})
}

// handleConfigRevert v4.6.2：回滚到上一份合法配置（admin only）
func handleConfigRevert(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	name, role, ok := userFromRequest(r)
	if !ok || role != "admin" {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "需要 admin 角色"})
		return
	}
	if err := revertConfig(); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	auditLog("CONFIG_REVERT", name, "配置已回滚至上一份合法快照")
	kernel.WriteJSON(w, map[string]string{"status": "reverted"})
}

// ===================== 搜索 / 占位 / 发现 =====================
func handleSearch(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var body map[string]string
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		// v4.7.4 小白化：错误走 i18n
		i18nErrorJSON(w, r, http.StatusBadRequest, "err.invalidrequest")
		return
	}
	query := body["query"]
	if query == "" {
		query = body["q"]
	}
	res, err := webSearch(query, 8)
	if err != nil {
		kernel.WriteJSON(w, map[string]interface{}{"query": query, "results": []interface{}{}, "message": err.Error()})
		return
	}
	kernel.WriteJSON(w, res)
}

// handleFeishu 为飞书 API 占位端点（保留给后续集成）
func handleFeishu(w http.ResponseWriter, r *http.Request) {
	kernel.WriteJSON(w, map[string]interface{}{
		"endpoint": r.URL.Path,
		"message":  "飞书 API 占位。请在 config.json 配置 App ID/Secret 后启用。",
	})
}
func handleDiscoveryScan(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	logMsg("[DISCOVERY] 扫描开始")
	kernel.WriteJSON(w, map[string]interface{}{"success": true, "message": "Scan started"})
}
func handleDiscoveryResults(w http.ResponseWriter, r *http.Request) {
	kernel.WriteJSON(w, discoverLocal())
}

// ===================== 统计面板 API（新增：v1.0.2 功能强化） =====================
// 按小时请求量统计：key 为 Unix 小时时间戳（time.Unix()/3600），供 /api/stats/history 查询
var (
	historyMu    sync.Mutex
	hourlyCounts = map[int64]int{}
)

// recordHourlyRequest 把当前小时的请求量 +1，并顺带清理 24 小时以前的旧桶（防 map 无限增长）
func recordHourlyRequest() {
	h := time.Now().Unix() / 3600
	historyMu.Lock()
	hourlyCounts[h]++
	for k := range hourlyCounts {
		if h-k >= 24 {
			delete(hourlyCounts, k)
		}
	}
	historyMu.Unlock()
}

// handleStats GET /api/stats —— 统计面板数据：
// 总请求数 / 成功率 / WAF 拦截数 / 平均响应时间 / 运行时长 / 当前模型 / 内存占用
func handleStats(w http.ResponseWriter, r *http.Request) {
	statsMu.Lock()
	total, succ := totalReq, successReq
	totalMs, samples := respTotalMs, respSamples
	statsMu.Unlock()
	wafLogMu.Lock()
	blocks := wafBlocks
	wafLogMu.Unlock()
	// 成功率：成功请求 / 总请求（百分比，保留两位小数；无请求时为 0）
	successRate := 0.0
	if total > 0 {
		successRate = float64(succ) / float64(total) * 100
	}
	// 平均响应时间：累计耗时 / 已计时请求数（毫秒）
	avgMs := 0.0
	if samples > 0 {
		avgMs = float64(totalMs) / float64(samples)
	}
	// 当前活跃模型：优先本地 GGUF 模型；未运行时回退展示自动发现的在线模型
	_, cur := modelState()
	activeModel := cur
	if activeModel == "" {
		for _, m := range getDiscoveredModels() {
			if m.Status == "online" {
				activeModel = m.ID
				break
			}
		}
	}
	// 进程内存占用（Go runtime 视角）
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	kernel.WriteJSON(w, map[string]interface{}{
		"totalRequests":   total,
		"successRate":     fmt.Sprintf("%.2f%%", successRate),
		"wafBlocks":       blocks,
		"avgResponseTime": fmt.Sprintf("%.2fms", avgMs),
		"uptime":          time.Since(startTime).Round(time.Second).String(),
		"uptimeSeconds":   int64(time.Since(startTime).Seconds()),
		"activeModel":     activeModel,
		"memoryUsage": map[string]interface{}{
			"heapAllocMB": fmt.Sprintf("%.2f", float64(m.HeapAlloc)/1024/1024),
			"sysMB":       fmt.Sprintf("%.2f", float64(m.Sys)/1024/1024),
			"numGC":       m.NumGC,
		},
	})
}

// handleStatsHistory GET /api/stats/history —— 最近 24 小时每小时的请求量
// 返回 24 个小时桶（从 23 小时前到当前小时），count 为该小时内的请求数
func handleStatsHistory(w http.ResponseWriter, r *http.Request) {
	curHour := time.Now().Unix() / 3600
	historyMu.Lock()
	history := make([]map[string]interface{}, 0, 24)
	for i := 23; i >= 0; i-- {
		h := curHour - int64(i)
		history = append(history, map[string]interface{}{
			"hour":  time.Unix(h*3600, 0).Format("2006-01-02 15:00"),
			"count": hourlyCounts[h],
		})
	}
	historyMu.Unlock()
	kernel.WriteJSON(w, map[string]interface{}{"history": history})
}

// handleHealth GET /health —— 健康检查端点（免鉴权，供监控/负载均衡探活）
func handleHealth(w http.ResponseWriter, r *http.Request) {
	// v4.35.0 health 增强：暴露运行时指标（整合历史可观测性 + 性能监控优点）
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	kernel.WriteJSON(w, map[string]interface{}{
		"status":        "ok",
		"version":       version,
		"uptime":        time.Since(startTime).Round(time.Second).String(),
		"first_run":     isFirstRun(), // v4.11.0 首次运行标记
		"goroutines":    runtime.NumGoroutine(),
		"cpus":          runtime.NumCPU(),
		"memory_mb":     float64(m.Alloc) / (1024 * 1024),
		"memory_sys_mb": float64(m.Sys) / (1024 * 1024),
		"gc_count":      m.NumGC,
	})
}
