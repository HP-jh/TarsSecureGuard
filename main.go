package main

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/kingdom"
	"github.com/HP-jh/TarsSecureGuard/pkg/data"
	"github.com/HP-jh/TarsSecureGuard/pkg/mcp"
	"github.com/HP-jh/TarsSecureGuard/pkg/mcp/community"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed frontend/*
var frontendFS embed.FS

// ===================== 常量 =====================
const (
	port          = 18889
	modelPort     = 18890
	lmStudioBase  = "http://127.0.0.1:1234"
	ollamaBase    = "http://127.0.0.1:11434"
	apiKeyDefault = "tars-gateway-key"
	// 安全边界常量
	maxBodyBytes          = 5 << 20  // 单个 API 请求体上限 5MB
	maxFetchBytes         = 2 << 20  // 网页抓取/搜索单次读取上限 2MB
	maxOpenAPIBytes       = 10 << 20 // OpenAPI 文档读取上限 10MB
	maxModelDownloadBytes = 64 << 30 // 模型下载大小上限 64GB
	rateLimitWindow       = 10 * time.Second
	rateLimitMax          = 120 // 每 IP 每窗口最大请求数
	wafLogLimit           = 500
	memoryLimit           = 1024
)

// 版本号（v2.1.0 起为 var：构建时经 -ldflags "-X main.version=..." 注入，源码内为默认值）
var version = "5.0.0"

// 运行时解析的应用路径（默认以 exe 所在目录为基准，见 resolvePaths）
var (
	modelDir   string
	llamaDir   string
	configPath string
)

// 授权读写根（文件工具安全边界，由 resolvePaths 依据配置与默认布局填充）
var allowedRoots []string

// ===================== 全局状态 =====================
var (
	mu           sync.Mutex
	logs         []string
	wafLogs      []string
	startTime    = time.Now()
	totalReq     int
	successReq   int
	failReq      int
	wafBlocks    int
	respTotalMs  int64 // 已处理请求的累计耗时（毫秒），用于计算平均响应时间
	respSamples  int64 // 已计时的请求次数
	modelProcess *os.Process
	modelRunning bool
	currentModel string // 当前加载的本地 GGUF 模型 id
	cfg          Config
	cfgMu        sync.RWMutex
	memory       = map[string]string{}
	memoryMu     sync.Mutex
	// 本地模型启动互斥（防止并发重复拉起 llama-server）
	starting bool
	// WAF 速率限制状态
	rlMu   sync.Mutex
	rlHits = map[string]*rlEntry{}
	// 可复用的 HTTP 客户端（避免每次请求新建连接）
	// v4.6.3 SSRF 统一防护：出站按「目标是否用户/模型可控」分两池——
	//   fetchClient / downloadClient：目标 URL 来自工具参数 / API 请求体，
	//     走 ssrfGuardedClient（连接时实际 IP 校验 + 禁自动重定向）；
	//   httpClientShort / httpClientLong：固定端点（127.0.0.1 运行时、云端
	//     provider baseURL 由运维配置决定），保留共享连接池，但 Transport
	//     接入 ssrfSafeDialContext(true,true)——仅放行回环+私网，链路本地/
	//     云元数据/组播/未指定仍拒绝。
	httpClientShort = &http.Client{Timeout: 30 * time.Second}
	httpClientLong  = &http.Client{Timeout: 300 * time.Second}
	fetchClient     = ssrfGuardedClient(30 * time.Second) // 网页抓取 / OpenAPI 文档 / 搜索源
	downloadClient  = ssrfGuardedClient(0)                // 模型下载专用：超时由请求 context 控制
	// v4.9.0 kingdom：动物分类学架构注册中心
	kingdomRegistry *kingdom.Registry
	// v4.16.0 MCP Marketplace
	mcpMarketplace *mcp.Marketplace
	// v4.17.0 Community Marketplace
	mcpCommunity *community.CommunityMarketplace
)

// ===================== HTTP 主入口 =====================
func main() {
	// v3.0.5：self-diagnostic 子命令（tsg doctor）——不启动网关，检查后退出
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "doctor":
			runDoctor(os.Args[2:])
			return
		case "update":
			runUpdate(os.Args[2:])
			return
		case "version", "-v", "--version":
			fmt.Println("TarsSecureGuard v" + version)
			return
		}
	}
	// v3.2.1：桌面客户端模式标记——由 Tauri 壳以 sidecar 方式拉起时传 --no-browser，抑制自动打开浏览器
	noBrowser = scanNoBrowserFlag(os.Args)
	// v4.6.0：客户端下载器主线——优先调起本地 Tauri 客户端（--launch-client）
	launchClient = scanLaunchClientFlag(os.Args)
	// v3.0.0 D 线：MCP stdio 模式（--mcp-stdio）—— 任何本地 agent 的安全带
	if mcpIsStdioFlag(os.Args[1:]) {
		initFileLogging()
		resolveConfigPath()
		loadConfig()
		exitOnConfigLoadErr()
		loadGuardState()
		ipRepLoad()
		rtLoad()
		sbLoadLMEval()
		runMCPStdio()
		return
	}
	// 日志文件持久化：初始化 logs/ 目录（失败不影响服务）
	initFileLogging()
	resolveConfigPath()
	loadConfig()
	exitOnConfigLoadErr()
	// v4.15.1 unified install path + persistent data
	resolveInstallDataRoots()
	// v4.9.0 kingdom：初始化动物分类学注册中心并迁移现有配置
	kingdomRegistry = kingdom.NewRegistry()
	_ = kingdomRegistry.MigrateFromV4(cfg.Modules, nil, nil, nil, nil, nil, nil)
	logMsg(fmt.Sprintf("[KINGDOM] Taxonomy loaded: %d taxons", len(kingdomRegistry.Taxonomy().Flatten())))
	// v4.16.0 MCP Marketplace
	mcpMarketplace = mcp.NewMarketplace(installRoot, dataRoot)
	if err := mcpMarketplace.ScanOnBoot(); err != nil {
		logMsg(fmt.Sprintf("[MCP] boot scan error: %v", err))
	} else {
		logMsg("[MCP] Marketplace initialized")
	}
	// v4.17.0 Community Marketplace
	mcpCommunity = community.NewCommunityMarketplace(dataRoot, installRoot)
	mcpCommunity.SetTrust(cfg.Community.TrustedKeys, cfg.Community.AllowUnsigned)
	logMsg("[MCP] Community Marketplace initialized")
	// v3.0.1 Tier 1：进程重启 = 缓存全量失效（HMAC 密钥仅存内存，重启后旧缓存必校验失败；
	// 启动即删除，把「正常重启」与「运行中篡改」区分开，后者才落 AUDIT_TIER1_CACHE_TAMPER）
	tier1StartupClear()
	// v3.0.0 A/B 线初始化：守护器状态恢复 + IP 信誉表加载 + 内存软上限
	loadGuardState()
	ipRepLoad()
	applyMemorySoftLimit(int(physicalMemoryGB() * 1024))
	// v3.0.0 C 线初始化：bandit 状态恢复 + lm-eval 离线评测导入（可选，相对参考）
	rtLoad()
	sbLoadLMEval()
	// v3.2.0 provider-registry：加载内置 provider 清单（go:embed 编译进二进制）。
	// 启动即校验：云端 provider 不足 20 个视为打包损坏，直接拒绝启动（fail-fast）。
	if err := loadProviderRegistry(); err != nil {
		log.Fatalf("provider registry load failed: %v", err)
	}
	// v3.2.0 连接池：共享 http.Transport（连接复用 + HTTP/2 + 复用率指标），
	// 替换 v3.0.5 的默认 Transport；初始化后 httpClientShort/Long 共用同一池。
	initPooledClients(cfg.V32Config.Pool.MaxIdleConnsPerHost)
	// eco 档：异步硬件评估，D 档设备自动套用省资源默认值
	go func() {
		if a := assessHardware(); a.Grade == "D" {
			enableEcoMode(fmt.Sprintf("硬件评估 D 档 (score=%d)", a.Scores.Total))
		}
	}()
	// v5.0：模块默认态显式初始化（此前依赖零散赋值，顺序一变就可能全关）
	if len(modStates) == 0 {
		initModuleDefaults()
	}
	initTools()
	registerV2Tools()   // v2.0.0 新增内置工具（硬件评估等）
	registerV322Tools() // v3.2.2 治理层工具（共享记忆/共享信息/上下文拓展）
	loadMemory()
	loadSharedMemory()  // v3.2.2 共享记忆恢复
	loadSharedInfo()    // v3.2.2 共享信息恢复
	firewallReconcile() // 防火墙策略档位（passive/dynamic-ban/os-link，默认 passive）
	quotaLoad()         // v3.0.4 [MT_QUOTA]：恢复上一次运行的日配额用量（data/quota-usage.json）
	// v3.9.0 初始化：知识库 + 动态防护 + 稳定性增强
	if err := initKnowledgeBase(filepath.Join(filepath.Dir(configPath), "knowledge")); err != nil {
		logMsg(fmt.Sprintf("知识库初始化失败: %v", err))
	}
	initAgentShell() // v7 智能体受限 shell：KB 与版本注入（platform 能力按需注入）
	initDynadef(DynadefConfig{
		Enabled: true,
		ShadowRules: []ShadowRule{
			{ID: "shadow-sqli", Name: "影子-SQL注入探测", Pattern: "UNION SELECT", Enabled: true},
			{ID: "shadow-xss", Name: "影子-XSS探测", Pattern: "<script", Enabled: true},
		},
		HoneyTokens:    HoneyTokenCfg{Enabled: true, HTMLComment: "ht", CSSHidden: "ht-hidden", CookieName: "__ht_session"},
		DecodePerturb:  DecodePerturbCfg{Enabled: true, MaxRounds: 3, Techniques: []string{"url", "base64", "html"}, TriggerScore: 0.5},
		HoneypotRoutes: []string{"/admin.php", "/wp-login.php", "/.env", "/config.json"},
		HoneypotDelay:  2 * time.Second,
	})
	initStability()
	syslogInit()
	initSelfProtect()
	initAVCompat()
	syslogWrapStartup()
	logMsg(fmt.Sprintf("TarsSecureGuard v%s starting...", version))
	// v4.35.0 启动自检日志：输出运行时环境摘要（整合历史可观测性优点）
	logMsg(fmt.Sprintf("  platform: %s/%s | go: %s | pid: %d | cpus: %d",
		runtime.GOOS, runtime.GOARCH, runtime.Version(), os.Getpid(), runtime.NumCPU()))
	// v2.0.0 模块化路由：路由启动时注册一次，经 moduleRoute 包装——
	// 模块关闭时该路由返回 503 + 开启提示（2 秒热重载生效），无需重启服务。
	// security-core 的中间件链（WAF/鉴权/RBAC/审计）硬编码在 gatewayMiddleware，不在此列。
	mux := http.NewServeMux()
	// v5.0 接线：安全响应头中间件（原 secheaders.go 写完未挂，等于所有响应裸奔）。
	// 放在 obsMiddleware 内、gatewayMiddleware 外：鉴权失败的 401/403 也会带上安全头。
	initSecurityHeaders(nil)
	// v4.3.1-refactor：路由注册拆分至 routes.go，按业务域分组（frontend/onboarding/
	// chat/localModels/security/adminOps/tenant/kb/interop/update/market/tools/
	// observability/governance/i18n/oauth/client）。行为与逐条注册完全等价。
	registerRoutes(mux)
	// v3.0.5 观测层包裹在最外层：生成/透传 trace_id（X-Trace-Id）+ 请求级指标采集，
	// 纯观测不改 gatewayMiddleware 判定逻辑。
	server := &http.Server{
		Addr:    fmt.Sprintf("127.0.0.1:%d", port),
		Handler: obsMiddleware(securityHeadersMiddleware(gatewayMiddleware(mux))),
		// v4.7.2：ReadHeaderTimeout 限制 header 读取时间（防 Slowloris 慢连接
		// 拖死 listener；与 ReadTimeout/WriteTimeout 配合形成三层超时）
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      600 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	// v4.3.1 接线：零信任 mTLS——仅当 config.mtls.enabled 显式为 true 且
	// server cert/key 已存在时启用 TLS 监听；否则保持回环 HTTP（默认部署不变）
	if cfg.MTLS.Enabled && mtlsFilesPresent(cfg.MTLS) {
		if mgr, err := NewMTLSManager(cfg.MTLS); err == nil {
			server.TLSConfig = mgr.ServerTLS()
			// v5.0 接线：出站客户端证书此前定义了但没接——mTLS 只做半边等于没做
			if ct := mgr.ClientTLS(); ct != nil {
				if sharedTransport == nil {
					initPooledClients(0)
				}
				sharedTransport.TLSClientConfig = ct
			}
			logMsg("[mtls] mTLS 已启用（证书材料齐备），监听切换为 TLS")
			auditLog("MTLS_ENABLED", "system", "mTLS 监听已启用")
		} else {
			logMsg(fmt.Sprintf("[mtls] 初始化失败，保持 HTTP: %v", err))
			auditLog("MTLS_INIT_FAIL", "system", err.Error())
		}
	}
	registerServer(server) // v3.0.0 A 线：L3 drain 时关闭 listener 用
	// 优雅退出：SIGINT/SIGTERM 先停 worker 再排空在途请求，最后刷审计
	installGracefulShutdown(server)
	logMsg(fmt.Sprintf("Listening on http://127.0.0.1:%d", port))
	// v2.0.0 模块后台工作者：随模块开关启停（context 取消即停，热重载切换无泄漏）
	moduleWorkerFns["autoStartModel"] = func(ctx context.Context) {
		select {
		case <-time.After(2 * time.Second):
			startLocalModel("qwen2.5-3b")
		case <-ctx.Done():
			return
		}
	}
	moduleWorkerFns["autoDiscovery"] = func(ctx context.Context) {
		select {
		case <-time.After(5 * time.Second):
			refreshDiscoveredModels()
		case <-ctx.Done():
			return
		}
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				refreshDiscoveredModels()
			case <-ctx.Done():
				return
			}
		}
	}
	// v3.0.0 A/B 线：资源守护器 worker（5 秒采样；同时驱动 IP 信誉 tick 与持久化）
	moduleWorkerFns["resourceGuardian"] = resourceGuardianWorker
	// v3.0.1：sidecarHub 宿主 worker（modules.d 扫描 + 模块监管 + 优雅停机）
	moduleWorkerFns["sidecarHub"] = sidecarHubWorker
	// v3.2.0：provider 健康探测 worker（熔断打开时加密探测，半开恢复判定）
	moduleWorkerFns["cloudModels"] = func(ctx context.Context) {
		providerHealthWorker(ctx.Done())
	}
	reconcileModuleWorkers()
	// v4.15.0: auto-update startup check (non-blocking) + 24h daemon
	startAutoUpdateCheck()
	startUpdateDaemon()
	// 配置热重载（新增）：轮询监听 config.json 变化，变化时自动重载
	go watchConfig()
	// v4.6.0：智能打开——优先本地客户端 → 回退浏览器（--no-browser 桌面客户端模式下仍抑制）
	if !noBrowser && !isDesktopClientMode() {
		go func() {
			time.Sleep(1 * time.Second)
			openBrowserOrClient(fmt.Sprintf("http://127.0.0.1:%d", port))
		}()
	}
	log.Printf("TarsSecureGuard v%s running at http://127.0.0.1:%d", version, port)
	// v4.3.1：TLSConfig 已配置时走 TLS 监听（证书由 mTLS 管理器提供）
	if server.TLSConfig != nil {
		if err := server.ListenAndServeTLS("", ""); err != nil {
			log.Fatalf("Server failed: %v", err)
		}
		return
	}
	if err := server.ListenAndServe(); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}

// ===================== 中间件：WAF / 鉴权 / CORS / 统计 =====================
// v4.11.0：判定是否首次运行（config.json 不存在，或 cloud providers 全部未填 key）
func isFirstRun() bool {
	if _, err := os.Stat(configPath); err != nil {
		return true
	}
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	// 首次启动 = 网关管理密钥仍是空/占位，且云端 provider 尚未配置。
	// 只看 provider key 会漏掉“只配了管理密钥、没配模型”的半初始化状态，
	// 导致 onboarding 写接口在重启后再次开放。
	adminKeyMissing := cfg.Security.APIKey == "" ||
		cfg.Security.APIKey == apiKeyDefault ||
		cfg.Security.APIKey == "CHANGE-ME-GENERATE-UUID"
	noCloudKey := cfg.Cloud.OpenAI.APIKey == "" && cfg.Cloud.DeepSeek.APIKey == ""
	return adminKeyMissing && noCloudKey
}

func gatewayMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// v5.1 稳定性：慢请求采样。以前 slowSampler 初始化了但没人 Observe，
		// 单请求超过 500ms 不会留下任何审计线索。
		reqStart := time.Now()
		defer func() {
			if slowSampler != nil {
				// 查询串里可能有 ?key= / ?code= / ?token=，绝不原样进观测存储。
				slowSampler.Observe("http:"+r.URL.Path, reqStart, r.Method+" "+redactedQuery(r.URL.RawQuery))
			}
		}()
		// v3.0.0 E 线：panic recovery 全覆盖（handler panic 不再拖垮进程）
		defer func() {
			if p := recover(); p != nil {
				logMsg(fmt.Sprintf("[PANIC] %s %s: %v", r.Method, r.URL.Path, p))
				auditLog("PANIC_RECOVERED", "system", fmt.Sprintf("%s %s: %v", r.Method, r.URL.Path, p))
				kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "internal error（已恢复并审计）"})
			}
		}()
		// v3.9.0 动态防护：蜜罐路由优先拦截
		if dyna != nil && dyna.cfg.Enabled && dyna.isHoneypotPath(r.URL.Path) {
			dyna.handleHoneypot(w, r)
			return
		}
		// v3.9.0 影子规则流水线（只记录不阻断）
		if dyna != nil && dyna.cfg.Enabled {
			hits := dyna.runShadowPipeline(r)
			for _, h := range hits {
				auditLog("SHADOW_HIT", h.ClientIP, fmt.Sprintf("%s:%s", h.RuleID, h.Path))
			}
		}
		// v7 蜜令牌检测（接线补全）：请求携带了页面埋下的蜜令牌 → 爬虫回传，
		// 拦截并联动 IP 信誉（checkHoneyToken 内部已审计 DYNADEF_HONEY_TOKEN）
		if dyna != nil && dyna.checkHoneyToken(r) {
			ip := kernel.ClientIP(r)
			ipRepPenalty(ip, 40, "honey-token", r.URL.Path)
			sseEmitIntercept("block", "蜜令牌拦截", "请求携带蜜令牌（爬虫回传特征）", ip, r.URL.Path)
			blockRequest(w, r, "honey token triggered（蜜令牌：爬虫回传特征）")
			return
		}
		// 请求量按小时统计（新增）：供 /api/stats/history 查询
		recordHourlyRequest()
		setSecurityHeaders(w, r)
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		}
		// 0) dynamic-ban / os-link 档位：处于封禁期的 IP 直接拒绝
		if isBanned(kernel.ClientIP(r)) {
			sseEmitIntercept("block", "IP封禁拦截", "IP处于动态封禁期（security.firewall.policy）", kernel.ClientIP(r), r.URL.Path)
			blockRequest(w, r, "IP 处于动态封禁期（security.firewall.policy）")
			return
		}
		// 1) WAF 检测（含速率限制与请求体扫描；security-core 永远启用，无开关）
		// v3.0.0 B 线：WAF 命中联动 IP 信誉扣分（-30，锦衣卫裁定 6）
		if reason := wafCheck(r); reason != "" {
			ip := kernel.ClientIP(r)
			ipRepPenalty(ip, 30, "waf", reason)
			markIPBanned(ip)
			firewallBanIP(ip) // 按防火墙档位施加封禁副作用（passive 档为 no-op）
			syslogWrapWAF(ip, reason)
			sseEmitIntercept("block", "WAF拦截", reason, ip, r.URL.Path)
			blockRequest(w, r, reason)
			return
		}
		// 2) 跨域预检：仅放行受信任同源
		if r.Method == http.MethodOptions {
			if o := r.Header.Get("Origin"); o != "" && !isTrustedOrigin(o) {
				kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// 3) 入站鉴权（静态前端页面放行，API 一律校验）
		if isPublicRoute(r.URL.Path) {
			mu.Lock()
			totalReq++
			mu.Unlock()
			recordResponseTime(time.Now(), func() { next.ServeHTTP(w, r) })
			return
		}
		id, ok := identityFromRequest(r)
		if !ok {
			obsStage(r.Context(), "auth", "401 未授权")
			mu.Lock()
			failReq++
			mu.Unlock()
			w.Header().Set("WWW-Authenticate", `Bearer realm="TarsSecureGuard"`)
			// v4.7.4 小白化：401 走 i18n + hint 字段，告诉用户怎么填密钥
			i18nErrorJSONWithHint(w, r, http.StatusUnauthorized, "err.unauthorized", "err.unauthorized.hint")
			return
		}
		// v3.0.4 RBAC 矩阵（[RBAC_MATRIX]：角色×端点类逐格判定，替换 v3.0.0 的
		// isAdminRoute+readonly 两段式判定；写方法二次判定在 rbacCheck 内）
		// v5.0：统一策略入口（policy.Decide）——rbac 仍由原矩阵判定，但结论统一成
		// Decision{layer, code, reason}，审计多一行 POLICY_DECIDE，便于按 code 聚合。
		dec := policyDecideHTTP(id, r.Method, r.URL.Path)
		if !dec.Allowed() {
			obsStage(r.Context(), "rbac", dec.Reason)
			auditLogT("ACCESS_DENIED", id.Tenant, "", id.Name, r.URL.Path+" "+dec.Reason+obsTraceSuffix(r))
			auditPolicyDecision(id, "http", r.Method+" "+r.URL.Path, dec)
			kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "权限不足: " + dec.Reason})
			return
		}
		// v3.0.4 [MT_QUOTA] chat 类请求前置配额检查（租户/用户/组三层日配额）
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
		if !rateLimitMiddleware(w, r, name, id.Tenant) {
			return
		}
		mu.Lock()
		totalReq++
		mu.Unlock()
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
	mu.Lock()
	respTotalMs += time.Since(start).Milliseconds()
	respSamples++
	mu.Unlock()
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

func isPublicRoute(p string) bool {
	// /health 为健康检查端点（新增），与前端页面一样免鉴权
	// v3.2.2：OAuth 登录回调为浏览器跳转入口，登录前必然没有凭据——
	// 免鉴权但不过 WAF 之外的任何豁免（state 一次性 + PKCE 防 CSRF/劫持）
	if p == "/oauth/login" || p == "/oauth/callback" {
		return true
	}
	// v4.27.0 首次启动引导 API 免鉴权（新用户还没有密钥）
	if strings.HasPrefix(p, "/api/onboarding/") {
		return true
	}
	if p == "/i18n.js" {
		return true
	}
	// i18n 只读资源：翻译包/语言列表/更新通知，不含租户或密钥。
	if p == "/api/i18n/bundle" || p == "/api/i18n/languages" || p == "/api/i18n/stream" {
		return true
	}
	// /ws/events 不是公共路由：它推送拦截事件、IP、路由，必须鉴权。
	return p == "/" || p == "/index.html" || p == "/admin" || p == "/health"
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
	cfgMu.Lock()
	if !cfg.Security.CSP.Enabled && cfg.Security.CSP.CustomPolicy == "" && cfg.Security.CSP.ReportURI == "" {
		cfg.Security.CSP.Enabled = true
	}
	cfgMu.Unlock()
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
func gatewayAPIKey() string {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if cfg.Security.APIKey == "" {
		return apiKeyDefault
	}
	return cfg.Security.APIKey
}

type rlEntry struct {
	count    int
	winStart time.Time
}

// rateLimitWindowDynamic / rateLimitMaxDynamic 从配置读取全局滑窗参数（热重载生效）
func rateLimitWindowDynamic() time.Duration {
	cfgMu.RLock()
	sec := cfg.V3Config.RateLimit.WindowSec
	cfgMu.RUnlock()
	if sec <= 0 {
		return 10 * time.Second
	}
	return time.Duration(sec) * time.Second
}
func rateLimitMaxDynamic() int {
	cfgMu.RLock()
	m := cfg.V3Config.RateLimit.MaxReq
	cfgMu.RUnlock()
	if m <= 0 {
		return 120
	}
	return m
}
func allowRequest(ip string) bool {
	now := time.Now()
	win := rateLimitWindowDynamic()
	maxReq := rateLimitMaxDynamic()
	rlMu.Lock()
	defer rlMu.Unlock()
	e, ok := rlHits[ip]
	if !ok || now.Sub(e.winStart) >= win {
		rlHits[ip] = &rlEntry{count: 1, winStart: now}
		return true
	}
	e.count++
	if e.count > maxReq {
		return false
	}
	// 定期清理过期条目，防止 map 无限增长
	if len(rlHits) > 1024 {
		for k, v := range rlHits {
			if now.Sub(v.winStart) >= win {
				delete(rlHits, k)
			}
		}
	}
	return true
}

// ===================== 通用工具 =====================
// modelState 返回本地模型运行状态与当前模型 id（并发安全快照）
func modelState() (bool, string) {
	mu.Lock()
	defer mu.Unlock()
	return modelRunning, currentModel
}

// sanitizedConfig 返回脱敏后的配置（所有 API Key 一律 ***）
//
// R3 改造：旧实现逐字段硬编码（openai/deepseek/search/security/users 五处），
// 每加一个 provider / OAuth 账户 / MCP env 引用就漏一处。现在统一走
// secretmask.go 的结构层脱敏（按键名模式递归覆盖整棵树），再叠一层值层清洗
// （真实密钥值出现即打码），schema 演进不再需要改这里。
func sanitizedConfig() map[string]interface{} {
	b, _ := json.Marshal(cfg)
	var m map[string]interface{}
	json.Unmarshal(b, &m)
	if masked, ok := maskSecretsInTree(m).(map[string]interface{}); ok {
		m = masked
	}
	if cl, ok := m["cloud"].(map[string]interface{}); ok {
		for _, k := range []string{"openai", "deepseek"} {
			if c, ok := cl[k].(map[string]interface{}); ok && c["apiKey"] != "" {
				c["apiKey"] = "***"
			}
		}
	}
	if s, ok := m["search"].(map[string]interface{}); ok && s["apiKey"] != "" {
		s["apiKey"] = "***"
	}
	if sec, ok := m["security"].(map[string]interface{}); ok && sec["apiKey"] != "" {
		sec["apiKey"] = "***"
	}
	// 多用户 Key 脱敏
	if users, ok := m["users"].([]interface{}); ok {
		for _, u := range users {
			if us, ok := u.(map[string]interface{}); ok && us["apiKey"] != "" {
				us["apiKey"] = "***"
			}
		}
	}
	// 值层兜底：即使字段名不在模式内，真实密钥值也不得出现在响应里
	if sb, err := json.Marshal(m); err == nil {
		if scrubbed := scrubSecretValues(string(sb)); scrubbed != string(sb) {
			var m2 map[string]interface{}
			if json.Unmarshal([]byte(scrubbed), &m2) == nil {
				m = m2
			}
		}
	}
	return m
}

// configPathAllowSet 允许通过 API 修改的配置白名单（防止结构破坏与任意配置注入）。
// v2.0.0：security.wafEnabled 已移除（安全模块不可关闭）；security.mode 保留
// normal/strict 切换（POST 值校验拒绝 off，见 handleConfig）。
var configPathAllowSet = map[string]bool{
	"cloud.openai.apiKey": true, "cloud.openai.baseUrl": true, "cloud.openai.name": true,
	"cloud.deepseek.apiKey": true, "cloud.deepseek.baseUrl": true, "cloud.deepseek.name": true,
	"search.apiKey": true, "search.engine": true,
	"security.mode": true, "security.auditLogEnabled": true,
	"security.firewall.policy": true, "security.firewall.banDuration": true,
	"direct.transport": true, "direct.grpcSidecar.address": true,
	// v3.0.1：Tier 1 开关与缓存 TTL（[TIER1_TOGGLE]；关闭仅降级硬件评估精度）
	"tier1.enabled": true, "tier1.cacheTtlSeconds": true,
}

func isConfigPathAllowed(path string) bool {
	if configPathAllowSet[path] {
		return true
	}
	// v5.1：模型供应商密钥/地址/启停允许从内置前端写入。
	// 只放行 providers.<id>.{apiKey,baseUrl,enabled}，不允许任意深路径注入。
	parts := strings.Split(path, ".")
	if len(parts) != 3 || parts[0] != "providers" {
		return false
	}
	id := parts[1]
	if id == "" || len(id) > 40 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' && r != '_' {
			return false
		}
	}
	switch parts[2] {
	case "apiKey", "baseUrl", "enabled":
		return true
	}
	return false
}

// ===================== RBAC 与审计日志 =====================
// userFromRequest 从请求中提取用户身份（多用户模式优先，否则回退单管理员）
func userFromRequest(r *http.Request) (name string, role string, ok bool) {
	key := extractAPIKey(r)
	if key == "" {
		return "", "", false
	}
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	// 多用户模式
	for _, u := range cfg.Users {
		if u.Enabled && subtle.ConstantTimeCompare([]byte(key), []byte(u.APIKey)) == 1 {
			return u.Name, u.Role, true
		}
	}
	// 回退单管理员模式
	want := gatewayAPIKey()
	if want != "" && subtle.ConstantTimeCompare([]byte(key), []byte(want)) == 1 {
		return "admin", "admin", true
	}
	return "", "", false
}

// extractAPIKey 从请求头提取 API Key（与 validKey 逻辑一致，但返回 key 本身）
func extractAPIKey(r *http.Request) string {
	key := r.Header.Get("X-API-Key")
	if key == "" {
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			key = strings.TrimPrefix(h, "Bearer ")
		}
	}
	return key
}

// requireRole 中间件：拒绝无所需角色的请求
func requireRole(next http.HandlerFunc, roles ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name, role, ok := userFromRequest(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="TarsSecureGuard"`)
			// v4.7.4 小白化：401 走 i18n + hint 字段，告诉用户怎么填密钥
			i18nErrorJSONWithHint(w, r, http.StatusUnauthorized, "err.unauthorized", "err.unauthorized.hint")
			return
		}
		for _, allowed := range roles {
			if role == allowed {
				next(w, r)
				return
			}
		}
		auditLog("ACCESS_DENIED", name, fmt.Sprintf("路径 %s 需要角色 %v，当前 %s", r.URL.Path, roles, role))
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "权限不足: 需要 " + strings.Join(roles, "/")})
	}
}

// auditLog 写入审计日志：audit-YYYY-MM-DD.log + 内存日志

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

// v3.2.1：桌面客户端模式标记——true 时不自动打开浏览器（Tauri 壳以 sidecar 拉起网关并传 --no-browser）
var noBrowser = false

// scanNoBrowserFlag 扫描参数中的 --no-browser / -no-browser 标记（布尔开关，无值）

// requireMethod 统一的方法校验：放行返回 true，否则写 405 JSON 并返回 false。
func scanNoBrowserFlag(args []string) bool {
	for _, a := range args {
		if a == "--no-browser" || a == "-no-browser" {
			return true
		}
	}
	return false
}
func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	cmd.Start()
}

// sensitiveGatewayFiles v4.6.3（锦衣卫红线）：网关自身安全资产 denylist。
// tars_file_read/write、OpenAPI 本地文档等模型可控路径即使落在 allowedRoots
// 内也不得触及这些文件——否则「写 config.json → watchConfig 2s 热重载」即构成
// 提权/RCE 链路（可打开 defaultKeyAllowed、注入 customTools 端点、关 WAF），
// 读取则泄露 gateway-key.txt 中的轮换密钥。判定基于 Clean 后的绝对路径尾段。
var sensitiveGatewayFiles = []string{"config.json", "gateway-key.txt"}

func isSensitiveGatewayPath(abs string) bool {
	// 统一处理 Windows 路径分隔符（测试用例含 C:\Tars\gateway-key.txt）
	normalized := strings.ReplaceAll(abs, "\\", "/")
	lower := strings.ToLower(filepath.Clean(normalized))
	base := filepath.Base(lower)
	for _, name := range sensitiveGatewayFiles {
		if base == name {
			return true
		}
	}
	// logs/ 目录整体保护（审计日志完整性：防篡改/伪造审计记录）
	d := filepath.Dir(lower)
	if filepath.Base(d) == "logs" {
		return true
	}
	return false
}
func isPathAllowed(path string, write bool) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	// 先解析符号链接/ junction 再比对根目录：纯 filepath.Abs 是词法路径，
	// 允许根里一个 link -> /etc 就能把 isPathAllowed("/root/link/passwd") 骗过。
	// 对尚不存在的写目标，解析最近的已存在父目录，再把剩余文件名拼回去。
	abs = canonicalPath(abs)
	// v4.6.3：先过 denylist——模型可控文件工具禁止读写网关安全资产
	if isSensitiveGatewayPath(abs) {
		auditLog("POLICY_VIOLATION", "system(path-guard)",
			fmt.Sprintf("拒绝访问敏感路径 %s (write=%v) [FILE_GUARD]", abs, write))
		return false
	}
	lower := strings.ToLower(abs)
	for _, root := range allowedRoots {
		r, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		r = canonicalPath(r)
		rl := strings.ToLower(r)
		// 边界安全：必须是「等于根目录」或「根目录 + 路径分隔符」开头，
		// 避免 D:\TarsSecureGuard 误匹配 D:\TarsSecureGuardEvil
		if abs == r || strings.HasPrefix(lower, rl+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// canonicalPath 解析路径中已存在部分的符号链接，返回真实路径。
// 不存在的尾部（新建文件/目录）保持原样拼回，避免写目标尚未创建时直接失败。
func canonicalPath(abs string) string {
	cur := abs
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			if len(tail) == 0 {
				return resolved
			}
			parts := append([]string{resolved}, tail...)
			return filepath.Join(parts...)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
	}
}

// handleKingdomStatus v4.9.0：返回动物分类学架构状态
func handleKingdomStatus(w http.ResponseWriter, r *http.Request) {
	if kingdomRegistry == nil {
		kernel.WriteJSON(w, map[string]interface{}{"error": "kingdom not initialized"})
		return
	}
	kernel.WriteJSON(w, map[string]interface{}{
		"taxonomy": kingdomRegistry.Taxonomy().ToJSON(),
		"legacy":   kingdomRegistry.ToLegacyModules(),
		"version":  version,
	})
}

// resolveInstallDataRoots sets installRoot and dataRoot from config or defaults.
// v4.15.1
func resolveInstallDataRoots() {
	installRoot = cfg.InstallRoot
	if installRoot == "" {
		installRoot = os.Getenv("TARS_INSTALL_ROOT")
	}
	if installRoot == "" {
		home, _ := os.UserHomeDir()
		installRoot = filepath.Join(home, ".tars", "install")
	}
	dataRoot = cfg.DataRoot
	if dataRoot == "" {
		dataRoot = os.Getenv("TARS_DATA_ROOT")
	}
	if dataRoot == "" {
		home, _ := os.UserHomeDir()
		dataRoot = filepath.Join(home, ".tars", "data")
	}
	// Ensure data dirs exist and migrate
	dm := data.New(dataRoot)
	_ = dm.EnsureAll()
	_ = dm.Migrate()
	// Ensure install root exists
	_ = os.MkdirAll(installRoot, 0755)
}
