package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/platform"
	"github.com/HP-jh/TarsSecureGuard/kingdom"
	"github.com/HP-jh/TarsSecureGuard/pkg/mcp"
	"github.com/HP-jh/TarsSecureGuard/pkg/mcp/community"
)

func runGateway() {
	// 日志文件持久化：初始化 logs/ 目录（失败不影响服务）
	initFileLogging()
	resolveConfigPath()
	loadConfig()
	exitOnConfigLoadErr()
	// v4.15.1 unified install path + persistent data
	resolveInstallDataRoots()
	// v5.8.0 双击即用：首次启动自动生成高强度管理密钥 + 默认本地管理员身份（已有密钥/用户不覆盖）
	ensureLocalIdentity()
	// v5.8.0 单实例：再次双击时唤醒已有实例的页面并退出，不再端口冲突
	if running, wakeURL := desktopClaimInstance(); running {
		if wakeURL != "" && !noBrowser {
			if !openDesktopSurface(wakeURL) {
				platform.OpenBrowser(wakeURL)
			}
		}
		logMsg("[desktop] 已有实例在运行，已唤醒已有窗口")
		return
	}
	defer desktopReleaseInstance()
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
	mcpCommunity.SetTrustPQ(cfg.Community.TrustedKeys, cfg.Community.TrustedPQKeys, cfg.Community.AllowUnsigned, cfg.Community.RequirePQ)
	logMsg("[MCP] Community Marketplace initialized")
	// v3.0.1 Tier 1：进程重启 = 缓存全量失效（HMAC 密钥仅存内存，重启后旧缓存必校验失败；
	// 启动即删除，把「正常重启」与「运行中篡改」区分开，后者才落 AUDIT_TIER1_CACHE_TAMPER）
	tier1StartupClear()
	// v3.0.0 A/B 线初始化：守护器状态恢复 + IP 信誉表加载 + 内存软上限
	loadGuardState()
	ipRepLoad()
	applyMemorySoftLimit(int(platform.PhysicalMemoryGB() * 1024))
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
	startRateLimitCleanup()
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
	// v5.5.83：防护五层启动打点（一行日志 + critical 缺口落审计；只读，不阻塞）
	initDefenseLadder()
	initAVCompat()
	syslogWrapStartup()
	logMsg(fmt.Sprintf("TarsSecureGuard v%s starting...", version))
	// v4.35.0 启动自检日志：输出运行时环境摘要（整合历史可观测性优点）
	logMsg(fmt.Sprintf("  platform: %s/%s | go: %s | pid: %d | cpus: %d",
		runtime.GOOS, runtime.GOARCH, runtime.Version(), os.Getpid(), runtime.NumCPU()))
	server := buildHTTPServer()
	configureServerMTLS(server)
	registerServer(server) // v3.0.0 A 线：L3 drain 时关闭 listener 用
	// 优雅退出：SIGINT/SIGTERM 先停 worker 再排空在途请求，最后刷审计
	installGracefulShutdown(server)
	logMsg(fmt.Sprintf("Listening on http://127.0.0.1:%d", port))
	// v5.8.1：可选审计外部锚定 worker（默认关闭；只读配置，不改本地审计链）
	go externalAnchorWorker()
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
	// v5.5.89：多设备自动发现 worker（mesh.enabled 时才监听 UDP 18891）
	moduleWorkerFns["mesh"] = meshDiscoveryWorker
	// v3.0.1：sidecarHub 宿主 worker（modules.d 扫描 + 模块监管 + 优雅停机）
	moduleWorkerFns["sidecarHub"] = sidecarHubWorker
	// v3.2.0：provider 健康探测 worker（熔断打开时加密探测，半开恢复判定）
	moduleWorkerFns["cloudModels"] = func(ctx context.Context) {
		providerHealthWorker(ctx.Done())
	}
	moduleWorkerFns["modelLibrary"] = modelLibraryWorker
	// v5.5.98：画布定时执行器（10 秒 tick；同一画布不重入）
	moduleWorkerFns["keypointOrchestration"] = canvasScheduleWorker
	// v5.5.98：模型库缓存读取在 worker 首次启动时同步完成，并在到期时自动检查更新
	modelLibraryInit()
	reconcileModuleWorkers()
	// v4.15.0: auto-update startup check (non-blocking) + 24h daemon
	startAutoUpdateCheck()
	startUpdateDaemon()
	// 配置热重载（新增）：轮询监听 config.json 变化，变化时自动重载
	go watchConfig()
	// v5.8.0 双击即用：桌面模式等端口就绪后打开默认浏览器，并带一次性令牌自动登录
	if desktopModeRequested() {
		go desktopWaitAndOpen()
	} else if !noBrowser && !isDesktopClientMode() {
		// v4.6.0：智能打开——优先本地客户端 → 回退浏览器（--no-browser 桌面客户端模式下仍抑制）
		go func() {
			time.Sleep(1 * time.Second)
			openBrowserOrClient(fmt.Sprintf("http://127.0.0.1:%d", port))
		}()
	}
	serveHTTPServer(server)
}
