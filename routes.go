package main

// routes.go v4.3.1-refactor：路由注册从 main() 中拆出，按业务域分组。
// 每个注册函数只做一件事；Go ServeMux 按「最具体模式优先」匹配，
// 分组顺序不影响行为（与拆分前逐条注册完全等价）。

import (
	"net/http"

	"github.com/HP-jh/TarsSecureGuard/pkg/interop"
	"github.com/HP-jh/TarsSecureGuard/pkg/obsidian"
	"github.com/HP-jh/TarsSecureGuard/pkg/voicecorrection"
)

// registerRoutes 把全部业务路由挂到 mux。安全核心链（WAF/鉴权/RBAC/审计）
// 不在此处——它硬编码在 gatewayMiddleware 中，对所有路由统一生效。
func registerRoutes(mux *http.ServeMux) {
	registerFrontendRoutes(mux)
	registerMeshRoutes(mux)
	registerOnboardingRoutes(mux)
	registerChatRoutes(mux)
	registerLocalModelRoutes(mux)
	registerSecurityRoutes(mux)
	registerAdminOpsRoutes(mux)
	registerTenantRoutes(mux)
	registerKnowledgeRoutes(mux)
	registerInteropRoutes(mux)
	registerUpdateRoutes(mux)
	registerMarketRoutes(mux)
	registerToolAgentRoutes(mux)
	registerObservabilityRoutes(mux)
	registerGovernanceRoutes(mux)
	registerI18nRoutes(mux)
	registerOAuthRoutes(mux)
	registerClientRoutes(mux)
	registerCollabRoutes(mux)  // v5.5.0 智能体协作面（默认关闭）
	registerDesktopRoutes(mux) // v5.8.0 双击即用桌面客户端 / 身份 / 密钥 / 配对
	// v5.5.98 跨客户端智能体协作：管理面（令牌登记/吊销、发单、查询）与客户端面（独立客户端令牌）
	mux.HandleFunc("/api/collab/clients", collabGuard(handleCollabClients))
	mux.HandleFunc("/api/collab/clients/revoke", collabWrite(handleCollabClientsRevoke))
	mux.HandleFunc("/api/collab/dispatch", collabGuard(guardRoles("/api/collab/dispatch", handleCollabDispatch, "admin", "global_admin", "team_lead", "user")))
	mux.HandleFunc("/api/collab/tasks", collabGuard(handleCollabTasks))
	mux.HandleFunc("/api/collab/client/heartbeat", collabClientGuard(handleCollabClientHeartbeat))
	mux.HandleFunc("/api/collab/client/inbox", collabClientGuard(handleCollabClientInbox))
	mux.HandleFunc("/api/collab/client/claim", collabClientGuard(handleCollabClientClaim))
	mux.HandleFunc("/api/collab/client/result", collabClientGuard(handleCollabClientResult))
	mux.HandleFunc("/api/collab/client/agent/run", collabClientGuard(handleCollabClientAgentRun))
}

// registerDesktopRoutes：v5.8.0 双击即用桌面客户端引导、身份与密钥管理。
func registerDesktopRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/desktop/bootstrap", handleDesktopBootstrap)
	mux.HandleFunc("/api/desktop/wake", handleDesktopWake)
	mux.HandleFunc("/api/desktop/startup", handleDesktopStartup)
	mux.HandleFunc("/api/desktop/pair", handleDesktopPair)
	mux.HandleFunc("/api/identity/me", handleIdentityMe)
	mux.HandleFunc("/api/identity/profile", handleIdentityProfile)
	mux.HandleFunc("/api/admin/users", guardRoles("/api/admin/users", handleAdminUsers, "admin", "global_admin"))
	mux.HandleFunc("/api/admin/security/key", guardRoles("/api/admin/security/key", handleSecurityKey, "admin", "global_admin"))
	mux.HandleFunc("/api/admin/desktop/pairing", guardRoles("/api/admin/desktop/pairing", handleDesktopPairingCreate, "admin", "global_admin"))
}

// registerFrontendRoutes：静态前端 / 健康检查 / SSE 事件流 / 状态面板
func registerFrontendRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/", handleFrontend)
	mux.HandleFunc("/health", handleHealth)      // 健康检查（免鉴权）
	mux.HandleFunc("/ws/events", handleWSEvents) // v4.11.0 SSE 实时事件流
	mux.HandleFunc("/api/status", handleStatus)
	mux.HandleFunc("/api/stats", moduleRoute("stats", handleStats))                // 统计面板
	mux.HandleFunc("/api/stats/history", moduleRoute("stats", handleStatsHistory)) // 24 小时请求量
	mux.HandleFunc("/api/search", moduleRoute("webSearch", handleSearch))
	mux.HandleFunc("/api/feishu/", handleFeishu)
	mux.HandleFunc("/api/admin/kingdom/status", handleKingdomStatus) // v4.9.0 kingdom
}

// registerMeshRoutes：v5.4 Rust sidecar 状态与单机 DRF 放置 API。
func registerMeshRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/mesh/status", moduleRoute("mesh", handleMeshStatus))
	mux.HandleFunc("/api/mesh/schedule", moduleRoute("mesh", handleMeshSchedule))
}

// registerOnboardingRoutes：v4.27.0 首次启动引导 API（免鉴权，见 isPublicRoute）
func registerOnboardingRoutes(mux *http.ServeMux) {
	// v5.8.0 双击即用客户端：本机自动填充密钥（身份接口在 registerDesktopRoutes 注册）
	mux.HandleFunc("/api/client/bootstrap", handleClientBootstrap)
	mux.HandleFunc("/api/onboarding/status", handleOnboardingStatus)
	mux.HandleFunc("/api/onboarding/apikey", handleOnboardingAPIKey)
	mux.HandleFunc("/api/onboarding/demo", handleOnboardingDemo)
	mux.HandleFunc("/api/onboarding/complete", handleOnboardingComplete)
}

// registerChatRoutes：聊天主链路（OpenAI 兼容 /v1 与内部 /api/chat）
func registerChatRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/chat/completions", moduleRoute("chatApi", handleChat))
	mux.HandleFunc("/api/chat/test", moduleRoute("chatApi", handleChatTest))
	mux.HandleFunc("/api/chat/test/history", moduleRoute("chatApi", handleChatTestHistory))
	mux.HandleFunc("/api/urgent/chat", moduleRoute("urgentChat", handleUrgent))
	mux.HandleFunc("/v1/", moduleRoute("chatApi", handleV1))
	mux.HandleFunc("/v1", moduleRoute("chatApi", handleV1Root))
	// v4.10.1 Surpass: 多协议透传（Anthropic / Gemini）
	mux.HandleFunc("/v1/messages", moduleRoute("chatApi", handleV1AnthropicMessages))
	mux.HandleFunc("/v1beta/models/", moduleRoute("chatApi", handleV1BetaGeminiGenerate))
}

// registerLocalModelRoutes：本地模型管理（启停/下载/打开）与设备探测
func registerLocalModelRoutes(mux *http.ServeMux) {
	// v5.1：只读模型目录单独暴露，前端分页拉取（状态接口不再驮全量列表）
	mux.HandleFunc("/api/models", handleModels)
	mux.HandleFunc("/api/admin/models", moduleRoute("localModels", handleModels))
	mux.HandleFunc("/api/admin/models/start", moduleRoute("localModels", handleModelStart))
	mux.HandleFunc("/api/admin/models/stop", moduleRoute("localModels", handleModelStop))
	mux.HandleFunc("/api/admin/models/status", moduleRoute("localModels", handleModelStatus))
	mux.HandleFunc("/api/admin/device", handleDevice)
	mux.HandleFunc("/api/admin/device/scan", handleDeviceScan)
	mux.HandleFunc("/api/admin/model/download", moduleRoute("modelDownload", handleModelDownload))
	mux.HandleFunc("/api/admin/model/download/status", moduleRoute("modelDownload", handleModelDownloadStatus))
	mux.HandleFunc("/api/admin/models/open", moduleRoute("localModels", handleOpenModels))
	mux.HandleFunc("/api/admin/fallback/status", handleFallback)
	// v5.5.98：统一模型库与模型驱动网关策略
	mux.HandleFunc("/api/admin/model-library", moduleRoute("modelLibrary", handleModelLibrary))
	mux.HandleFunc("/api/admin/model-library/status", moduleRoute("modelLibrary", handleModelLibraryStatus))
	mux.HandleFunc("/api/admin/model-library/refresh", moduleRoute("modelLibrary", handleModelLibraryRefresh))
	mux.HandleFunc("/api/admin/model-library/check", moduleRoute("modelLibrary", handleModelLibraryCheck))
	mux.HandleFunc("/api/admin/gateway-policy", handleGatewayPolicy)
}

// registerSecurityRoutes：security360 扫描 / WAF 日志 / CSP / 隔离区
func registerSecurityRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/admin/security/status", handleSecurity360Summary)
	mux.HandleFunc("/api/admin/security/waf-logs", handleWAFLogs)
	mux.HandleFunc("/api/admin/security/decisions", handleGuardEvents) // v5.2：防护决策短账本
	mux.HandleFunc("/api/admin/security/scan", handleSecurity360Scan)
	// v5.5.99：外部安全引擎（可选 CLI / Defender / 360 云查签名 API），按需调用不打包第三方二进制
	mux.HandleFunc("/api/admin/security/external/status", handleSecurityExternalStatus)
	mux.HandleFunc("/api/admin/security/external/scan", handleSecurityExternalScan)
	mux.HandleFunc("/api/admin/security/threats", handleSecurity360Threats)
	mux.HandleFunc("/api/admin/security/anomaly", handleAnomalyStatus) // v5.5.8 动态防护风险分
	mux.HandleFunc("/api/admin/security/resolve", handleSecurity360ResolveThreat)
	mux.HandleFunc("/api/admin/security/quarantine", handleSecurity360Quarantine)
	mux.HandleFunc("/api/admin/security/quarantine/restore", handleSecurity360QuarantineRestore)
	mux.HandleFunc("/api/admin/security/mcp/servers", handleSecurity360MCPServers)
	mux.HandleFunc("/api/admin/security/mcp/validate", handleSecurity360MCPValidate)
	// v5.8.0 目标仓库 MCP 自动发现：扫描/落地/验证/移除（管理员专用 + 模块开关）
	mux.HandleFunc("/api/admin/mcp/discover/scan", moduleRoute("mcpDiscovery", guardRoles("/api/admin/mcp/discover/scan", handleMCPDiscoverScan, "admin", "global_admin")))
	mux.HandleFunc("/api/admin/mcp/discover/list", moduleRoute("mcpDiscovery", guardRoles("/api/admin/mcp/discover/list", handleMCPDiscoverList, "admin", "global_admin")))
	mux.HandleFunc("/api/admin/mcp/discover/install", moduleRoute("mcpDiscovery", guardRoles("/api/admin/mcp/discover/install", handleMCPDiscoverInstall, "admin", "global_admin")))
	mux.HandleFunc("/api/admin/mcp/discover/test", moduleRoute("mcpDiscovery", guardRoles("/api/admin/mcp/discover/test", handleMCPDiscoverTest, "admin", "global_admin")))
	mux.HandleFunc("/api/admin/mcp/discover/remove", moduleRoute("mcpDiscovery", guardRoles("/api/admin/mcp/discover/remove", handleMCPDiscoverRemove, "admin", "global_admin")))
	// R2 工具定义钉扎管理面（只读查询 + 管理员显式批准）
	mux.HandleFunc("/api/admin/mcp/pins", guardRoles("/api/admin/mcp/pins", handleMCPPinsStatus, "admin", "global_admin"))
	mux.HandleFunc("/api/admin/mcp/pins/approve", guardRoles("/api/admin/mcp/pins/approve", handleMCPPinsApprove, "admin", "global_admin"))
	// v4.34.0 CSP 策略管理端点
	// v5.5：安全分档（GET 看矩阵 / POST 调档），管理员专用，变更进审计
	mux.HandleFunc("/api/admin/security/profile", guardRoles("/api/admin/security/profile", handleSecProfile, "admin", "global_admin"))
	mux.HandleFunc("/api/admin/security/csp", handleAdminCSPStatus)
	mux.HandleFunc("/api/admin/security/csp/update", handleAdminCSPUpdate)
	mux.HandleFunc("/api/admin/security/csp/reports", handleAdminCSPReports)
	mux.HandleFunc("/api/admin/security/csp-report", handleCSPReport)
	// tripwire 管理端点——补接上此前定义了却未注册路由的两个 handler
	// （v4.3.1 只接了 chat 链路入站/出站，管理面一直是缺口）
	mux.HandleFunc("/api/admin/tripwire/status", handleTripwireStatus)
	mux.HandleFunc("/api/admin/tripwire/scan", handleTripwireScan)
	// v5.5.83：数值配置"0 = 默认"的生效值查询。脚本与面板问网关，不猜配置文件。
	mux.HandleFunc("/api/admin/limits/effective", guardRoles("/api/admin/limits/effective", handleEffectiveLimits, "admin", "global_admin"))
}

// registerAdminOpsRoutes：日志 / 配置 / 模块 / 硬件 / sidecar / IP 信誉等运维面
func registerAdminOpsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/admin/logs", handleLogs)
	mux.HandleFunc("/api/admin/audit-logs", handleAuditLogs)
	mux.HandleFunc("/api/admin/config", handleConfig)
	mux.HandleFunc("/api/admin/config/revert", handleConfigRevert)                                             // v4.6.2：配置回滚
	mux.HandleFunc("/api/admin/modules", handleModules)                                                        // v2.0.0 模块管理
	mux.HandleFunc("/api/admin/modules/settings", handleModuleSettings)                                        // v5.5.98 插件设置（按 manifest schema 自动表单）
	mux.HandleFunc("/api/admin/modules/contract", handlePluginContract)                                        // v5.5.98 插件标准化契约（生命周期/代理/设置/组网声明）
	mux.HandleFunc("/api/admin/hardware/assessment", moduleRoute("hardwareAdvisor", handleHardwareAssessment)) // v2.0.0 硬件评估
	mux.HandleFunc("/api/admin/sidecar/status", moduleRoute("sidecarHub", handleSidecarStatus))                // v3.0.1：sidecar 宿主状态面板
	mux.HandleFunc("/api/admin/sidecar/reload", moduleRoute("sidecarHub", handleSidecarReload))                // v3.0.1：全量重载（admin）
	mux.HandleFunc("/api/ext/", moduleRoute("sidecarHub", handleSidecarProxy))                                 // v3.0.1：外置模块反向代理（过网关 WAF/RBAC/审计）
	mux.HandleFunc("/api/admin/iprep/status", handleIPRepStatus)
	mux.HandleFunc("/api/admin/iprep/unban", handleIPRepUnban)
	mux.HandleFunc("/api/admin/router/status", handleRouterStatus)   // v3.0.0 C 线：路由决策透明化
	mux.HandleFunc("/api/admin/scoreboard", handleScoreBoard)        // v3.0.0 C 线：模型评分榜
	mux.HandleFunc("/api/admin/guard/status", handleGuardStatus)     // v3.0.0 A 线：资源守护器面板数据
	mux.HandleFunc("/api/admin/defense/ladder", handleDefenseLadder) // v5.5.83：防护五层面板（只读）
	mux.HandleFunc("/api/admin/semantic/status", handleSemanticStatus)
	mux.HandleFunc("/api/admin/v32/auto-discovery/scan", moduleRoute("autoDiscovery", handleDiscoveryScan))
	mux.HandleFunc("/api/admin/v32/auto-discovery/results", moduleRoute("autoDiscovery", handleDiscoveryResults))
	mux.HandleFunc("/api/admin/shutdown", handleShutdown)
}

// registerTenantRoutes：v3.0.4 多租户 / 零信任面板
func registerTenantRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/admin/tenants/status", handleTenantsStatus)
	mux.HandleFunc("/api/admin/whitelist/status", handleWhitelistStatus)
	mux.HandleFunc("/api/admin/audit/group-summary", handleAuditGroupSummary)
	// v3.2.2 治理层：审计 v2（verify 需全局审计视野；export 租户行级过滤）
	mux.HandleFunc("/api/admin/v322/status", handleV322Status)
	mux.HandleFunc("/api/admin/audit/verify", handleAuditVerify)
	mux.HandleFunc("/api/admin/audit/export", handleAuditExport)
	// v5.8.1 可选审计外部锚定：GET 状态 / POST 立即生成并投递签名检查点
	mux.HandleFunc("/api/admin/audit/anchor/external", handleAuditExternalAnchor)
	// v3.2.2 治理层端点：共享记忆 / 共享信息 / 上下文组装（contextGov 模块）
	mux.HandleFunc("/api/context/memory", moduleRoute("contextGov", handleSharedMemoryREST))
	mux.HandleFunc("/api/context/info", moduleRoute("contextGov", handleSharedInfoREST))
	mux.HandleFunc("/api/context/build", moduleRoute("contextGov", handleContextBuildREST))
}

// registerKnowledgeRoutes：v3.9.0 知识库 v1 + v4.15.0 知识库 v2 / Obsidian / 语音纠错
func registerKnowledgeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/kb/list", handleKBList)
	mux.HandleFunc("/api/kb/get", handleKBGet)
	mux.HandleFunc("/api/kb/setkey", handleKBSetKey)
	// v5.5.83：合并双知识库。写入/查询/列举/删除/统计全部走"v1 存储 + pkg/kb 索引"，
	// 不再有"只进内存、重启即丢"的旁路；旧 pkg/kb 处理器保留在包里但不再挂路由。
	mux.HandleFunc("/api/kb/ingest", handleKBUnifiedIngest)
	mux.HandleFunc("/api/kb/query", handleKBUnifiedQuery)
	mux.HandleFunc("/api/kb/docs", handleKBUnifiedDocs)
	mux.HandleFunc("/api/kb/delete", handleKBUnifiedDelete)
	mux.HandleFunc("/api/kb/stats", handleKBUnifiedStats)
	mux.HandleFunc("/api/kb/reindex", handleKBUnifiedReindex)
	// v5.5.99：知识库 3D 语义星图（坐标只读 + 用户自定义布局）
	mux.HandleFunc("/api/kb/graph3d", handleKBGraph3D)
	mux.HandleFunc("/api/kb/graph3d/layout", handleKBGraph3DLayout)
	// v5.5.98：知识库原生 Markdown / Obsidian、Notion 导入导出
	mux.HandleFunc("/api/kb/markdown/import", handleKBMarkdownImport)
	mux.HandleFunc("/api/kb/markdown/export", handleKBMarkdownExport)
	mux.HandleFunc("/api/obsidian/sync", obsidian.HandleSync)
	mux.HandleFunc("/api/obsidian/parse", obsidian.HandleParseNote)
	mux.HandleFunc("/api/voicecorrection/correct", voicecorrection.HandleCorrect)
	// v5.5.99：「边说边改」听写规划（浏览器语音识别 + 网关领域纠错/编辑指令）
	mux.HandleFunc("/api/voice/dictation/status", handleVoiceDictationStatus)
	mux.HandleFunc("/api/voice/dictation/apply", handleVoiceDictationApply)
}

// registerInteropRoutes：v4.15.0 TSG ↔ TarsEnterprise 互操作
func registerInteropRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/interop/receive-command", interop.HandleReceiveCommand)
	mux.HandleFunc("/api/v1/interop/events", interop.HandleEvents)
}

// registerUpdateRoutes：v4.15.0 auto-update 管理端点
func registerUpdateRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/admin/update/check", handleUpdateCheck)
	mux.HandleFunc("/api/admin/update/apply", handleUpdateApply)
	mux.HandleFunc("/api/admin/update/rollback", handleUpdateRollback)
	mux.HandleFunc("/api/admin/update/status", handleUpdateStatus)
	mux.HandleFunc("/api/admin/installer-info", handleInstallerInfo) // v4.6.0 客户端安装器元信息
}

// registerMarketRoutes：v4.16/4.17 MCP Marketplace（官方 + 社区）
func registerMarketRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/mcp/ecosystem", handleMCPEcosystem)                                    // GET 生态契约与适配器运行态
	mux.HandleFunc("/api/v1/mcp/marketplace", mcpMarketplace.HandleList)                           // GET list
	mux.HandleFunc("/api/v1/mcp/marketplace/check-all", mcpMarketplace.HandleCheckAll)             // POST check-all
	mux.HandleFunc("/api/v1/mcp/marketplace/", mcpMarketplace.HandleDispatch)                      // /:name and /:name/:action
	mux.HandleFunc("/api/v1/mcp/community/sources", mcpCommunity.HandleSourcesList)                // GET list
	mux.HandleFunc("/api/v1/mcp/community/sources/", mcpCommunity.HandleSourcesCreate)             // POST create
	mux.HandleFunc("/api/v1/mcp/community/sources/delete/", mcpCommunity.HandleSourcesDelete)      // DELETE /:id
	mux.HandleFunc("/api/v1/mcp/community/sources/refresh/", mcpCommunity.HandleSourceRefresh)     // POST /:id/refresh
	mux.HandleFunc("/api/v1/mcp/community/refresh-all", mcpCommunity.HandleRefreshAll)             // POST refresh-all
	mux.HandleFunc("/api/v1/mcp/community/packages", mcpCommunity.HandlePackagesList)              // GET list
	mux.HandleFunc("/api/v1/mcp/community/packages/", mcpCommunity.HandlePackageDetail)            // GET /:id
	mux.HandleFunc("/api/v1/mcp/community/packages/download/", mcpCommunity.HandlePackageDownload) // POST /:id/download
	mux.HandleFunc("/api/v1/mcp/community/packages/verify/", mcpCommunity.HandlePackageVerify)     // POST /:id/verify
	mux.HandleFunc("/mcp", moduleRoute("mcpExternal", handleMCP))
}

// registerToolAgentRoutes：内置工具调用 / 多智能体 / 团队
func registerToolAgentRoutes(mux *http.ServeMux) {
	// v5.6.2 开源智能体内嵌桥接（目录/沙箱执行/多智能体接力/管理员配置）
	mux.HandleFunc("/api/agents/bridge", guardRoles("/api/agents/bridge", moduleRoute("agentBridge", handleAgentBridge), "admin", "global_admin", "team_lead", "user", "agent", "verifier"))
	mux.HandleFunc("/api/agents/bridge/run", guardRoles("/api/agents/bridge/run", moduleRoute("agentBridge", handleAgentBridgeRun), "admin", "global_admin", "team_lead", "user", "agent"))
	mux.HandleFunc("/api/agents/bridge/swarm", guardRoles("/api/agents/bridge/swarm", moduleRoute("agentBridge", handleAgentBridgeSwarm), "admin", "global_admin", "team_lead", "user", "agent"))
	mux.HandleFunc("/api/agents/bridge/config", guardRoles("/api/agents/bridge/config", moduleRoute("agentBridge", handleAgentBridgeConfig), "admin", "global_admin"))
	mux.HandleFunc("/api/agents/", moduleRoute("chatApi", handleAgent))
	mux.HandleFunc("/api/agents", moduleRoute("chatApi", handleAgentList))
	mux.HandleFunc("/api/chat/team", moduleRoute("chatApi", handleAgentTeam))
	mux.HandleFunc("/api/tools/", moduleRoute("builtinTools", handleToolCall))
	// v5.0 智能体循环（模型 → 工具 → 回灌），与 /api/agent/plan 系列共用安全链
	mux.HandleFunc("/api/agent/loop", moduleRoute("chatApi", handleAgentLoop))
	mux.HandleFunc("/api/agent/loop/resume", moduleRoute("chatApi", handleAgentLoopResume))
	mux.HandleFunc("/api/agent/plans", moduleRoute("chatApi", handleAgentPlans))
	// v5.0 组网最小实现（默认关闭，config.mesh.enabled）
	mux.HandleFunc("/api/mesh/card", handleMeshCard)
	mux.HandleFunc("/api/mesh/join", handleMeshJoin)
	mux.HandleFunc("/api/mesh/task", handleMeshTask)
	mux.HandleFunc("/api/mesh/members", handleMeshMembers)
	// v5.5.89：局域网自动发现 / 显式信任
	mux.HandleFunc("/api/mesh/discover", moduleRoute("mesh", handleMeshDiscover))
	mux.HandleFunc("/api/mesh/discover/scan", moduleRoute("mesh", handleMeshDiscoverScan))
	mux.HandleFunc("/api/mesh/trust", moduleRoute("mesh", handleMeshTrust))
	// v5.5.89：团队身份 / 访问密钥 / 团队通知
	mux.HandleFunc("/api/mesh/profile", moduleRoute("mesh", handleMeshProfile))
	mux.HandleFunc("/api/mesh/access-key", moduleRoute("mesh", handleMeshAccessKey))
	mux.HandleFunc("/api/mesh/notify/send", moduleRoute("mesh", handleTeamNotifySend))
	mux.HandleFunc("/api/mesh/inbox", moduleRoute("mesh", handleTeamInbox))
	mux.HandleFunc("/api/mesh/inbox/read", moduleRoute("mesh", handleTeamInboxRead))
	// v5.5.89 派工单：编号 + 状态 + 回执 + 验收，和聊天通知分开走。
	mux.HandleFunc("/api/mesh/tasks", moduleRoute("mesh", handleMeshTasks))
	mux.HandleFunc("/api/mesh/tasks/dispatch", moduleRoute("mesh", handleMeshTaskDispatch))
	mux.HandleFunc("/api/mesh/tasks/receipt", moduleRoute("mesh", handleMeshTaskReceipt))
	mux.HandleFunc("/api/mesh/tasks/verdict", moduleRoute("mesh", handleMeshTaskVerdict))
}

// registerObservabilityRoutes：v3.0.5 可观测性（Prometheus / traces）
// 经 gatewayMiddleware 鉴权；RBAC 归 app 类全角色可读 / admin.read 类。
func registerObservabilityRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/metrics", handleMetrics)
	mux.HandleFunc("/api/admin/traces", handleTraces)
}

// registerGovernanceRoutes：v3.2.0–v3.8.0 连接性 / 能力库 / Token 计量 / 连接器 / 自适应 / 职业系统
func registerGovernanceRoutes(mux *http.ServeMux) {
	// v3.2.0 连接池与 provider 注册表（keySet 布尔，永不回显密钥）
	mux.HandleFunc("/api/admin/v32/providers", moduleRoute("cloudModels", handleV32Providers))
	mux.HandleFunc("/api/admin/v32/providers/probe", moduleRoute("cloudModels", handleV32ProvidersProbe))
	mux.HandleFunc("/api/admin/v32/pool", moduleRoute("stats", handleV32Pool))
	mux.HandleFunc("/api/admin/v32/pool/tune", handleV32PoolTune)
	// v5.0 运维面补接线：运行时能力探测 / 工具目录 / 知识库备份导出 / MCP 状态
	mux.HandleFunc("/api/admin/runtime/languages", handleRuntimeLanguages)
	mux.HandleFunc("/api/admin/tools/catalog", handleToolsCatalog)
	mux.HandleFunc("/api/admin/kb/backup/export", handleKBBackupExport)
	mux.HandleFunc("/api/admin/mcp/status", handleAdminMCPStatus)
	mux.HandleFunc("/api/admin/v32/cache", moduleRoute("stats", handleV32Cache))
	// v3.3.0 模型能力库（capabilityHub 模块）
	mux.HandleFunc("/api/admin/v33/capabilities", moduleRoute("capabilityHub", handleV33Capabilities))
	// v3.4.0 Token 测量器（tokenMeter 模块）
	mux.HandleFunc("/api/admin/v34/meter", moduleRoute("tokenMeter", handleV34Meter))
	mux.HandleFunc("/api/v34/meter/estimate", moduleRoute("tokenMeter", handleV34MeterEstimate))
	// v3.4.0 连接器生态（connectors 模块）
	mux.HandleFunc("/api/admin/v34/connectors", moduleRoute("connectors", handleV34Connectors))
	// v3.5.0 裁剪档案 / 自适应建议 / UI 模式（adaptive 模块）
	mux.HandleFunc("/api/admin/v35/profile", moduleRoute("adaptive", handleV35Profile))
	mux.HandleFunc("/api/admin/v35/adaptive", moduleRoute("adaptive", handleV35Adaptive))
	mux.HandleFunc("/api/admin/v35/ui-mode", moduleRoute("adaptive", handleV35UIMode))
	// v3.7.0 扩展器 / 一键配置器
	mux.HandleFunc("/api/admin/v37/extender", moduleRoute("extender", handleV37Extender))
	// v3.8.0 职业系统（persona 模块）
	mux.HandleFunc("/api/admin/v38/personas", moduleRoute("persona", handleV38Personas))
	mux.HandleFunc("/api/admin/v38/persona/select", moduleRoute("persona", handleV38PersonaSelect))
	mux.HandleFunc("/api/admin/v38/persona/current", moduleRoute("persona", handleV38PersonaCurrent))
	mux.HandleFunc("/api/admin/v38/model-matrix", moduleRoute("persona", handleV38ModelMatrix))
	mux.HandleFunc("/api/admin/v38/model-preheat", moduleRoute("persona", handleV38ModelPreheat))
	mux.HandleFunc("/api/admin/v38/model-catalog", moduleRoute("persona", handleV38ModelCatalog))
	mux.HandleFunc("/api/admin/v38/model-recommend", moduleRoute("persona", handleV38ModelRecommend))
	mux.HandleFunc("/api/admin/v38/chainopt/status", moduleRoute("persona", handleV38ChainOptStatus))
	// v5.5.98 关键点编排与画布工作流（模块 keypointOrchestration；安全关键点锁定不可关闭）
	mux.HandleFunc("/api/admin/keypoints", moduleRoute("keypointOrchestration", handleKeypoints))
	mux.HandleFunc("/api/admin/canvas", moduleRoute("keypointOrchestration", handleCanvas))
	mux.HandleFunc("/api/admin/canvas/validate", moduleRoute("keypointOrchestration", handleCanvasValidate))
	mux.HandleFunc("/api/admin/canvas/activate", moduleRoute("keypointOrchestration", handleCanvasActivate))
	mux.HandleFunc("/api/admin/canvas/delete", moduleRoute("keypointOrchestration", handleCanvasDelete))
	mux.HandleFunc("/api/admin/canvas/compile", moduleRoute("keypointOrchestration", handleCanvasCompile))
	mux.HandleFunc("/api/agent/canvas/run", guardRoles("/api/agent/canvas/run", moduleRoute("keypointOrchestration", handleCanvasRun), "agent", "verifier", "admin", "global_admin", "team_lead", "user"))
	// v5.7.0 3D 分层思维导图（模块 mindmap；写/运行/选择权限由处理器内按角色细分）
	mux.HandleFunc("/api/mindmaps", guardRoles("/api/mindmaps", moduleRoute("mindmap", handleMindmapCollection), "admin", "global_admin", "team_lead", "user", "agent", "verifier"))
	mux.HandleFunc("/api/mindmaps/import", guardRoles("/api/mindmaps/import", moduleRoute("mindmap", handleMindmapImport), "admin", "global_admin", "team_lead", "user", "agent", "verifier"))
	mux.HandleFunc("/api/mindmaps/modules", guardRoles("/api/mindmaps/modules", moduleRoute("mindmap", handleMindmapModules), "admin", "global_admin", "team_lead", "user", "agent", "verifier"))
	mux.HandleFunc("/api/mindmaps/", guardRoles("/api/mindmaps/", moduleRoute("mindmap", handleMindmapItem), "admin", "global_admin", "team_lead", "user", "agent", "verifier"))
	// v5.0 智能体受限 shell：requireRole 门禁，agent/verifier 机器角色 + 管理员可代管
	mux.HandleFunc("/api/agent/shell", guardRoles("/api/agent/shell", handleAgentShell, "agent", "verifier", "admin", "global_admin"))
	// R5 意图声明与能力令牌：先声明再执行；令牌可查、可吊销
	mux.HandleFunc("/api/agent/intent", guardRoles("/api/agent/intent", handleAgentIntent, "agent", "verifier", "admin", "global_admin"))
	mux.HandleFunc("/api/agent/plan", guardRoles("/api/agent/plan", handleAgentPlan, "agent", "verifier", "admin", "global_admin", "team_lead", "user"))
	mux.HandleFunc("/api/agent/plan/run", guardRoles("/api/agent/plan/run", handleAgentPlanRun, "agent", "admin", "global_admin", "team_lead", "user"))
	mux.HandleFunc("/api/agent/capabilities", guardRoles("/api/agent/capabilities", handleAgentCapabilities, "agent", "verifier", "admin", "global_admin"))
	mux.HandleFunc("/api/admin/agent/tokens", guardRoles("/api/admin/agent/tokens", handleAgentTokens, "admin", "global_admin"))
	mux.HandleFunc("/api/admin/agent/tokens/revoke", guardRoles("/api/admin/agent/tokens/revoke", handleAgentTokensRevoke, "admin", "global_admin"))
}

// registerI18nRoutes：v4.9.0 六国语言 i18n 全栈引擎
func registerI18nRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/i18n/bundle", handleI18nBundle)
	mux.HandleFunc("/api/i18n/t", handleI18nTranslate)
	mux.HandleFunc("/api/i18n/languages", handleI18nLanguages)
	mux.HandleFunc("/api/i18n/dashboard", handleI18nDashboard)
	mux.HandleFunc("/api/admin/i18n/reload", handleAdminI18nReload)
	mux.HandleFunc("/api/i18n/stream", handleI18nSSE)
}

// registerOAuthRoutes：v3.2.2 OAuth / IdP（login/callback 为公共路由，见 isPublicRoute）
func registerOAuthRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/oauth/login", handleOAuthLogin)
	mux.HandleFunc("/oauth/callback", handleOAuthCallback)
	mux.HandleFunc("/oauth/logout", handleOAuthLogout)
	mux.HandleFunc("/api/admin/oauth/status", handleOAuthStatus)
}

// registerClientRoutes：v4.7.3 B15 客户端稳定性（防自关 / 安全软件兼容 / 系统日志）
func registerClientRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/admin/selfprotect/status", handleSelfProtectStatus)
	mux.HandleFunc("/api/admin/av-compat/status", handleAVCompatStatus)
}
