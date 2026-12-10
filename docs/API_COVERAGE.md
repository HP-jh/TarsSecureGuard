# API 覆盖表（自动生成，请勿手改）

> 由 `scripts/check-api-docs.py --write` 从 `docs/API_ROUTES.md` 与
> `docs/api-reference.md` 交叉比对生成。补文档请改 `api-reference.md`，
> 再跑一次本命令刷新本表与基线。

共 172 条路由（167 条唯一路径，重复项为多方法注册），已叙述 47 条，未叙述 **120** 条。

## 未叙述（按分组）

| 分组 | 路径 | 处理器 |
|---|---|---|
| registerFrontendRoutes | `/` | `handleFrontend` |
| registerFrontendRoutes | `/api/search` | `moduleRoute("webSearch", handleSearch)` |
| registerFrontendRoutes | `/api/feishu/` | `handleFeishu` |
| registerFrontendRoutes | `/api/admin/kingdom/status` | `handleKingdomStatus` |
| registerChatRoutes | `/api/chat/test` | `moduleRoute("chatApi", handleChatTest)` |
| registerChatRoutes | `/api/chat/test/history` | `moduleRoute("chatApi", handleChatTestHistory)` |
| registerChatRoutes | `/api/urgent/chat` | `moduleRoute("urgentChat", handleUrgent)` |
| registerChatRoutes | `/v1/` | `moduleRoute("chatApi", handleV1)` |
| registerChatRoutes | `/v1` | `moduleRoute("chatApi", handleV1Root)` |
| registerChatRoutes | `/v1/messages` | `moduleRoute("chatApi", handleV1AnthropicMessages)` |
| registerChatRoutes | `/v1beta/models/` | `moduleRoute("chatApi", handleV1BetaGeminiGenerate)` |
| registerLocalModelRoutes | `/api/models` | `handleModels` |
| registerLocalModelRoutes | `/api/admin/models` | `moduleRoute("localModels", handleModels)` |
| registerLocalModelRoutes | `/api/admin/models/start` | `moduleRoute("localModels", handleModelStart)` |
| registerLocalModelRoutes | `/api/admin/models/stop` | `moduleRoute("localModels", handleModelStop)` |
| registerLocalModelRoutes | `/api/admin/models/status` | `moduleRoute("localModels", handleModelStatus)` |
| registerLocalModelRoutes | `/api/admin/device` | `handleDevice` |
| registerLocalModelRoutes | `/api/admin/device/scan` | `handleDeviceScan` |
| registerLocalModelRoutes | `/api/admin/model/download` | `moduleRoute("modelDownload", handleModelDownload)` |
| registerLocalModelRoutes | `/api/admin/model/download/status` | `moduleRoute("modelDownload", handleModelDownloadStatus)` |
| registerLocalModelRoutes | `/api/admin/models/open` | `moduleRoute("localModels", handleOpenModels)` |
| registerLocalModelRoutes | `/api/admin/fallback/status` | `handleFallback` |
| registerSecurityRoutes | `/api/admin/security/decisions` | `handleGuardEvents` |
| registerSecurityRoutes | `/api/admin/security/threats` | `handleSecurity360Threats` |
| registerSecurityRoutes | `/api/admin/security/anomaly` | `handleAnomalyStatus` |
| registerSecurityRoutes | `/api/admin/security/resolve` | `handleSecurity360ResolveThreat` |
| registerSecurityRoutes | `/api/admin/security/quarantine` | `handleSecurity360Quarantine` |
| registerSecurityRoutes | `/api/admin/security/quarantine/restore` | `handleSecurity360QuarantineRestore` |
| registerSecurityRoutes | `/api/admin/security/mcp/servers` | `handleSecurity360MCPServers` |
| registerSecurityRoutes | `/api/admin/security/mcp/validate` | `handleSecurity360MCPValidate` |
| registerSecurityRoutes | `/api/admin/mcp/pins` | `requireRole(handleMCPPinsStatus, "admin", "global_admin")` |
| registerSecurityRoutes | `/api/admin/mcp/pins/approve` | `requireRole(handleMCPPinsApprove, "admin", "global_admin")` |
| registerSecurityRoutes | `/api/admin/security/profile` | `requireRole(handleSecProfile, "admin", "global_admin")` |
| registerSecurityRoutes | `/api/admin/security/csp/update` | `handleAdminCSPUpdate` |
| registerSecurityRoutes | `/api/admin/security/csp/reports` | `handleAdminCSPReports` |
| registerSecurityRoutes | `/api/admin/security/csp-report` | `handleCSPReport` |
| registerSecurityRoutes | `/api/admin/tripwire/scan` | `handleTripwireScan` |
| registerAdminOpsRoutes | `/api/admin/audit-logs` | `handleAuditLogs` |
| registerAdminOpsRoutes | `/api/admin/config/revert` | `handleConfigRevert` |
| registerAdminOpsRoutes | `/api/admin/hardware/assessment` | `moduleRoute("hardwareAdvisor", handleHardwareAssessment)` |
| registerAdminOpsRoutes | `/api/admin/sidecar/status` | `moduleRoute("sidecarHub", handleSidecarStatus)` |
| registerAdminOpsRoutes | `/api/admin/sidecar/reload` | `moduleRoute("sidecarHub", handleSidecarReload)` |
| registerAdminOpsRoutes | `/api/ext/` | `moduleRoute("sidecarHub", handleSidecarProxy)` |
| registerAdminOpsRoutes | `/api/admin/iprep/status` | `handleIPRepStatus` |
| registerAdminOpsRoutes | `/api/admin/iprep/unban` | `handleIPRepUnban` |
| registerAdminOpsRoutes | `/api/admin/router/status` | `handleRouterStatus` |
| registerAdminOpsRoutes | `/api/admin/scoreboard` | `handleScoreBoard` |
| registerAdminOpsRoutes | `/api/admin/guard/status` | `handleGuardStatus` |
| registerAdminOpsRoutes | `/api/admin/defense/ladder` | `handleDefenseLadder` |
| registerAdminOpsRoutes | `/api/admin/semantic/status` | `handleSemanticStatus` |
| registerAdminOpsRoutes | `/api/admin/v32/auto-discovery/scan` | `moduleRoute("autoDiscovery", handleDiscoveryScan)` |
| registerAdminOpsRoutes | `/api/admin/v32/auto-discovery/results` | `moduleRoute("autoDiscovery", handleDiscoveryResults)` |
| registerAdminOpsRoutes | `/api/admin/shutdown` | `handleShutdown` |
| registerTenantRoutes | `/api/admin/tenants/status` | `handleTenantsStatus` |
| registerTenantRoutes | `/api/admin/whitelist/status` | `handleWhitelistStatus` |
| registerTenantRoutes | `/api/admin/audit/group-summary` | `handleAuditGroupSummary` |
| registerTenantRoutes | `/api/admin/v322/status` | `handleV322Status` |
| registerTenantRoutes | `/api/context/memory` | `moduleRoute("contextGov", handleSharedMemoryREST)` |
| registerTenantRoutes | `/api/context/info` | `moduleRoute("contextGov", handleSharedInfoREST)` |
| registerTenantRoutes | `/api/context/build` | `moduleRoute("contextGov", handleContextBuildREST)` |
| registerUpdateRoutes | `/api/admin/installer-info` | `handleInstallerInfo` |
| registerMarketRoutes | `/api/v1/mcp/marketplace` | `mcpMarketplace.HandleList` |
| registerMarketRoutes | `/api/v1/mcp/marketplace/check-all` | `mcpMarketplace.HandleCheckAll` |
| registerMarketRoutes | `/api/v1/mcp/marketplace/` | `mcpMarketplace.HandleDispatch` |
| registerMarketRoutes | `/api/v1/mcp/community/sources` | `mcpCommunity.HandleSourcesList` |
| registerMarketRoutes | `/api/v1/mcp/community/sources/` | `mcpCommunity.HandleSourcesCreate` |
| registerMarketRoutes | `/api/v1/mcp/community/sources/delete/` | `mcpCommunity.HandleSourcesDelete` |
| registerMarketRoutes | `/api/v1/mcp/community/sources/refresh/` | `mcpCommunity.HandleSourceRefresh` |
| registerMarketRoutes | `/api/v1/mcp/community/refresh-all` | `mcpCommunity.HandleRefreshAll` |
| registerMarketRoutes | `/api/v1/mcp/community/packages` | `mcpCommunity.HandlePackagesList` |
| registerMarketRoutes | `/api/v1/mcp/community/packages/` | `mcpCommunity.HandlePackageDetail` |
| registerMarketRoutes | `/api/v1/mcp/community/packages/download/` | `mcpCommunity.HandlePackageDownload` |
| registerMarketRoutes | `/api/v1/mcp/community/packages/verify/` | `mcpCommunity.HandlePackageVerify` |
| registerMarketRoutes | `/mcp` | `moduleRoute("mcpExternal", handleMCP)` |
| registerToolAgentRoutes | `/api/agents/` | `moduleRoute("chatApi", handleAgent)` |
| registerToolAgentRoutes | `/api/agents` | `moduleRoute("chatApi", handleAgentList)` |
| registerToolAgentRoutes | `/api/chat/team` | `moduleRoute("chatApi", handleAgentTeam)` |
| registerToolAgentRoutes | `/api/tools/` | `moduleRoute("builtinTools", handleToolCall)` |
| registerToolAgentRoutes | `/api/agent/loop` | `moduleRoute("chatApi", handleAgentLoop)` |
| registerToolAgentRoutes | `/api/agent/loop/resume` | `moduleRoute("chatApi", handleAgentLoopResume)` |
| registerToolAgentRoutes | `/api/agent/plans` | `moduleRoute("chatApi", handleAgentPlans)` |
| registerObservabilityRoutes | `/metrics` | `handleMetrics` |
| registerObservabilityRoutes | `/api/admin/traces` | `handleTraces` |
| registerGovernanceRoutes | `/api/admin/v32/providers` | `moduleRoute("cloudModels", handleV32Providers)` |
| registerGovernanceRoutes | `/api/admin/v32/providers/probe` | `moduleRoute("cloudModels", handleV32ProvidersProbe)` |
| registerGovernanceRoutes | `/api/admin/v32/pool` | `moduleRoute("stats", handleV32Pool)` |
| registerGovernanceRoutes | `/api/admin/v32/pool/tune` | `handleV32PoolTune` |
| registerGovernanceRoutes | `/api/admin/runtime/languages` | `handleRuntimeLanguages` |
| registerGovernanceRoutes | `/api/admin/tools/catalog` | `handleToolsCatalog` |
| registerGovernanceRoutes | `/api/admin/kb/backup/export` | `handleKBBackupExport` |
| registerGovernanceRoutes | `/api/admin/mcp/status` | `handleAdminMCPStatus` |
| registerGovernanceRoutes | `/api/admin/v32/cache` | `moduleRoute("stats", handleV32Cache)` |
| registerGovernanceRoutes | `/api/admin/v33/capabilities` | `moduleRoute("capabilityHub", handleV33Capabilities)` |
| registerGovernanceRoutes | `/api/admin/v34/meter` | `moduleRoute("tokenMeter", handleV34Meter)` |
| registerGovernanceRoutes | `/api/v34/meter/estimate` | `moduleRoute("tokenMeter", handleV34MeterEstimate)` |
| registerGovernanceRoutes | `/api/admin/v34/connectors` | `moduleRoute("connectors", handleV34Connectors)` |
| registerGovernanceRoutes | `/api/admin/v35/profile` | `moduleRoute("adaptive", handleV35Profile)` |
| registerGovernanceRoutes | `/api/admin/v35/adaptive` | `moduleRoute("adaptive", handleV35Adaptive)` |
| registerGovernanceRoutes | `/api/admin/v35/ui-mode` | `moduleRoute("adaptive", handleV35UIMode)` |
| registerGovernanceRoutes | `/api/admin/v37/extender` | `moduleRoute("extender", handleV37Extender)` |
| registerGovernanceRoutes | `/api/admin/v38/personas` | `moduleRoute("persona", handleV38Personas)` |
| registerGovernanceRoutes | `/api/admin/v38/persona/select` | `moduleRoute("persona", handleV38PersonaSelect)` |
| registerGovernanceRoutes | `/api/admin/v38/persona/current` | `moduleRoute("persona", handleV38PersonaCurrent)` |
| registerGovernanceRoutes | `/api/admin/v38/model-matrix` | `moduleRoute("persona", handleV38ModelMatrix)` |
| registerGovernanceRoutes | `/api/admin/v38/model-preheat` | `moduleRoute("persona", handleV38ModelPreheat)` |
| registerGovernanceRoutes | `/api/admin/v38/model-catalog` | `moduleRoute("persona", handleV38ModelCatalog)` |
| registerGovernanceRoutes | `/api/admin/v38/model-recommend` | `moduleRoute("persona", handleV38ModelRecommend)` |
| registerGovernanceRoutes | `/api/admin/v38/chainopt/status` | `moduleRoute("persona", handleV38ChainOptStatus)` |
| registerGovernanceRoutes | `/api/agent/shell` | `requireRole(handleAgentShell, "agent", "verifier", "admin", "global_admin")` |
| registerGovernanceRoutes | `/api/agent/intent` | `requireRole(handleAgentIntent, "agent", "verifier", "admin", "global_admin")` |
| registerGovernanceRoutes | `/api/agent/plan` | `requireRole(handleAgentPlan, "agent", "verifier", "admin", "global_admin", "team_lead", "user")` |
| registerGovernanceRoutes | `/api/agent/plan/run` | `requireRole(handleAgentPlanRun, "agent", "admin", "global_admin", "team_lead", "user")` |
| registerGovernanceRoutes | `/api/agent/capabilities` | `requireRole(handleAgentCapabilities, "agent", "verifier", "admin", "global_admin")` |
| registerGovernanceRoutes | `/api/admin/agent/tokens` | `requireRole(handleAgentTokens, "admin", "global_admin")` |
| registerGovernanceRoutes | `/api/admin/agent/tokens/revoke` | `requireRole(handleAgentTokensRevoke, "admin", "global_admin")` |
| registerI18nRoutes | `/api/i18n/bundle` | `handleI18nBundle` |
| registerI18nRoutes | `/api/i18n/t` | `handleI18nTranslate` |
| registerI18nRoutes | `/api/i18n/languages` | `handleI18nLanguages` |
| registerI18nRoutes | `/api/i18n/dashboard` | `handleI18nDashboard` |
| registerI18nRoutes | `/api/admin/i18n/reload` | `handleAdminI18nReload` |
| registerI18nRoutes | `/api/i18n/stream` | `handleI18nSSE` |
| registerOAuthRoutes | `/oauth/login` | `handleOAuthLogin` |
| registerOAuthRoutes | `/oauth/callback` | `handleOAuthCallback` |
| registerOAuthRoutes | `/oauth/logout` | `handleOAuthLogout` |
| registerOAuthRoutes | `/api/admin/oauth/status` | `handleOAuthStatus` |
