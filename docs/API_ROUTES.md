# 路由索引（自动生成，请勿手改）

> 本文件由 `scripts/gen-route-index.py` 从 `routes.go` 生成，`scripts/check.sh` 会校验它与代码一致。
> 要改路由：先改 `routes.go`，再跑一次生成脚本。手改本文件会在门禁里直接失败。

共 240 条路由，按注册函数分组。方法约束在各处理器内部实现（`kernel.RequireMethod`），
本索引不做方法推断——宁可少写，也不写错。

## registerRoutes

| 路径 | 处理器 |
|---|---|
| `/api/collab/clients` | `collabGuard(handleCollabClients)` |
| `/api/collab/clients/revoke` | `collabWrite(handleCollabClientsRevoke)` |
| `/api/collab/dispatch` | `collabGuard(guardRoles("/api/collab/dispatch", handleCollabDispatch, "admin", "global_admin", "team_lead", "user"))` |
| `/api/collab/tasks` | `collabGuard(handleCollabTasks)` |
| `/api/collab/client/heartbeat` | `collabClientGuard(handleCollabClientHeartbeat)` |
| `/api/collab/client/inbox` | `collabClientGuard(handleCollabClientInbox)` |
| `/api/collab/client/claim` | `collabClientGuard(handleCollabClientClaim)` |
| `/api/collab/client/result` | `collabClientGuard(handleCollabClientResult)` |
| `/api/collab/client/agent/run` | `collabClientGuard(handleCollabClientAgentRun)` |

## registerDesktopRoutes

| 路径 | 处理器 |
|---|---|
| `/api/desktop/bootstrap` | `handleDesktopBootstrap` |
| `/api/desktop/wake` | `handleDesktopWake` |
| `/api/desktop/startup` | `handleDesktopStartup` |
| `/api/desktop/pair` | `handleDesktopPair` |
| `/api/identity/me` | `handleIdentityMe` |
| `/api/identity/profile` | `handleIdentityProfile` |
| `/api/admin/users` | `guardRoles("/api/admin/users", handleAdminUsers, "admin", "global_admin")` |
| `/api/admin/security/key` | `guardRoles("/api/admin/security/key", handleSecurityKey, "admin", "global_admin")` |
| `/api/admin/desktop/pairing` | `guardRoles("/api/admin/desktop/pairing", handleDesktopPairingCreate, "admin", "global_admin")` |

## registerFrontendRoutes

| 路径 | 处理器 |
|---|---|
| `/` | `handleFrontend` |
| `/health` | `handleHealth` |
| `/ws/events` | `handleWSEvents` |
| `/api/status` | `handleStatus` |
| `/api/stats` | `moduleRoute("stats", handleStats)` |
| `/api/stats/history` | `moduleRoute("stats", handleStatsHistory)` |
| `/api/search` | `moduleRoute("webSearch", handleSearch)` |
| `/api/feishu/` | `handleFeishu` |
| `/api/admin/kingdom/status` | `handleKingdomStatus` |

## registerMeshRoutes

| 路径 | 处理器 |
|---|---|
| `/api/mesh/status` | `moduleRoute("mesh", handleMeshStatus)` |
| `/api/mesh/schedule` | `moduleRoute("mesh", handleMeshSchedule)` |

## registerOnboardingRoutes

| 路径 | 处理器 |
|---|---|
| `/api/client/bootstrap` | `handleClientBootstrap` |
| `/api/onboarding/status` | `handleOnboardingStatus` |
| `/api/onboarding/apikey` | `handleOnboardingAPIKey` |
| `/api/onboarding/demo` | `handleOnboardingDemo` |
| `/api/onboarding/complete` | `handleOnboardingComplete` |

## registerChatRoutes

| 路径 | 处理器 |
|---|---|
| `/api/chat/completions` | `moduleRoute("chatApi", handleChat)` |
| `/api/chat/test` | `moduleRoute("chatApi", handleChatTest)` |
| `/api/chat/test/history` | `moduleRoute("chatApi", handleChatTestHistory)` |
| `/api/urgent/chat` | `moduleRoute("urgentChat", handleUrgent)` |
| `/v1/` | `moduleRoute("chatApi", handleV1)` |
| `/v1` | `moduleRoute("chatApi", handleV1Root)` |
| `/v1/messages` | `moduleRoute("chatApi", handleV1AnthropicMessages)` |
| `/v1beta/models/` | `moduleRoute("chatApi", handleV1BetaGeminiGenerate)` |

## registerLocalModelRoutes

| 路径 | 处理器 |
|---|---|
| `/api/models` | `handleModels` |
| `/api/admin/models` | `moduleRoute("localModels", handleModels)` |
| `/api/admin/models/start` | `moduleRoute("localModels", handleModelStart)` |
| `/api/admin/models/stop` | `moduleRoute("localModels", handleModelStop)` |
| `/api/admin/models/status` | `moduleRoute("localModels", handleModelStatus)` |
| `/api/admin/device` | `handleDevice` |
| `/api/admin/device/scan` | `handleDeviceScan` |
| `/api/admin/model/download` | `moduleRoute("modelDownload", handleModelDownload)` |
| `/api/admin/model/download/status` | `moduleRoute("modelDownload", handleModelDownloadStatus)` |
| `/api/admin/models/open` | `moduleRoute("localModels", handleOpenModels)` |
| `/api/admin/fallback/status` | `handleFallback` |
| `/api/admin/model-library` | `moduleRoute("modelLibrary", handleModelLibrary)` |
| `/api/admin/model-library/status` | `moduleRoute("modelLibrary", handleModelLibraryStatus)` |
| `/api/admin/model-library/refresh` | `moduleRoute("modelLibrary", handleModelLibraryRefresh)` |
| `/api/admin/model-library/check` | `moduleRoute("modelLibrary", handleModelLibraryCheck)` |
| `/api/admin/gateway-policy` | `handleGatewayPolicy` |

## registerSecurityRoutes

| 路径 | 处理器 |
|---|---|
| `/api/admin/security/status` | `handleSecurity360Summary` |
| `/api/admin/security/waf-logs` | `handleWAFLogs` |
| `/api/admin/security/decisions` | `handleGuardEvents` |
| `/api/admin/security/scan` | `handleSecurity360Scan` |
| `/api/admin/security/external/status` | `handleSecurityExternalStatus` |
| `/api/admin/security/external/scan` | `handleSecurityExternalScan` |
| `/api/admin/security/threats` | `handleSecurity360Threats` |
| `/api/admin/security/anomaly` | `handleAnomalyStatus` |
| `/api/admin/security/resolve` | `handleSecurity360ResolveThreat` |
| `/api/admin/security/quarantine` | `handleSecurity360Quarantine` |
| `/api/admin/security/quarantine/restore` | `handleSecurity360QuarantineRestore` |
| `/api/admin/security/mcp/servers` | `handleSecurity360MCPServers` |
| `/api/admin/security/mcp/validate` | `handleSecurity360MCPValidate` |
| `/api/admin/mcp/discover/scan` | `moduleRoute("mcpDiscovery", guardRoles("/api/admin/mcp/discover/scan", handleMCPDiscoverScan, "admin", "global_admin"))` |
| `/api/admin/mcp/discover/list` | `moduleRoute("mcpDiscovery", guardRoles("/api/admin/mcp/discover/list", handleMCPDiscoverList, "admin", "global_admin"))` |
| `/api/admin/mcp/discover/install` | `moduleRoute("mcpDiscovery", guardRoles("/api/admin/mcp/discover/install", handleMCPDiscoverInstall, "admin", "global_admin"))` |
| `/api/admin/mcp/discover/test` | `moduleRoute("mcpDiscovery", guardRoles("/api/admin/mcp/discover/test", handleMCPDiscoverTest, "admin", "global_admin"))` |
| `/api/admin/mcp/discover/remove` | `moduleRoute("mcpDiscovery", guardRoles("/api/admin/mcp/discover/remove", handleMCPDiscoverRemove, "admin", "global_admin"))` |
| `/api/admin/mcp/pins` | `guardRoles("/api/admin/mcp/pins", handleMCPPinsStatus, "admin", "global_admin")` |
| `/api/admin/mcp/pins/approve` | `guardRoles("/api/admin/mcp/pins/approve", handleMCPPinsApprove, "admin", "global_admin")` |
| `/api/admin/security/profile` | `guardRoles("/api/admin/security/profile", handleSecProfile, "admin", "global_admin")` |
| `/api/admin/security/csp` | `handleAdminCSPStatus` |
| `/api/admin/security/csp/update` | `handleAdminCSPUpdate` |
| `/api/admin/security/csp/reports` | `handleAdminCSPReports` |
| `/api/admin/security/csp-report` | `handleCSPReport` |
| `/api/admin/tripwire/status` | `handleTripwireStatus` |
| `/api/admin/tripwire/scan` | `handleTripwireScan` |
| `/api/admin/limits/effective` | `guardRoles("/api/admin/limits/effective", handleEffectiveLimits, "admin", "global_admin")` |

## registerAdminOpsRoutes

| 路径 | 处理器 |
|---|---|
| `/api/admin/logs` | `handleLogs` |
| `/api/admin/audit-logs` | `handleAuditLogs` |
| `/api/admin/config` | `handleConfig` |
| `/api/admin/config/revert` | `handleConfigRevert` |
| `/api/admin/modules` | `handleModules` |
| `/api/admin/modules/settings` | `handleModuleSettings` |
| `/api/admin/modules/contract` | `handlePluginContract` |
| `/api/admin/hardware/assessment` | `moduleRoute("hardwareAdvisor", handleHardwareAssessment)` |
| `/api/admin/sidecar/status` | `moduleRoute("sidecarHub", handleSidecarStatus)` |
| `/api/admin/sidecar/reload` | `moduleRoute("sidecarHub", handleSidecarReload)` |
| `/api/ext/` | `moduleRoute("sidecarHub", handleSidecarProxy)` |
| `/api/admin/iprep/status` | `handleIPRepStatus` |
| `/api/admin/iprep/unban` | `handleIPRepUnban` |
| `/api/admin/router/status` | `handleRouterStatus` |
| `/api/admin/scoreboard` | `handleScoreBoard` |
| `/api/admin/guard/status` | `handleGuardStatus` |
| `/api/admin/defense/ladder` | `handleDefenseLadder` |
| `/api/admin/semantic/status` | `handleSemanticStatus` |
| `/api/admin/v32/auto-discovery/scan` | `moduleRoute("autoDiscovery", handleDiscoveryScan)` |
| `/api/admin/v32/auto-discovery/results` | `moduleRoute("autoDiscovery", handleDiscoveryResults)` |
| `/api/admin/shutdown` | `handleShutdown` |

## registerTenantRoutes

| 路径 | 处理器 |
|---|---|
| `/api/admin/tenants/status` | `handleTenantsStatus` |
| `/api/admin/whitelist/status` | `handleWhitelistStatus` |
| `/api/admin/audit/group-summary` | `handleAuditGroupSummary` |
| `/api/admin/v322/status` | `handleV322Status` |
| `/api/admin/audit/verify` | `handleAuditVerify` |
| `/api/admin/audit/export` | `handleAuditExport` |
| `/api/admin/audit/anchor/external` | `handleAuditExternalAnchor` |
| `/api/context/memory` | `moduleRoute("contextGov", handleSharedMemoryREST)` |
| `/api/context/info` | `moduleRoute("contextGov", handleSharedInfoREST)` |
| `/api/context/build` | `moduleRoute("contextGov", handleContextBuildREST)` |

## registerKnowledgeRoutes

| 路径 | 处理器 |
|---|---|
| `/api/kb/list` | `handleKBList` |
| `/api/kb/get` | `handleKBGet` |
| `/api/kb/setkey` | `handleKBSetKey` |
| `/api/kb/ingest` | `handleKBUnifiedIngest` |
| `/api/kb/query` | `handleKBUnifiedQuery` |
| `/api/kb/docs` | `handleKBUnifiedDocs` |
| `/api/kb/delete` | `handleKBUnifiedDelete` |
| `/api/kb/stats` | `handleKBUnifiedStats` |
| `/api/kb/reindex` | `handleKBUnifiedReindex` |
| `/api/kb/graph3d` | `handleKBGraph3D` |
| `/api/kb/graph3d/layout` | `handleKBGraph3DLayout` |
| `/api/kb/markdown/import` | `handleKBMarkdownImport` |
| `/api/kb/markdown/export` | `handleKBMarkdownExport` |
| `/api/obsidian/sync` | `obsidian.HandleSync` |
| `/api/obsidian/parse` | `obsidian.HandleParseNote` |
| `/api/voicecorrection/correct` | `voicecorrection.HandleCorrect` |
| `/api/voice/dictation/status` | `handleVoiceDictationStatus` |
| `/api/voice/dictation/apply` | `handleVoiceDictationApply` |

## registerInteropRoutes

| 路径 | 处理器 |
|---|---|
| `/api/v1/interop/receive-command` | `interop.HandleReceiveCommand` |
| `/api/v1/interop/events` | `interop.HandleEvents` |

## registerUpdateRoutes

| 路径 | 处理器 |
|---|---|
| `/api/admin/update/check` | `handleUpdateCheck` |
| `/api/admin/update/apply` | `handleUpdateApply` |
| `/api/admin/update/rollback` | `handleUpdateRollback` |
| `/api/admin/update/status` | `handleUpdateStatus` |
| `/api/admin/installer-info` | `handleInstallerInfo` |

## registerMarketRoutes

| 路径 | 处理器 |
|---|---|
| `/api/v1/mcp/ecosystem` | `handleMCPEcosystem` |
| `/api/v1/mcp/marketplace` | `mcpMarketplace.HandleList` |
| `/api/v1/mcp/marketplace/check-all` | `mcpMarketplace.HandleCheckAll` |
| `/api/v1/mcp/marketplace/` | `mcpMarketplace.HandleDispatch` |
| `/api/v1/mcp/community/sources` | `mcpCommunity.HandleSourcesList` |
| `/api/v1/mcp/community/sources/` | `mcpCommunity.HandleSourcesCreate` |
| `/api/v1/mcp/community/sources/delete/` | `mcpCommunity.HandleSourcesDelete` |
| `/api/v1/mcp/community/sources/refresh/` | `mcpCommunity.HandleSourceRefresh` |
| `/api/v1/mcp/community/refresh-all` | `mcpCommunity.HandleRefreshAll` |
| `/api/v1/mcp/community/packages` | `mcpCommunity.HandlePackagesList` |
| `/api/v1/mcp/community/packages/` | `mcpCommunity.HandlePackageDetail` |
| `/api/v1/mcp/community/packages/download/` | `mcpCommunity.HandlePackageDownload` |
| `/api/v1/mcp/community/packages/verify/` | `mcpCommunity.HandlePackageVerify` |
| `/mcp` | `moduleRoute("mcpExternal", handleMCP)` |

## registerToolAgentRoutes

| 路径 | 处理器 |
|---|---|
| `/api/agents/bridge` | `guardRoles("/api/agents/bridge", moduleRoute("agentBridge", handleAgentBridge), "admin", "global_admin", "team_lead", "user", "agent", "verifier")` |
| `/api/agents/bridge/run` | `guardRoles("/api/agents/bridge/run", moduleRoute("agentBridge", handleAgentBridgeRun), "admin", "global_admin", "team_lead", "user", "agent")` |
| `/api/agents/bridge/swarm` | `guardRoles("/api/agents/bridge/swarm", moduleRoute("agentBridge", handleAgentBridgeSwarm), "admin", "global_admin", "team_lead", "user", "agent")` |
| `/api/agents/bridge/config` | `guardRoles("/api/agents/bridge/config", moduleRoute("agentBridge", handleAgentBridgeConfig), "admin", "global_admin")` |
| `/api/agents/` | `moduleRoute("chatApi", handleAgent)` |
| `/api/agents` | `moduleRoute("chatApi", handleAgentList)` |
| `/api/chat/team` | `moduleRoute("chatApi", handleAgentTeam)` |
| `/api/tools/` | `moduleRoute("builtinTools", handleToolCall)` |
| `/api/agent/loop` | `moduleRoute("chatApi", handleAgentLoop)` |
| `/api/agent/loop/resume` | `moduleRoute("chatApi", handleAgentLoopResume)` |
| `/api/agent/plans` | `moduleRoute("chatApi", handleAgentPlans)` |
| `/api/mesh/card` | `handleMeshCard` |
| `/api/mesh/join` | `handleMeshJoin` |
| `/api/mesh/task` | `handleMeshTask` |
| `/api/mesh/members` | `handleMeshMembers` |
| `/api/mesh/discover` | `moduleRoute("mesh", handleMeshDiscover)` |
| `/api/mesh/discover/scan` | `moduleRoute("mesh", handleMeshDiscoverScan)` |
| `/api/mesh/trust` | `moduleRoute("mesh", handleMeshTrust)` |
| `/api/mesh/profile` | `moduleRoute("mesh", handleMeshProfile)` |
| `/api/mesh/access-key` | `moduleRoute("mesh", handleMeshAccessKey)` |
| `/api/mesh/notify/send` | `moduleRoute("mesh", handleTeamNotifySend)` |
| `/api/mesh/inbox` | `moduleRoute("mesh", handleTeamInbox)` |
| `/api/mesh/inbox/read` | `moduleRoute("mesh", handleTeamInboxRead)` |
| `/api/mesh/tasks` | `moduleRoute("mesh", handleMeshTasks)` |
| `/api/mesh/tasks/dispatch` | `moduleRoute("mesh", handleMeshTaskDispatch)` |
| `/api/mesh/tasks/receipt` | `moduleRoute("mesh", handleMeshTaskReceipt)` |
| `/api/mesh/tasks/verdict` | `moduleRoute("mesh", handleMeshTaskVerdict)` |

## registerObservabilityRoutes

| 路径 | 处理器 |
|---|---|
| `/metrics` | `handleMetrics` |
| `/api/admin/traces` | `handleTraces` |

## registerGovernanceRoutes

| 路径 | 处理器 |
|---|---|
| `/api/admin/v32/providers` | `moduleRoute("cloudModels", handleV32Providers)` |
| `/api/admin/v32/providers/probe` | `moduleRoute("cloudModels", handleV32ProvidersProbe)` |
| `/api/admin/v32/pool` | `moduleRoute("stats", handleV32Pool)` |
| `/api/admin/v32/pool/tune` | `handleV32PoolTune` |
| `/api/admin/runtime/languages` | `handleRuntimeLanguages` |
| `/api/admin/tools/catalog` | `handleToolsCatalog` |
| `/api/admin/kb/backup/export` | `handleKBBackupExport` |
| `/api/admin/mcp/status` | `handleAdminMCPStatus` |
| `/api/admin/v32/cache` | `moduleRoute("stats", handleV32Cache)` |
| `/api/admin/v33/capabilities` | `moduleRoute("capabilityHub", handleV33Capabilities)` |
| `/api/admin/v34/meter` | `moduleRoute("tokenMeter", handleV34Meter)` |
| `/api/v34/meter/estimate` | `moduleRoute("tokenMeter", handleV34MeterEstimate)` |
| `/api/admin/v34/connectors` | `moduleRoute("connectors", handleV34Connectors)` |
| `/api/admin/v35/profile` | `moduleRoute("adaptive", handleV35Profile)` |
| `/api/admin/v35/adaptive` | `moduleRoute("adaptive", handleV35Adaptive)` |
| `/api/admin/v35/ui-mode` | `moduleRoute("adaptive", handleV35UIMode)` |
| `/api/admin/v37/extender` | `moduleRoute("extender", handleV37Extender)` |
| `/api/admin/v38/personas` | `moduleRoute("persona", handleV38Personas)` |
| `/api/admin/v38/persona/select` | `moduleRoute("persona", handleV38PersonaSelect)` |
| `/api/admin/v38/persona/current` | `moduleRoute("persona", handleV38PersonaCurrent)` |
| `/api/admin/v38/model-matrix` | `moduleRoute("persona", handleV38ModelMatrix)` |
| `/api/admin/v38/model-preheat` | `moduleRoute("persona", handleV38ModelPreheat)` |
| `/api/admin/v38/model-catalog` | `moduleRoute("persona", handleV38ModelCatalog)` |
| `/api/admin/v38/model-recommend` | `moduleRoute("persona", handleV38ModelRecommend)` |
| `/api/admin/v38/chainopt/status` | `moduleRoute("persona", handleV38ChainOptStatus)` |
| `/api/admin/keypoints` | `moduleRoute("keypointOrchestration", handleKeypoints)` |
| `/api/admin/canvas` | `moduleRoute("keypointOrchestration", handleCanvas)` |
| `/api/admin/canvas/validate` | `moduleRoute("keypointOrchestration", handleCanvasValidate)` |
| `/api/admin/canvas/activate` | `moduleRoute("keypointOrchestration", handleCanvasActivate)` |
| `/api/admin/canvas/delete` | `moduleRoute("keypointOrchestration", handleCanvasDelete)` |
| `/api/admin/canvas/compile` | `moduleRoute("keypointOrchestration", handleCanvasCompile)` |
| `/api/agent/canvas/run` | `guardRoles("/api/agent/canvas/run", moduleRoute("keypointOrchestration", handleCanvasRun), "agent", "verifier", "admin", "global_admin", "team_lead", "user")` |
| `/api/mindmaps` | `guardRoles("/api/mindmaps", moduleRoute("mindmap", handleMindmapCollection), "admin", "global_admin", "team_lead", "user", "agent", "verifier")` |
| `/api/mindmaps/import` | `guardRoles("/api/mindmaps/import", moduleRoute("mindmap", handleMindmapImport), "admin", "global_admin", "team_lead", "user", "agent", "verifier")` |
| `/api/mindmaps/modules` | `guardRoles("/api/mindmaps/modules", moduleRoute("mindmap", handleMindmapModules), "admin", "global_admin", "team_lead", "user", "agent", "verifier")` |
| `/api/mindmaps/` | `guardRoles("/api/mindmaps/", moduleRoute("mindmap", handleMindmapItem), "admin", "global_admin", "team_lead", "user", "agent", "verifier")` |
| `/api/agent/shell` | `guardRoles("/api/agent/shell", handleAgentShell, "agent", "verifier", "admin", "global_admin")` |
| `/api/agent/intent` | `guardRoles("/api/agent/intent", handleAgentIntent, "agent", "verifier", "admin", "global_admin")` |
| `/api/agent/plan` | `guardRoles("/api/agent/plan", handleAgentPlan, "agent", "verifier", "admin", "global_admin", "team_lead", "user")` |
| `/api/agent/plan/run` | `guardRoles("/api/agent/plan/run", handleAgentPlanRun, "agent", "admin", "global_admin", "team_lead", "user")` |
| `/api/agent/capabilities` | `guardRoles("/api/agent/capabilities", handleAgentCapabilities, "agent", "verifier", "admin", "global_admin")` |
| `/api/admin/agent/tokens` | `guardRoles("/api/admin/agent/tokens", handleAgentTokens, "admin", "global_admin")` |
| `/api/admin/agent/tokens/revoke` | `guardRoles("/api/admin/agent/tokens/revoke", handleAgentTokensRevoke, "admin", "global_admin")` |

## registerI18nRoutes

| 路径 | 处理器 |
|---|---|
| `/api/i18n/bundle` | `handleI18nBundle` |
| `/api/i18n/t` | `handleI18nTranslate` |
| `/api/i18n/languages` | `handleI18nLanguages` |
| `/api/i18n/dashboard` | `handleI18nDashboard` |
| `/api/admin/i18n/reload` | `handleAdminI18nReload` |
| `/api/i18n/stream` | `handleI18nSSE` |

## registerOAuthRoutes

| 路径 | 处理器 |
|---|---|
| `/oauth/login` | `handleOAuthLogin` |
| `/oauth/callback` | `handleOAuthCallback` |
| `/oauth/logout` | `handleOAuthLogout` |
| `/api/admin/oauth/status` | `handleOAuthStatus` |

## registerClientRoutes

| 路径 | 处理器 |
|---|---|
| `/api/admin/selfprotect/status` | `handleSelfProtectStatus` |
| `/api/admin/av-compat/status` | `handleAVCompatStatus` |
