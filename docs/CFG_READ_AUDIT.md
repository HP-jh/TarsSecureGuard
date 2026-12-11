# 根包读 cfg 的持锁台账（自动生成，勿手改）

由 `python3 scripts/gen-cfg-read-audit.py --write` 生成；`check.sh` 3.56 步只校验不新增无锁读。

汇总：读 `cfg` 的函数 **116** 个 —— 持锁 **92**、构建期 **8**、**无锁 16**。

## 无锁读（迁移到 cfgSnapshot 的目标）

| 文件 | 函数 | 读点 |
| --- | --- | --- |
| `adapt.go` | `applyModuleStates` | 2 |
| `boot.go` | `runGateway` | 3 |
| `device.go` | `discoverLocal` | 1 |
| `dynamic_def.go` | `initDynadef` | 3 |
| `installroots.go` | `resolveInstallDataRoots` | 2 |
| `knowledge_base.go` | `deriveSystemKey` | 1 |
| `mcp.go` | `callExternalMCPOpt` | 3 |
| `mcp.go` | `externalServerNames` | 1 |
| `model_alias.go` | `initModelAliases` | 2 |
| `models.go` | `allCloudCfgs` | 5 |
| `modules.go` | `setModuleEnabled` | 1 |
| `mtls.go` | `NewMTLSManager` | 1 |
| `mtls.go` | `mtlsFilesPresent` | 2 |
| `semantic_guard.go` | `sgCachePut` | 2 |
| `server.go` | `configureServerMTLS` | 2 |
| `web.go` | `serperSearch` | 1 |

## 持锁读（已一致，无需迁移）

| 文件 | 函数 | 读点 |
| --- | --- | --- |
| `adapt.go` | `handleV35Profile` | 7 |
| `adapt.go` | `handleV35UIMode` | 1 |
| `adapt.go` | `profileTargetStates` | 1 |
| `adapt.go` | `uiMode` | 1 |
| `adapters.go` | `v32RespCacheEnabled` | 1 |
| `adapters.go` | `v32RespCacheMax` | 1 |
| `adapters.go` | `v32RespCacheTTL` | 1 |
| `agents.go` | `customAgentList` | 1 |
| `agents.go` | `directConfigSummary` | 2 |
| `audit_log.go` | `auditLog` | 1 |
| `audit_v2.go` | `auditV2SweepLocked` | 1 |
| `auth.go` | `gatewayAPIKey` | 2 |
| `auth.go` | `isFirstRun` | 4 |
| `auth.go` | `userFromRequest` | 1 |
| `capabilities.go` | `handleV33Capabilities` | 5 |
| `capabilities.go` | `v33AutoReroute` | 2 |
| `capabilities.go` | `v33CapsOverride` | 2 |
| `chain_risk.go` | `chainRiskWarn` | 2 |
| `challenge.go` | `challengeEnabled` | 2 |
| `challenge.go` | `shadowFieldsEnabled` | 2 |
| `circuit.go` | `v32CircuitDefaults` | 1 |
| `connectors.go` | `connectorInstances` | 1 |
| `connectors.go` | `handleV34Connectors` | 2 |
| `csp.go` | `applyCSPHeaders` | 1 |
| `csp.go` | `generateCSPPolicy` | 1 |
| `csp.go` | `handleAdminCSPStatus` | 1 |
| `csp.go` | `handleAdminCSPUpdate` | 5 |
| `custom_tools.go` | `customToolList` | 1 |
| `defense_ladder.go` | `defenseControls` | 14 |
| `direct.go` | `currentDirectTransport` | 2 |
| `dlp.go` | `dlpEnabled` | 2 |
| `firewall_driver.go` | `banDuration` | 1 |
| `firewall_driver.go` | `firewallLockEnabled` | 2 |
| `firewall_driver.go` | `firewallPolicy` | 1 |
| `firewall_driver.go` | `firewallReconcile` | 1 |
| `gatekeeper.go` | `cfgAuditRetention` | 1 |
| `gatekeeper.go` | `gatekeeperEnabled` | 2 |
| `gatekeeper.go` | `gatekeeperRules` | 1 |
| `guard_rust.go` | `rustGuardEnabled` | 1 |
| `guardsupport.go` | `configModuleExplicit` | 2 |
| `guardsupport.go` | `setModuleState` | 3 |
| `handlers.go` | `handleConfig` | 10 |
| `handlers.go` | `handleOnboardingAPIKey` | 1 |
| `handlers.go` | `handleOnboardingDemo` | 7 |
| `handlers.go` | `statusPayload` | 1 |
| `mesh_http.go` | `meshEnabled` | 1 |
| `mesh_http.go` | `meshIdentity` | 4 |
| `middleware_http.go` | `setSecurityHeaders` | 2 |
| `oauth.go` | `oauthConfig` | 1 |
| `perm_tier.go` | `permTierRisks` | 1 |
| `perm_tier.go` | `permTierSnapshot` | 1 |
| `perm_tier.go` | `serverBounds` | 1 |
| `perm_tier.go` | `serverFloorOf` | 1 |
| `persona.go` | `applyPersona` | 4 |
| `persona.go` | `currentPersona` | 1 |
| `persona.go` | `handleV38PersonaCurrent` | 1 |
| `persona.go` | `scanModelMatrix` | 4 |
| `persona.go` | `writePersonaMemory` | 1 |
| `provider_registry.go` | `providerAPIKey` | 1 |
| `provider_registry.go` | `providerEffectiveModels` | 1 |
| `provider_registry.go` | `providerEffectiveURL` | 1 |
| `provider_registry.go` | `providerEnabled` | 1 |
| `rate_limit_global.go` | `rateLimitMaxDynamic` | 1 |
| `rate_limit_global.go` | `rateLimitWindowDynamic` | 1 |
| `sec_profile.go` | `handleSecProfile` | 6 |
| `sec_profile.go` | `secOverrides` | 1 |
| `sec_profile.go` | `secProfileMode` | 1 |
| `sec_profile.go` | `secProfileName` | 1 |
| `security_360.go` | `handleSecurity360MCPServers` | 1 |
| `security_360.go` | `handleSecurity360MCPValidate` | 3 |
| `security_360.go` | `handleSecurity360Summary` | 2 |
| `security_360.go` | `scanACL` | 1 |
| `security_360.go` | `scanConfigSecurity` | 3 |
| `security_360.go` | `scanMCPSecurity` | 1 |
| `security_360.go` | `scanWAF` | 1 |
| `stability.go` | `RefreshHotConstants` | 3 |
| `tenant.go` | `auditLogT` | 1 |
| `tenant.go` | `identityFromRequest` | 2 |
| `tenant.go` | `knownBackends` | 3 |
| `token_meter.go` | `pricingFor` | 3 |
| `tools.go` | `initTools` | 2 |
| `tripwire_bridge.go` | `tripwireEnabled` | 2 |
| `update_cli.go` | `applyUpdateSigPolicy` | 2 |
| `waf.go` | `piiMaskEnabled` | 1 |
| `waf.go` | `piiMaskLevel` | 1 |
| `waf.go` | `wafEnabled` | 1 |
| `waf.go` | `wafScannedHeaderList` | 1 |
| `waf.go` | `wafStrict` | 1 |
| `web.go` | `webSearch` | 2 |
| `whitelist.go` | `wlDefaultKeyAllowed` | 1 |
| `whitelist.go` | `wlRollbackKind` | 2 |
| `whitelist.go` | `wlSnapshotEntries` | 2 |

## 构建期读（单线程，由 loadConfig 出口发布兜住）

- `config.go` `loadConfig`（38 处）
- `config.go` `resolvePaths`（9 处）
- `config.go` `saveConfig`（1 处）
- `config.go` `validateAndCorrectConfig`（16 处）
- `modules.go` `applyModulesFromConfig`（4 处）
- `tenant.go` `applyTenantsFromLoad`（5 处）
- `whitelist.go` `enforceDefaultKeyChannel`（4 处）
- `whitelist.go` `wlValidateOnLoad`（3 处）
