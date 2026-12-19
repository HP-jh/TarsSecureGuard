# 根包结构账本（自动生成，请勿手改）

> 由 `scripts/gen-layer-map.py --write` 从根包的非测试 `.go` 生成；`check.sh` 3.9 步
> 校验本文件与代码一致。要改结构先改代码，再跑一次 `--write`，让改动出现在 diff 里。
> 分层方案（哪层搬什么、按什么顺序、怎么验收）不在这里，见
> `docs/adr/0012-root-layering-plan.md`。

> 结构快照（门禁校验，改结构后跑 `python3 scripts/gen-layer-map.py --write`）：文件 208 · 顶层 var 488 · init 5 · 行数 57244（行数只记录不校验）

## 一、为什么不能按文件搬

第四节逐文件画像里有一列“顶层符号被外部引用”。看它就会发现：**除几个空壳
`build_profile_*` 文件和一个测试辅助外，没有一个文件的符号只在自己文件里出现**。
也就是说，搬走任何一个文件，都得连带把被引用的未导出符号导出，或把引用方一起搬。
这就是拆包只能按“符号批次＋同组搬迁”切、不能按文件挪的证据。

判读方法：

- **被引用数为 0** → 理论上可整文件搬（当前只有空壳 build profile 与一个测试辅助）；
- **被引用数高、顶层 var 也多** → 既像状态持有者又像公共设施，是拆包最难的部分；
- **含 init()** → 搬迁会改变启动顺序（Go 按包依赖拓扑初始化），先看第二节。

## 二、启动副作用：init() 各做什么

**`adapters_cache.go`**

```go
	for i := range respShards {
		respShards[i].cache = map[string]*respEntry{}
	}
```

**`agent_intent.go`**

```go
 initCapKey()
```

**`firewall_driver.go`**

```go
	// 启动即生成实例 ID（8 位随机 hex），进程重启后变化；同机多实例互不冲突
	b := make([]byte, 4)
	if _, err := crand.Read(b); err != nil {
		n := time.Now().UnixNano()
		for i := 0; i < 4; i++ {
			b[i] = byte(n >> (uint(i) * 8))
		}
	}
```

**`mcp_pin.go`**

```go
 mcpFetchToolsFn = mcpFetchTools
```

**`secret_mask.go`**

```go
	// 配置快照来源：调用时才序列化，init 期 cfg 尚未加载也没关系
	secret.SetSource(func() []byte {
		cfgMu.RLock()
		defer cfgMu.RUnlock()
		b, err := json.Marshal(cfg)
		if err != nil {
			return nil
		}
```

搬迁任何含 init() 的文件前，先确认它注册的东西有没有被别人在启动期依赖。
否则会撞上最难查的一类回归：能编译、能跑测试，只是启动顺序变了。

## 三、跨文件共享的包级状态

只列被 ≥2 个文件引用的顶层 var（只在自己文件里用的不算共享状态）。拆包时每个
都要有明确归属：放核心层、经访问器暴露，**不允许每层各持一份**。

| 状态 | 定义于 | 引用文件数 |
|---|---|---|
| `_` | `protocol_exec.go` | 164 |
| `cfg` | `runtime_globals.go` | 83 |
| `cfgMu` | `runtime_globals.go` | 68 |
| `version` | `runtime_globals.go` | 54 |
| `tools` | `tools.go` | 39 |
| `kb` | `knowledge_base.go` | 18 |
| `logs` | `runtime_globals.go` | 14 |
| `memory` | `runtime_globals.go` | 14 |
| `configPath` | `runtime_globals.go` | 9 |
| `httpClientShort` | `runtime_globals.go` | 7 |
| `hubMu` | `sidecar_hub.go` | 6 |
| `preg` | `provider_registry.go` | 6 |
| `allowedRoots` | `runtime_globals.go` | 5 |
| `dyna` | `dynamic_def.go` | 5 |
| `errStreamBlocked` | `llm_stream.go` | 5 |
| `guardMu` | `resource_guardian.go` | 5 |
| `httpClientLong` | `runtime_globals.go` | 5 |
| `modStates` | `modules.go` | 5 |
| `modelDir` | `runtime_globals.go` | 5 |
| `moduleRegistry` | `modules.go` | 5 |
| `startTime` | `runtime_globals.go` | 5 |
| `starting` | `runtime_globals.go` | 5 |
| `agentShell` | `agent_shell_http.go` | 4 |
| `frontendFS` | `embed.go` | 4 |
| `guardTier` | `resource_guardian.go` | 4 |
| `hubMods` | `sidecar_hub.go` | 4 |
| `llamaDir` | `runtime_globals.go` | 4 |
| `modMu` | `modules.go` | 4 |
| `sharedInfo` | `shared_info.go` | 4 |
| `wafBlocks` | `runtime_globals.go` | 4 |
| `wafLogMu` | `runtime_globals.go` | 4 |
| `agentKnownChecks` | `agent_plan_plan.go` | 3 |
| `anomaly` | `anomaly_score.go` | 3 |
| `builtInPersonas` | `persona.go` | 3 |
| `currentModel` | `runtime_globals.go` | 3 |
| `dataRoot` | `update_cli.go` | 3 |
| `installRoot` | `update_cli.go` | 3 |
| `mcpMarketplace` | `runtime_globals.go` | 3 |
| `modelLoadFuse` | `resource_guardian.go` | 3 |
| `noBrowser` | `browser.go` | 3 |

（共 82 个跨文件共享的顶层 var，此处只列前 40 个）

## 四、逐文件画像

| 文件 | 行数 | 顶层 var | init | 顶层符号被外部引用 |
|---|---|---|---|---|
| `security_external.go` | 992 | 4 | 0 | 3 |
| `model_library.go` | 959 | 12 | 0 | 12 |
| `chat.go` | 839 | 0 | 0 | 24 |
| `llm_stream.go` | 784 | 7 | 0 | 20 |
| `keypoint_orchestration.go` | 765 | 4 | 0 | 16 |
| `model_lib.go` | 761 | 7 | 0 | 14 |
| `protocol_exec.go` | 750 | 1 | 0 | 5 |
| `security_360.go` | 749 | 5 | 0 | 11 |
| `persona.go` | 741 | 1 | 0 | 10 |
| `handlers.go` | 738 | 4 | 0 | 24 |
| `mesh_task.go` | 719 | 4 | 0 | 11 |
| `observability.go` | 700 | 26 | 0 | 18 |
| `models.go` | 699 | 6 | 0 | 22 |
| `knowledge_markdown.go` | 689 | 0 | 0 | 4 |
| `defense_ladder.go` | 684 | 1 | 0 | 4 |
| `mindmap_http.go` | 681 | 4 | 0 | 14 |
| `mcp_discover.go` | 678 | 2 | 0 | 5 |
| `tools_registry.go` | 668 | 0 | 0 | 9 |
| `tier1.go` | 662 | 13 | 0 | 4 |
| `knowledge_base.go` | 652 | 3 | 0 | 15 |
| `mindmap_run.go` | 625 | 2 | 0 | 4 |
| `adapt.go` | 622 | 3 | 0 | 4 |
| `config.go` | 617 | 3 | 0 | 14 |
| `oauth.go` | 601 | 8 | 0 | 11 |
| `doctor.go` | 580 | 0 | 0 | 3 |
| `audit_v3.go` | 576 | 15 | 0 | 17 |
| `canvas_flow.go` | 559 | 2 | 0 | 11 |
| `lang_probe.go` | 550 | 4 | 0 | 2 |
| `agent_loop_http.go` | 543 | 1 | 0 | 14 |
| `i18n_engine.go` | 541 | 3 | 0 | 9 |
| `csp.go` | 536 | 5 | 0 | 5 |
| `gatekeeper.go` | 526 | 4 | 0 | 14 |
| `desktop_http.go` | 511 | 1 | 0 | 7 |
| `module_plugins.go` | 509 | 5 | 0 | 10 |
| `kb_graph3d.go` | 502 | 2 | 0 | 2 |
| `mindmap_kb.go` | 499 | 2 | 0 | 6 |
| `collab_http.go` | 493 | 5 | 0 | 9 |
| `audit_anchor_index.go` | 484 | 4 | 0 | 8 |
| `canvas_schedule.go` | 480 | 4 | 0 | 5 |
| `semantic_guard.go` | 445 | 7 | 0 | 21 |
| `collab_client_http.go` | 440 | 0 | 0 | 10 |
| `waf_scan.go` | 440 | 4 | 0 | 6 |
| `whitelist.go` | 440 | 5 | 0 | 6 |
| `canvas_http.go` | 435 | 0 | 0 | 8 |
| `modules.go` | 429 | 7 | 0 | 17 |
| `firewall_driver.go` | 420 | 6 | 1 | 9 |
| `client_bootstrap.go` | 416 | 1 | 0 | 10 |
| `tenant_config.go` | 409 | 4 | 0 | 5 |
| `agent_bridge_http.go` | 407 | 1 | 0 | 8 |
| `mesh_team.go` | 404 | 4 | 0 | 6 |
| `perm_tier.go` | 402 | 6 | 0 | 3 |
| `waf_rules.go` | 399 | 7 | 0 | 9 |
| `mcp_discover_probe.go` | 395 | 0 | 0 | 8 |
| `routes.go` | 393 | 0 | 0 | 1 |
| `token_meter.go` | 393 | 7 | 0 | 8 |
| `capabilities.go` | 386 | 2 | 0 | 4 |
| `desktop_client.go` | 386 | 8 | 0 | 22 |
| `sidecar_hub.go` | 371 | 6 | 0 | 14 |
| `canvas_pipeline.go` | 369 | 0 | 0 | 6 |
| `agent_shell_http.go` | 363 | 1 | 0 | 11 |
| `extender.go` | 362 | 0 | 0 | 1 |
| `knowledge_merge.go` | 350 | 0 | 0 | 10 |
| `router.go` | 350 | 4 | 0 | 13 |
| `mcp_pin.go` | 349 | 5 | 1 | 4 |
| `shared_memory.go` | 346 | 3 | 0 | 12 |
| `mindmap_exec.go` | 344 | 2 | 0 | 8 |
| `provider_registry.go` | 339 | 2 | 0 | 14 |
| `protocol_translator.go` | 338 | 0 | 0 | 5 |
| `shared_info.go` | 335 | 4 | 0 | 11 |
| `mcp_stdio.go` | 326 | 0 | 0 | 2 |
| `middleware_http.go` | 326 | 0 | 0 | 2 |
| `voice_dictation.go` | 320 | 4 | 0 | 2 |
| `connectors.go` | 315 | 1 | 0 | 4 |
| `audit_v2.go` | 311 | 3 | 0 | 7 |
| `mesh_http.go` | 310 | 6 | 0 | 12 |
| `dynamic_def.go` | 305 | 2 | 0 | 12 |
| `canvas_modules.go` | 302 | 1 | 0 | 7 |
| `plugin_contract.go` | 300 | 4 | 0 | 7 |
| `chat_policy_exec.go` | 293 | 5 | 0 | 10 |
| `hardware.go` | 292 | 0 | 0 | 3 |
| `mcp.go` | 292 | 0 | 0 | 4 |
| `pii_response.go` | 289 | 3 | 0 | 8 |
| `sidecar_lifecycle.go` | 287 | 0 | 0 | 1 |
| `circuit.go` | 284 | 2 | 0 | 6 |
| `resource_guardian.go` | 284 | 8 | 0 | 11 |
| `web.go` | 282 | 2 | 0 | 4 |
| `waf.go` | 280 | 12 | 0 | 10 |
| `sec_profile.go` | 279 | 0 | 0 | 2 |
| `agent_intent.go` | 277 | 3 | 1 | 8 |
| `model_policy.go` | 273 | 0 | 0 | 10 |
| `adapters_cache.go` | 272 | 6 | 1 | 9 |
| `anomaly_score.go` | 269 | 1 | 0 | 7 |
| `update_cli.go` | 267 | 2 | 0 | 9 |
| `mtls.go` | 254 | 0 | 0 | 4 |
| `ip_rep.go` | 253 | 2 | 0 | 10 |
| `pool.go` | 249 | 9 | 0 | 10 |
| `adapters_provider.go` | 248 | 0 | 0 | 3 |
| `rate_limit.go` | 247 | 4 | 0 | 6 |
| `sidecar_http.go` | 238 | 1 | 0 | 7 |
| `i18n_bundles.go` | 237 | 1 | 0 | 1 |
| `adapters_request.go` | 235 | 0 | 0 | 4 |
| `stability.go` | 232 | 4 | 0 | 8 |
| `canvas_compile.go` | 231 | 0 | 0 | 2 |
| `context_mcp.go` | 229 | 2 | 0 | 7 |
| `tools_allowlist.go` | 225 | 3 | 0 | 3 |
| `model_library_http.go` | 223 | 0 | 0 | 5 |
| `mesh_profile_http.go` | 211 | 0 | 0 | 4 |
| `chat_route.go` | 207 | 1 | 0 | 7 |
| `scoreboard.go` | 204 | 3 | 0 | 5 |
| `clientlauncher.go` | 203 | 2 | 0 | 7 |
| `agent_bridge_mesh.go` | 199 | 1 | 0 | 2 |
| `chat_stream_exec.go` | 199 | 0 | 0 | 1 |
| `tenant_audit_view.go` | 199 | 0 | 0 | 5 |
| `tenant_identity.go` | 198 | 2 | 0 | 8 |
| `tools.go` | 198 | 2 | 0 | 12 |
| `chain_opt.go` | 191 | 6 | 0 | 6 |
| `adapters_response.go` | 187 | 0 | 0 | 6 |
| `custom_tools.go` | 187 | 1 | 0 | 5 |
| `mesh_discover_http.go` | 187 | 0 | 0 | 3 |
| `guard_events.go` | 185 | 4 | 0 | 3 |
| `boot.go` | 184 | 0 | 0 | 1 |
| `config_schema.go` | 184 | 2 | 0 | 3 |
| `av_compat.go` | 183 | 2 | 0 | 4 |
| `tenant_quota.go` | 183 | 5 | 0 | 9 |
| `pii_response_json.go` | 182 | 1 | 0 | 1 |
| `mesh_discovery.go` | 180 | 3 | 0 | 12 |
| `agents.go` | 172 | 0 | 0 | 7 |
| `runtime_ops.go` | 172 | 0 | 0 | 5 |
| `ws_events.go` | 167 | 4 | 0 | 3 |
| `guardsupport.go` | 166 | 4 | 0 | 15 |
| `challenge.go` | 159 | 2 | 0 | 6 |
| `auth.go` | 153 | 0 | 0 | 8 |
| `semantic_guard_chain.go` | 149 | 1 | 0 | 2 |
| `tripwire_bridge.go` | 149 | 0 | 0 | 6 |
| `agent_plan_plan.go` | 140 | 1 | 0 | 2 |
| `self_protect.go` | 140 | 4 | 0 | 7 |
| `oauth_jwt.go` | 133 | 1 | 0 | 2 |
| `dlp.go` | 127 | 0 | 0 | 2 |
| `agent_intent_http.go` | 126 | 0 | 0 | 5 |
| `agent_plan_adapters.go` | 126 | 0 | 0 | 5 |
| `sidecar_transport.go` | 121 | 0 | 0 | 5 |
| `self_protect_windows.go` | 118 | 8 | 0 | 2 |
| `chain_risk.go` | 116 | 3 | 0 | 5 |
| `config_effective.go` | 115 | 0 | 0 | 1 |
| `graceful.go` | 115 | 1 | 0 | 1 |
| `config_view.go` | 107 | 1 | 0 | 2 |
| `i18n_ws.go` | 105 | 1 | 0 | 4 |
| `admin_scope.go` | 103 | 0 | 0 | 2 |
| `intent_drift.go` | 103 | 2 | 0 | 1 |
| `policy_bridge.go` | 101 | 0 | 0 | 3 |
| `chat_playground.go` | 100 | 2 | 0 | 2 |
| `agent_plan_run.go` | 99 | 0 | 0 | 2 |
| `semantic_guard_degrade.go` | 98 | 1 | 0 | 1 |
| `lock_tiers.go` | 96 | 1 | 0 | 3 |
| `audit_log.go` | 95 | 1 | 0 | 2 |
| `mesh_api.go` | 94 | 0 | 0 | 2 |
| `sec_headers.go` | 94 | 2 | 0 | 2 |
| `authz_decide.go` | 92 | 1 | 0 | 3 |
| `runtime_globals.go` | 92 | 35 | 0 | 35 |
| `direct.go` | 86 | 0 | 0 | 2 |
| `model_alias.go` | 86 | 1 | 0 | 2 |
| `av_compat_windows.go` | 85 | 1 | 0 | 1 |
| `security_360_actions.go` | 85 | 0 | 0 | 2 |
| `path_guard.go` | 82 | 0 | 0 | 1 |
| `agent_plan_llm.go` | 78 | 0 | 0 | 3 |
| `desktop_window.go` | 77 | 0 | 0 | 2 |
| `keypoint_http.go` | 77 | 0 | 0 | 1 |
| `host_guard.go` | 76 | 0 | 0 | 1 |
| `device.go` | 75 | 0 | 0 | 3 |
| `keypoint_apply.go` | 73 | 0 | 0 | 4 |
| `tenant_http.go` | 73 | 0 | 0 | 3 |
| `tools_mindmap.go` | 73 | 0 | 0 | 1 |
| `chat_guard.go` | 72 | 0 | 0 | 4 |
| `build_profile.go` | 70 | 1 | 0 | 4 |
| `syslog.go` | 70 | 0 | 0 | 7 |
| `server.go` | 65 | 0 | 0 | 3 |
| `sidecar_hub_unix.go` | 60 | 0 | 0 | 2 |
| `secret_mask.go` | 59 | 0 | 1 | 7 |
| `config_alias.go` | 57 | 0 | 0 | 45 |
| `guard_rust.go` | 55 | 1 | 0 | 2 |
| `llm_io.go` | 54 | 3 | 0 | 2 |
| `rate_limit_global.go` | 54 | 0 | 0 | 2 |
| `mcp_pin_http.go` | 49 | 0 | 0 | 2 |
| `stages.go` | 47 | 1 | 0 | 1 |
| `config_store.go` | 43 | 1 | 0 | 2 |
| `ssrf_guard.go` | 42 | 0 | 0 | 3 |
| `main.go` | 39 | 0 | 0 | 0 |
| `self_protect_unix.go` | 39 | 0 | 0 | 2 |
| `frontend_assets.go` | 35 | 1 | 0 | 1 |
| `installroots.go` | 34 | 0 | 0 | 1 |
| `sidecar_hub_windows.go` | 33 | 0 | 0 | 2 |
| `maxbytes.go` | 32 | 0 | 0 | 1 |
| `logging.go` | 28 | 0 | 0 | 3 |
| `memory.go` | 28 | 0 | 0 | 2 |
| `adapters.go` | 27 | 0 | 0 | 0 |
| `tenant.go` | 25 | 0 | 0 | 0 |
| `drift_bridge.go` | 24 | 0 | 0 | 1 |
| `kingdom_status.go` | 23 | 0 | 0 | 1 |
| `browser.go` | 21 | 2 | 0 | 3 |
| `secret_mask_test_helpers.go` | 18 | 0 | 0 | 0 |
| `platform_shim.go` | 11 | 0 | 0 | 1 |
| `av_compat_other.go` | 10 | 0 | 0 | 1 |
| `runtime_status.go` | 9 | 0 | 0 | 1 |
| `build_profile_sensor.go` | 8 | 0 | 0 | 0 |
| `build_profile_default.go` | 7 | 0 | 0 | 0 |
| `build_profile_full.go` | 7 | 0 | 0 | 0 |
| `build_profile_node.go` | 7 | 0 | 0 | 0 |
| `embed.go` | 7 | 1 | 0 | 1 |

## 五、账本的维护规则

- **文件数 / 顶层 var 数 / init 数** 由门禁校验：结构变了就必须重新生成，改动会
  出现在 diff 里，评审看得见“这个文件又多了 3 个全局变量”。
- **行数** 只记录不校验：根包每天都在长行数，拿它当红线只会制造误报。
- 拆包进行中，本账本的数字应当**单调下降**；某一刀跑完数字没降，说明那一刀没真拆。
