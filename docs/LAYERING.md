# 根包结构账本（自动生成，请勿手改）

> 由 `scripts/gen-layer-map.py --write` 从根包的非测试 `.go` 生成；`check.sh` 3.9 步
> 校验本文件与代码一致。要改结构先改代码，再跑一次 `--write`，让改动出现在 diff 里。
> 分层方案（哪层搬什么、按什么顺序、怎么验收）不在这里，见
> `docs/adr/0012-root-layering-plan.md`。

> 结构快照（门禁校验，改结构后跑 `python3 scripts/gen-layer-map.py --write`）：文件 159 · 顶层 var 398 · init 6 · 行数 39224（行数只记录不校验）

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

**`adapters.go`**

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

**`rate_limit.go`**

```go
	// 独立定时清理：每 5 分钟清理 30 分钟未活跃的桶，防 map 无限增长
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			now := time.Now()
			cutoff := now.Add(-30 * time.Minute)
			rlBucketMu.Lock()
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
| `cfg` | `runtime_globals.go` | 59 |
| `cfgMu` | `runtime_globals.go` | 39 |
| `version` | `runtime_globals.go` | 38 |
| `mu` | `runtime_globals.go` | 26 |
| `tools` | `tools.go` | 26 |
| `logs` | `runtime_globals.go` | 14 |
| `memory` | `runtime_globals.go` | 12 |
| `kb` | `knowledge_base.go` | 11 |
| `configPath` | `runtime_globals.go` | 8 |
| `httpClientShort` | `runtime_globals.go` | 7 |
| `preg` | `provider_registry.go` | 6 |
| `allowedRoots` | `runtime_globals.go` | 5 |
| `dyna` | `dynamic_def.go` | 5 |
| `guardMu` | `resource_guardian.go` | 5 |
| `modStates` | `modules.go` | 5 |
| `modelDir` | `runtime_globals.go` | 5 |
| `startTime` | `runtime_globals.go` | 5 |
| `agentShell` | `agent_shell_http.go` | 4 |
| `dataRoot` | `update_cli.go` | 4 |
| `guardTier` | `resource_guardian.go` | 4 |
| `httpClientLong` | `runtime_globals.go` | 4 |
| `installRoot` | `update_cli.go` | 4 |
| `llamaDir` | `runtime_globals.go` | 4 |
| `modMu` | `modules.go` | 4 |
| `moduleRegistry` | `modules.go` | 4 |
| `sharedInfo` | `shared_info.go` | 4 |
| `starting` | `runtime_globals.go` | 4 |
| `wafBlocks` | `runtime_globals.go` | 4 |
| `wafLogs` | `runtime_globals.go` | 4 |
| `agentKnownChecks` | `agent_plan_plan.go` | 3 |
| `anomaly` | `anomaly_score.go` | 3 |
| `currentModel` | `runtime_globals.go` | 3 |
| `downloadClient` | `runtime_globals.go` | 3 |
| `frontendFS` | `embed.go` | 3 |
| `modelLoadFuse` | `resource_guardian.go` | 3 |
| `sgStats` | `semantic_guard.go` | 3 |
| `chainSensitiveReads` | `chain_risk.go` | 2 |
| `failReq` | `runtime_globals.go` | 2 |
| `fetchClient` | `runtime_globals.go` | 2 |
| `ggufModels` | `models.go` | 2 |

（共 65 个跨文件共享的顶层 var，此处只列前 40 个）

## 四、逐文件画像

| 文件 | 行数 | 顶层 var | init | 顶层符号被外部引用 |
|---|---|---|---|---|
| `waf.go` | 1317 | 24 | 0 | 13 |
| `tenant.go` | 961 | 8 | 0 | 24 |
| `adapters.go` | 931 | 6 | 1 | 6 |
| `sidecar_hub.go` | 927 | 7 | 0 | 8 |
| `tools.go` | 800 | 2 | 0 | 9 |
| `config.go` | 777 | 3 | 0 | 24 |
| `persona.go` | 776 | 1 | 0 | 13 |
| `model_lib.go` | 761 | 7 | 0 | 6 |
| `security_360.go` | 749 | 5 | 0 | 9 |
| `chat.go` | 745 | 0 | 0 | 20 |
| `observability.go` | 690 | 24 | 0 | 17 |
| `models.go` | 681 | 5 | 0 | 23 |
| `handlers.go` | 661 | 4 | 0 | 22 |
| `tier1.go` | 661 | 13 | 0 | 4 |
| `defense_ladder.go` | 642 | 1 | 0 | 4 |
| `knowledge_base.go` | 641 | 3 | 0 | 15 |
| `adapt.go` | 616 | 3 | 0 | 4 |
| `oauth.go` | 614 | 8 | 0 | 12 |
| `doctor.go` | 579 | 0 | 0 | 3 |
| `lang_probe.go` | 550 | 4 | 0 | 2 |
| `csp.go` | 543 | 5 | 0 | 6 |
| `gatekeeper.go` | 535 | 4 | 0 | 15 |
| `i18n_engine.go` | 535 | 3 | 0 | 9 |
| `audit_v3.go` | 532 | 15 | 0 | 18 |
| `audit_v2.go` | 528 | 8 | 0 | 8 |
| `audit_anchor_index.go` | 484 | 4 | 0 | 8 |
| `collab_http.go` | 466 | 4 | 0 | 1 |
| `semantic_guard.go` | 450 | 7 | 0 | 20 |
| `agent_loop_http.go` | 447 | 1 | 0 | 10 |
| `whitelist.go` | 438 | 5 | 0 | 6 |
| `firewall_driver.go` | 419 | 6 | 1 | 10 |
| `perm_tier.go` | 407 | 6 | 0 | 4 |
| `token_meter.go` | 397 | 7 | 0 | 8 |
| `capabilities.go` | 386 | 2 | 0 | 4 |
| `modules.go` | 379 | 7 | 0 | 17 |
| `extender.go` | 362 | 0 | 0 | 1 |
| `mcp_pin.go` | 349 | 5 | 1 | 4 |
| `shared_memory.go` | 346 | 3 | 0 | 12 |
| `shared_info.go` | 335 | 4 | 0 | 11 |
| `agent_shell_http.go` | 327 | 1 | 0 | 8 |
| `mcp_stdio.go` | 326 | 0 | 0 | 2 |
| `provider_registry.go` | 323 | 2 | 0 | 14 |
| `connectors.go` | 321 | 1 | 0 | 5 |
| `knowledge_merge.go` | 317 | 0 | 0 | 7 |
| `middleware_http.go` | 317 | 0 | 0 | 2 |
| `routes.go` | 307 | 0 | 0 | 1 |
| `protocol_translator.go` | 306 | 0 | 0 | 2 |
| `dynamic_def.go` | 305 | 2 | 0 | 12 |
| `hardware.go` | 291 | 0 | 0 | 3 |
| `resource_guardian.go` | 284 | 8 | 0 | 11 |
| `circuit.go` | 282 | 2 | 0 | 6 |
| `router.go` | 282 | 3 | 0 | 12 |
| `mcp.go` | 280 | 0 | 0 | 4 |
| `sec_profile.go` | 279 | 0 | 0 | 2 |
| `agent_intent.go` | 277 | 3 | 1 | 8 |
| `web.go` | 277 | 2 | 0 | 5 |
| `anomaly_score.go` | 269 | 1 | 0 | 6 |
| `update_cli.go` | 265 | 2 | 0 | 9 |
| `mtls.go` | 264 | 0 | 0 | 5 |
| `ip_rep.go` | 253 | 2 | 0 | 10 |
| `pool.go` | 239 | 8 | 0 | 9 |
| `i18n_bundles.go` | 237 | 1 | 0 | 1 |
| `stability.go` | 232 | 4 | 0 | 8 |
| `context_mcp.go` | 229 | 2 | 0 | 7 |
| `ssrf_guard.go` | 229 | 0 | 0 | 3 |
| `tools_allowlist.go` | 225 | 3 | 0 | 3 |
| `rate_limit.go` | 216 | 2 | 1 | 4 |
| `mesh_http.go` | 213 | 4 | 0 | 6 |
| `guardsupport.go` | 211 | 4 | 0 | 16 |
| `chat_route.go` | 207 | 1 | 0 | 7 |
| `scoreboard.go` | 204 | 3 | 0 | 5 |
| `clientlauncher.go` | 198 | 2 | 0 | 5 |
| `custom_tools.go` | 195 | 1 | 0 | 7 |
| `guard_events.go` | 185 | 4 | 0 | 3 |
| `config_schema.go` | 184 | 2 | 0 | 3 |
| `agents.go` | 172 | 0 | 0 | 6 |
| `runtime_ops.go` | 172 | 0 | 0 | 5 |
| `chain_opt.go` | 171 | 6 | 0 | 5 |
| `ws_events.go` | 167 | 4 | 0 | 3 |
| `boot.go` | 159 | 0 | 0 | 1 |
| `challenge.go` | 159 | 2 | 0 | 6 |
| `guard_rust.go` | 157 | 3 | 0 | 3 |
| `semantic_guard_chain.go` | 149 | 1 | 0 | 2 |
| `tripwire_bridge.go` | 149 | 0 | 0 | 6 |
| `self_protect.go` | 140 | 4 | 0 | 8 |
| `oauth_jwt.go` | 133 | 1 | 0 | 2 |
| `auth.go` | 129 | 0 | 0 | 7 |
| `dlp.go` | 127 | 0 | 0 | 2 |
| `agent_intent_http.go` | 126 | 0 | 0 | 5 |
| `agent_plan_adapters.go` | 126 | 0 | 0 | 5 |
| `agent_plan_plan.go` | 122 | 1 | 0 | 2 |
| `tier1_windows.go` | 119 | 7 | 0 | 8 |
| `self_protect_windows.go` | 118 | 8 | 0 | 2 |
| `chain_risk.go` | 116 | 3 | 0 | 5 |
| `pii_response_json.go` | 116 | 1 | 0 | 1 |
| `config_effective.go` | 115 | 0 | 0 | 1 |
| `av_compat_windows.go` | 106 | 1 | 0 | 1 |
| `i18n_ws.go` | 105 | 1 | 0 | 4 |
| `graceful.go` | 103 | 1 | 0 | 1 |
| `intent_drift.go` | 103 | 2 | 0 | 1 |
| `policy_bridge.go` | 101 | 0 | 0 | 3 |
| `admin_scope.go` | 100 | 0 | 0 | 2 |
| `chat_playground.go` | 100 | 2 | 0 | 2 |
| `agent_plan_run.go` | 99 | 0 | 0 | 2 |
| `logging.go` | 99 | 4 | 0 | 4 |
| `semantic_guard_degrade.go` | 98 | 1 | 0 | 1 |
| `config_view.go` | 96 | 1 | 0 | 2 |
| `lock_tiers.go` | 96 | 1 | 0 | 3 |
| `av_compat.go` | 94 | 2 | 0 | 4 |
| `sec_headers.go` | 94 | 2 | 0 | 2 |
| `authz_decide.go` | 92 | 1 | 0 | 3 |
| `model_alias.go` | 91 | 1 | 0 | 3 |
| `runtime_globals.go` | 88 | 32 | 0 | 32 |
| `direct.go` | 86 | 0 | 0 | 2 |
| `syslog.go` | 86 | 2 | 0 | 9 |
| `security_360_actions.go` | 85 | 0 | 0 | 2 |
| `mesh_api.go` | 84 | 0 | 0 | 2 |
| `path_guard.go` | 82 | 0 | 0 | 1 |
| `host_guard.go` | 76 | 0 | 0 | 1 |
| `sidecar_hub_windows.go` | 71 | 0 | 0 | 2 |
| `build_profile.go` | 70 | 1 | 0 | 4 |
| `device.go` | 70 | 0 | 0 | 3 |
| `server.go` | 65 | 0 | 0 | 3 |
| `sidecar_hub_unix.go` | 60 | 0 | 0 | 2 |
| `secret_mask.go` | 59 | 0 | 1 | 7 |
| `rate_limit_global.go` | 54 | 0 | 0 | 2 |
| `syslog_windows.go` | 53 | 1 | 0 | 3 |
| `agent_plan_llm.go` | 50 | 0 | 0 | 3 |
| `mcp_pin_http.go` | 49 | 0 | 0 | 2 |
| `audit_log.go` | 45 | 0 | 0 | 2 |
| `stages.go` | 45 | 2 | 0 | 1 |
| `syslog_unix.go` | 42 | 1 | 0 | 3 |
| `device_windows.go` | 39 | 0 | 0 | 2 |
| `self_protect_unix.go` | 39 | 0 | 0 | 2 |
| `browser.go` | 38 | 2 | 0 | 4 |
| `main.go` | 38 | 0 | 0 | 0 |
| `frontend_assets.go` | 35 | 1 | 0 | 1 |
| `tier1_unix.go` | 35 | 0 | 0 | 1 |
| `installroots.go` | 34 | 0 | 0 | 1 |
| `hardware_windows.go` | 33 | 0 | 0 | 1 |
| `maxbytes.go` | 32 | 0 | 0 | 1 |
| `hardware_linux.go` | 29 | 0 | 0 | 1 |
| `memory.go` | 28 | 0 | 0 | 2 |
| `device_other.go` | 26 | 0 | 0 | 2 |
| `guard_rust_unix.go` | 25 | 0 | 0 | 1 |
| `drift_bridge.go` | 24 | 0 | 0 | 1 |
| `kingdom_status.go` | 23 | 0 | 0 | 1 |
| `hardware_darwin.go` | 19 | 0 | 0 | 1 |
| `secret_mask_test_helpers.go` | 18 | 0 | 0 | 0 |
| `process_windows.go` | 17 | 0 | 0 | 1 |
| `av_compat_other.go` | 12 | 0 | 0 | 1 |
| `guard_rust_windows.go` | 12 | 0 | 0 | 1 |
| `process_other.go` | 11 | 0 | 0 | 1 |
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
