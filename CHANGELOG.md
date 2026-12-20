# Changelog

所有 TarsSecureGuard 的显著变更都记录在此文件。

格式基于 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

---

## [v5.8.2] - 2026-12-20

### Fixed
- 修复根包测试的顺序依赖：`TestAgentPlanModelUnavailableFallsBack` 在 `modStates` 原无 `chatApi` 键时，把零值 `false` 显式恢复回去，导致后续 `TestCanvasHTTPCrudAndRunDry` 在 `go test -shuffle=1797737654055795896` 下被 `agent.plan` 以“依赖模块 chatApi 已关闭”拒绝；现按“原本是否存在该键”精确恢复（不存在则删除）。
- 画布测试夹具改为快照/恢复整个 `modStates` 并显式保障 `chatApi` 开启，新增失败诊断输出 `chatApi` 与 `agent.plan` 原因，避免同类状态污染再次难以定位。

### Changed
- **Tauri 桌面客户端稳定性**：健康探活与更新检查统一使用编译期版本派生的 `TarsSecureGuard-Desktop/<version>` UA（避免被本机 WAF 按空 UA/旧版本扫描器规则拦截）；`/health` 探活改为循环读取最多 8 KB，避免首包被截断导致漏判 `first_run`；sidecar 意外退出时托盘标红并发送 `sidecar-exited` 事件；sidecar 启动失败不再空等 30 秒，超时未就绪也会托盘标红；主窗口启动时默认隐藏，待引擎就绪后再显示，避免加载窗背后露出空白控制台。
- 前端桌面引导的 `/health` 探活增加 2.5 秒单次超时，避免连接挂起拖住整个启动引导；引导等待由 45 秒延长到 180 秒并在等待期间持续通过 IPC 重取密钥，修复 Windows 冷启动被安全软件扫描拖到 2 分多钟时页面带空密钥渲染、误弹旧式“密钥录入”框的问题；API 层收到 401 时优先通过 `desktopPullKey` 重新向桌面壳取密钥并单次重试（POST 同步加防循环重试标记）。
- 桌面壳 `desktop_bootstrap` 与托盘管理请求改为优先通过原生回环请求 `/api/client/bootstrap` 获取当前监听网关的真实密钥，再回退本地应用目录的 `gateway-key.txt` / `config.json`；修复先运行独立版 EXE 再打开桌面客户端时因两个数据目录密钥不同而落入手动密钥录入框的问题。
- 版本号统一升至 `5.8.2`（根包、Tauri 壳与 HarmonyOS Go 核同步）。

## [v5.8.1] - 2026-12-20

### Added
- **语义护栏模式显式化（P0）**：`GET /api/admin/security/status` 与 `GET /api/onboarding/status` 新增 `semanticGuard` 视图（`mode` / `label` / `description` / `enabled` / `degrade` / `engineConfigured`），设置页显示当前模式并可直接切换；`POST /api/admin/config` 白名单新增布尔项 `semanticGuard.degrade`（`true`=规则降级，`false`=严格模式灰区 503）；首次引导展示当前安全模式说明。修复安全总览前端读取 `waf`/`semantic` 字段与实际返回不一致的问题。
- **状态存储抽象（P1）**：新增 `internal/state.JSONStore` 接口与 `LocalFileStore` 本地文件适配器（临时文件 fsync + 原子重命名、键逃逸校验、体积上限、0600），MCP 自动发现索引与外部锚定状态文件已改走该适配器。
- **可选审计外部锚定（P2）**：新增默认关闭的 `audit.anchor.*` 配置与 `internal/auditanchor` 包（由审计 HMAC 钥派生 Ed25519 签名钥、检查点 `prevDigest` 链、JSONL 日志、HTTP 投递与状态视图）；新增 `GET|POST /api/admin/audit/anchor/external` 与后台 worker，不影响本地审计链与既有验签。
- **发布信任链（P1）**：新增 `internal/release` 与 `cmd/tsg-release`，生成确定性 `SHA256SUMS`、CycloneDX 1.5 `SBOM.cdx.json`、`release-manifest.json`（含 smoke 清单）并可逐项校验；`scripts/build.sh`、`scripts/build.ps1` 与 Release workflow 统一接入，新增 `docs/RELEASE_TRUST_CHAIN.md`。
- **定位与公开口径校正（P2）**：新增 `docs/POSITIONING.md`（能力矩阵、常见误读、对外写作口径），校正 README 中“无模型必 503”“哈希链无外部锚点”“与竞品对比”等过期或夸大口径；配置文档补充 `semanticGuard.degrade` 与 `audit.anchor.*`。
- 版本号统一升至 `5.8.1`（根包、Tauri 壳、HarmonyOS Go 核与版本断言同步）。

### Fixed
- 修复 `/api/admin/config` 修改 V3Config 段（`semanticGuard.degrade`、`mesh.*`、`permTier.*` 等）后只落盘 `cfg` 却未重建 `v3cfg` 运行时快照的问题：配置接口返回 `applied=1` 后热路径立即看到新值（由 v5.8.1 E2E 切换语义护栏模式时发现）。
- 修复 Windows 真机暴露的二次启动单实例问题：`desktopTryWake` 使用显式 `TarsSecureGuard-Desktop/<version>` UA，避免被本机 WAF 的 `go-http-client` 扫描器规则 403 拦截；持锁进程每 5s 刷新锁文件 mtime，冷启动较慢时不会被第二个进程误判为陈旧锁并抢锁启动。

### Changed
- **根包减债（P1）**：语义降级规则与模式视图抽入 `internal/semanticguard`，独立窗口查找/启动抽入 `internal/desktopui`，仓库地址校验抽入 `internal/mcphub`，外部锚定服务与发布清单逻辑落在 `internal/*`；根包非测试文件 208→207（净减 1 个文件）；补入真机单实例唤醒/锁心跳修复后行数 57,246→57,269（净增 23 行）。

## [v5.8.0] - 2026-12-19

### Added
- **双击即用桌面客户端**：首次启动自动生成强随机管理密钥并写入 `gateway-key.txt`（0600），关闭公开默认密钥通道；自动创建/补齐本地管理员身份（`u-local-admin` / `global_admin`）与显示名，保留 `TSG_ALLOW_DEFAULT_KEY=1` 逃生门用于旧环境排障。
- **客户端自动引导与身份接口**：新增回环同源限定的 `GET /api/client/bootstrap`（`no-store`）、桌面一次性令牌/同源 `POST /api/desktop/bootstrap`、单实例唤醒 `POST /api/desktop/wake`、`GET /api/desktop/startup`、`POST /api/desktop/pair` 与管理员配对接口；新增 `GET /api/identity/me`、`POST /api/identity/profile`、`GET|POST|DELETE /api/admin/users`、`GET|POST /api/admin/security/key`（掩码查看，轮换后的新密钥仅返回一次）。
- **桌面窗口体验**：双击优先以 Edge/Chrome/Chromium `--app` 独立窗口打开（不另建用户目录，沿用默认配置），失败回退默认浏览器；Tauri 壳优先读取 `gateway-key.txt` 并回退 `config.json`，不再回退公开默认密钥。
- **欢迎引导跳过设密**：首次欢迎页检测到自动密钥时跳过手工设置密码步骤，直接展示登录与使用说明；免鉴权引导接口禁止覆盖已生成的强密钥。
- **目标仓库 MCP 自动发现**：新增零依赖 `internal/mcphub` 包，扫描 `.mcp.json`/`mcp.json`/`claude_desktop_config.json`/`server.json`/`smithery.yaml`/`package.json`/`pyproject.toml` 等声明并做许可证、shell 启动器与参数逃逸自检；新增 `mcpDiscovery` 模块与 5 个管理员接口，支持本机目录或 Git 地址扫描、复制到固定目录 `mcp-discovered/packages/<id>`、启动路径改写、原始 `initialize → tools/list` 握手、写入网关外部 MCP 注册表并经网关真实 `tools/list` 验证；失败如实记录且不保留注册，支持重新测试与安全删除。
- **前端 MCP 发现面板与身份改名**：MCP 页新增目标仓库扫描/候选列表/落地/重测/删除卡片；侧栏用户卡片支持修改显示名。
- 版本号统一升至 `5.8.0`（根包、Tauri 壳、Android/HarmonyOS 版本引用与鸿蒙 Go 核心同步）。

### Fixed
- 修复思维导图在 `waiting_choice` 状态下点选路径偶发返回 409“导图已有任务在运行”的运行槽竞争：改为按句柄令牌释放，并在落盘等待状态前先释放槽位。
- 修复 MCP 落地安装处理器的重复加锁死锁。
- 修复桌面登录引导中无锁读取用户表的数据竞争。

## [v5.7.0] - 2026-12-19

### Added
- **独立 3D 分层思维导图模块（`mindmap`）**：新增零依赖 `internal/mindmap` 领域包（模型/校验/确定性 3D 布局/独立 `.mindmap.json` 存储/故事模板/上下文导出）；9 层语义从“项目定位”顶层逐层到“后续开发”底层，默认故事模板 13 节点串联提示词 → 多智能体并行协作 → 自动审计 → 人工 A/B 选择 → 总结 → 模块沉淀 → 继续开发。
- **跨端执行与心跳联动**：导图节点支持本机模型路由、内置智能体桥（只读沙箱）、已组网客户端（按技能匹配与 pending/running 负载自动选在线设备）与知识库检索四类目标；运行状态机支持并发协作（上限 4 路）、`waiting_choice` 暂停恢复、事件时间线与运行态独立持久化。
- **知识库融合与自动化复用**：保存/运行自动同步知识库条目 `mindmap:<id>`（分类 `mindmap`，Markdown 含导图上下文）；`module` 节点自动沉淀可复用模块（`state/mindmap-modules.json`）并生成/更新画布流 `mm-<id>`；支持把导图编译为画布流并配置间隔/ Cron 定时任务。
- **安全与接口分层**：HTTP 读写/运行/选择按角色细分（写与运行需管理/团队/用户角色，删除仅管理员），运行前过入站安全扫描与 `agent.plan` 关键点门禁，运行中锁定文档编辑；预留只读 MCP/工具 `tars_mindmap_list/get/context` 与 Shell 命令 `mind.list/get/context`，不暴露写/运行工具防止绕过门禁；补齐 API 文档、路由索引与审计事件。
- **3D 前端与多语言工具**：新增 TypeScript 源码与编译链（`frontend-src/mindmap/engine.ts` → `frontend/app.19b.mindmap3d.js` 事件驱动、CSS 渐变贴图、无 WebGL/无常驻 rAF；`frontend-src/mindmap/view.ts` → `frontend/app.19.mindmap.js` 工作台）（3D 旋转/缩放、节点编辑、时间线、A/B 决策、知识库与模块面板），接入“策略与编排”枢纽与移动端“我的”；新增 Python 标准库离线/网关导图工具 `tools/mindmap/tsg_mindmap.py`（`scripts/mindmap_cli.py` 兼容入口）与 `scripts/build-mindmap-ts.sh`。
- 版本号统一升至 `5.7.0`（根包、Android/HarmonyOS 与鸿蒙 Go 核心同步）。

## [Unreleased]

### Added
- **开源智能体内嵌桥接（v5.6.2）**：新增 `agentBridge` 模块与 `internal/agentbridge` 零依赖包，真实拉起本机 Codex CLI（Apache-2.0）、OpenCode（MIT）、MetaGPT（MIT）、CrewAI（MIT，内嵌两角色 Crew 脚本）；Codex/OpenCode 解析无头 JSONL 事件，SWE-agent/OpenClaw/agent-framework/Aider 按配置级生态目录如实标注接入形态与许可证（不虚称 MIT）。
- **沙箱与权限边界**：外部运行时使用独立临时目录、最小环境变量白名单（`allowEnv` 只保存变量名不落密钥）、CPU/内存/进程数约束与进程树回收、并发槽与超时，输出截断；写模式与宿主工作区仅管理员可用，且工作区先复制进临时副本，写模式只对 Codex/MetaGPT 开放；OpenCode 明确拒绝自动传 `--auto`。
- **多智能体与组网**：`/api/agents/bridge/swarm` 支持 1–4 个运行时按规划→执行→复核接力；Mesh 派工单接口新增可选 `runtime/mode/timeoutSeconds`，在 Detail 首行写入兼容旧签名的 `[agentbridge ...]` 标记，接单端仅接受只读沙箱任务并回传签名回执；能力卡自动并入 `agentbridge:<id>` 与 `multi-agent`，生态清单增加 `agentBridge` 摘要。
- **移动端可用**：Android 新增 `android.bridge` 技能与设置开关，HarmonyOS 新增 `harmony.bridge` 技能与设置开关；两端通过协作客户端令牌调用 `/api/collab/client/agent/run`（只读、长超时），支持 JSON 负载或纯文本自动选运行时。
- **Web 控制台**：智能体页新增“开源智能体桥”面板，展示目录/许可证/安装态并支持单次执行与多智能体接力；新增 `/api/agents/bridge`、`/run`、`/swarm`、`/config` 与 `/api/collab/client/agent/run` 五个接口并补齐 API 文档与路由索引。
- 版本号统一升至 `5.6.2`（根包、Android/HarmonyOS 与鸿蒙 Go 核心同步）。

## [v5.6.1] - 2026-12-19

### Added
- **小白友好化**：新增“新手指南”页（4 步上手、常用词翻译、遇到问题怎么办）与首页“新手三步”入门卡；AI 助手补 3 个示例问题；设置页将各平台密钥列表和模块/插件面板折叠为 `<details>`，常用入口保持前置；导航、连接/策略枢纽与安全中心文案改为大白话。
- **v5.6.1 UI 全量升级**：手机底部 5 tab（首页/防护/AI 助手/设备/我的）与安全区；`app.16.gesture.js` 手势速度继承（sheet 拖拽阈值 110px / 0.55px/ms、弹簧回位、左缘侧栏、tab 横滑、下拉刷新）；共享元素转场（模型行 ↔ 详情、拓扑节点 ↔ 节点详情）；`app.17.qr.js` 纯 JS 零依赖二维码（v1–10、ECC L/M、jsQR 往返验证）；`app.18.mesh-ui.js` 组网身份卡、配对/摄像头扫码诚实降级、拓扑 SVG（仅按能力卡有效期与发现连接态标注）、能力卡登记与任务信封准入 UI；Windows/HarmonyOS 现代系统字体栈；390px 功能开关溢出修复；≤899px 触控目标 ≥44px；900–1100px 图标侧栏。
- 版本号统一升至 `5.6.1`（根包与 Android/HarmonyOS 版本引用同步）。

### Fixed
- **v5.6.1 云端 UI 审计修复**：默认限流上调为 chat 60 / admin 120 / model 60 / 单 IP 600 每分钟（控制台首屏并行与管理轮询不再误伤 429，仍保留限流与信誉扣分）；429 响应带 `Retry-After: 2`；`/api/admin/security/waf-logs` 与 `/api/admin/logs` 空数据返回 `[]` 而非 `null`。
- 前端 API 层增加 700ms GET 短缓存、在途请求合并与 429 单次温和重试；启动 `/api/status` 由 3 次合并为 1 次；离开首页/团队页清理轮询与监听器。
- 导航与路由收口：支持 `#/page` 直达链接及刷新/前进/后退保持当前页；侧栏子页面归属高亮；补回“策略与编排”入口；设置页常用项前置、模块开关沉底并新增维护与诊断入口；修复职业模板与防护状态页未注册初始化；mesh 关闭时不再请求 card/members/tasks 造成 404；修复审计入口误跳与仪表盘“查看防护设置”错链。

## [v5.6.0] - 2026-12-19

利用鸿蒙原生优势的深化优化轮：修复鸿蒙 PC Go 核心与真实网关的两处协议不一致，补齐分布式软总线双向控制面、后台长时任务、应用接续、Asset Store 令牌存储与分布式 KV 节点名片，并增强 N-API 异步桥接与常驻循环。Android/HarmonyOS 仍为源码级交付，未在本机/云端编译或真机验证，不宣称 APK/HAP 已产出。

### Added
- **鸿蒙 Go 核心常驻循环**：`tsg-ohos-core run`（`internal/node/runner.go`）复用 HTTP 客户端，按配置间隔轮询，瞬态失败使用 1s→30s 带 ±20% 抖动的指数退避，401/404 立即停止；新增 `--outbox`/`--max-cycles`/`--interval-ms` 与 NDJSON 事件输出。
- **Go 核心协议契约测试**：伪网关严格模拟真实网关（`metadata` 必须为 JSON 字符串、回执状态只允许 `completed/failed`），新增常驻循环退避/鉴权停止/上下文取消、旧离线队列 `succeeded` 迁移测试。
- **N-API 异步桥与无死锁管道**：`napi_init.cpp` 新增 `runAsync(args, stdin)` Promise（工作线程执行）、非阻塞双向 `poll` 读写、参数/stdin/输出/超时上限；`GoCoreBridge.ets` 新增 `availableAsync/runAsync/versionAsync`（旧 `.so` 回退同步）。
- **软总线双向控制面**：新增 `core/SoftBusHub.ets`，在 `EntryAbility.onCollaborate` 中创建接收会话并 `acceptConnect`，统一监听 `connect/disconnect/receiveMessage`，收发两端均校验 ≤2048 字符并拒绝/屏蔽 `tsgcol_` 令牌与私钥片段；补全会话销毁清理。
- **后台长时任务**：新增 `core/BackgroundKeeper.ets`，用户手动开启后请求通知授权并申请 `dataTransfer` 长时任务（`KEEP_BACKGROUND_RUNNING` + `backgroundModes`），停止节点/清除配置/Ability 销毁时自动释放。
- **应用接续**：`module.json5` 开启 `continuable`，`EntryAbility` 实现 `onContinue`、`onWindowStageRestore`、`onNewWant`，仅传递页签与选中任务 ID（不传令牌/配置）。
- **Asset Store 令牌存储**：新增 `core/AssetTokenStore.ets`，`SecurePrefs` 将令牌优先写入系统关键资产服务，旧 Preferences 明文令牌读取时自动迁移并清空；不支持/失败时回退并明示状态。
- **分布式 KV 节点名片**：新增 `core/DistributedCardStore.ets`，基于 `distributedKVStore` 的 `SingleKVStore`（encrypt + S1 + PUSH_PULL）同步白名单节点名片，过滤令牌/网关地址/任务正文。
- **UI 与文档**：鸿蒙概览页新增软总线会话收发、分布式节点名片、后台守护卡片；设置页展示令牌存储状态；新增 `docs/HARMONYOS_ADVANTAGE_OPTIMIZATION.md`。

### Fixed
- **Go 核心心跳 400**：`node.go` 心跳 `metadata` 由 JSON 对象改为字符串 `openharmony-core/<version> <os>/<arch> openharmony-go`，与网关 `Metadata string` 解码一致。
- **Go 核心回执被拒**：回执状态由 `succeeded` 改为网关唯一接受的 `completed`；`proto.NormalizeResultStatus` 兼容旧离线队列并拒绝未知状态。
- **N-API 管道写满死锁**：`RunCore` 改为 `O_NONBLOCK` + `poll` 循环同时写 stdin/读 stdout，避免子进程先输出时父进程阻塞在 stdin 写入。
- **软总会话泄漏**：`SoftBusChannel` 连接失败、主动关闭以及接收端 `acceptConnect` 失败/对端断开时销毁会话并移除监听。

### Changed
- 版本号统一升至 `5.6.0`（根网关 `runtime_globals.go` 及版本测试、HarmonyOS/Android 应用与 User-Agent、`tsg-ohos-core` 版本）。

## [v5.5.99] - 2026-12-19

移动端从 0 源码、鸿蒙 Go 核心模块化拼接、鸿蒙原生分布式组网与 UI/知识库 3D/语音听写/外部安全引擎扩展轮。Android 与 HarmonyOS 工程与文档均为源码交付，未在本机/云端编译或真机验证，不宣称可安装包已通过。

### Added
- **Android 原生工程**：`mobile/android`（Kotlin + Jetpack Compose Material3，`minSdk 26`，独立工程）：设备组网/跨客户端协作节点、心跳服务、UDP 发现、离线回执队列、Keystore AES-GCM 凭证存储；未编译（无 JDK/SDK）。
- **HarmonyOS 原生工程**：`mobile/harmonyos`（ArkTS Stage，`phone/tablet/2in1` 响应式三栏、自由窗口、键鼠 hover/右键/快捷键）；`core/` 含协议、HTTP、协作节点、信标发现；`core/OhosDistributed.ets` 接入 `distributedDeviceManager` 可信设备与 `abilityConnectionManager` 文本通道封装（不传 `tsgcol_` 令牌，不替代网关签名卡）。
- **鸿蒙 PC Go 核心**：独立 module `mobile/ohos-core-go`（纯标准库）：`tsg-ohos-core` 子命令 `version|validate-url|tick|scan`、心跳/收件箱/领取/回执状态机、离线队列、UDP 18891 信标；`build-ohos.sh` 已修正为先主机 `vet/test` 再切 `GOOS=openharmony GOARCH=arm64 CGO_ENABLED=0`；云端测试通过并产出 AArch64 静态 ELF（5,767,330 字节，SHA-256 `8dcfce190b9d18d1058cfd73d309926b728c5d6f3906d552c29c38778e18bb22`，未注入 `.permission` 节）。
- **HAP bin / N-API 桥接**：`entry/src/main/cpp/napi_init.cpp` + `CMakeLists.txt`（fork/execv 调用 bin）、`core/GoCoreBridge.ets`、`module.json5` `executableBinaryPaths` 与权限、`.permission` JSON；C++ 仅通过 OHOS NAPI 头文件语法检查，未链接生成 `.so`/HAP，桥接未接入默认链路。
- **调研文档**：`docs/MOBILE_PLAN_ANDROID_HARMONY.md`（含鸿蒙 PC 专项）、`docs/HARMONYOS_GO_MODULAR_PLAN.md`（工具链、G0–G5、模块边界与云端验证记录）、`docs/HARMONYOS_DISTRIBUTED_NETWORKING.md`（分布式软总线/协同/数据对象/NearLink 能力边界）。
- **外部安全引擎与 360 云查**：`security_external.go` 适配 Gitleaks/Nuclei/Trivy/OSV-Scanner/YARA/ClamAV/Windows Defender CLI 与 360 文件安全云查 v2（按需调用，未安装明确报不可用）；新增 `/api/admin/security/external/status|scan`。
- **知识库 3D 语义星图**：`kb_graph3d.go` 提供 `/api/kb/graph3d` 与 `/api/kb/graph3d/layout`，前端 `app.14.kb-workspace.js`/`app.14b.kb-graph3d.js` 三栏工作台与 Canvas2D 静态 3D 语义布局。
- **语音听写「边说边改」**：`voice_dictation.go` 提供 `/api/voice/dictation/status|apply`，前端 `app.15.voice-dictation.js` 支持领域词纠正、追加/替换与编辑命令。
- **UI 与移动端门户**：`frontend/app.4.security.js` 外部引擎面板、`app.css` 现代字体/静态 3D 光泽视觉、`app.1.core.js`/`index.html` 移动端入口与导航调整。

### Fixed
- 清理死代码 `sgEngineAsk`；新增测试改用 `t.Context()`/改名避免推高 `CTX-BG`/`TEST-VM`；`security_external.go` 非包装错误改 `errors.New`，使 `spec-check` 回到基线内（ERR-WRAP 274/275）。

## [v5.5.98] - 2026-12-19

画布模块化、定时执行与跨客户端智能体协作轮：把内置模块动作、侧车插件、跨端智能体纳入同一张画布链路，并交付只能依赖网关完成的持久化跨客户端任务队列。

### Added
- **跨客户端智能体协作 Broker**：新增 `internal/collab/broker.go`，网关持久化任务队列（`state/collab-bus.json`，原子写入 0600）、客户端登记/令牌轮换（`tsgcol_` 仅存 SHA-256 哈希）、45 秒在线窗口心跳、原子领取、结果回传、任务过期/吊销、`WaitRemoteTask` 终态通知与审计哈希链持久化；重启后客户端与任务不丢。
- **跨客户端 HTTP 面**：新增 `collab_client_http.go`，管理面 `/api/collab/clients`、`clients/revoke`、`dispatch`、`tasks`；客户端面 `/api/collab/client/heartbeat|inbox|claim|result`（独立令牌，fail-closed，协作面关闭统一 404）；路由登记进 `routes.go`，`docs/api-reference.md` 与 `docs/AGENT_COLLAB.md` 补齐调研、协议与边界说明。
- **画布模块/插件/跨端节点**：`canvas_modules.go` 提供内置模块动作注册与统一调用契约、侧车插件 `/invoke` 调用；新增 `canvas_compile.go`、`canvas_pipeline.go`，画布编译为阶段流水线（`module`/`plugin`/`collab`/`agent`），上游输出默认传递给下游，支持 `{{goal}}/{{prev}}/{{context}}` 模板；跨端阶段经网关发单并可选等待终态。
- **画布定时调度器**：新增 `canvas_schedule.go`，支持 `interval`（1–10080 分钟）与 5 段 cron，状态落盘 `state/canvas-schedule.json`，10 秒 tick、同画布防重入、执行前入站扫描与语义分级、5 分钟超时、审计 `CANVAS_SCHEDULE_*`。
- **前端**：新增 `frontend/app.13.orchestration-extra.js`（定时执行与跨客户端协作面板：令牌一次性显示、客户端状态/吊销、直接派单、最近任务、审计链校验）；`app.11.canvas.js`/`app.12.canvas-panel.js` 支持模块/插件/跨端节点、属性编辑与阶段失败展示；`index.html`/`app.css`/`frontend_bundle_test.go` 同步。

### Tests
- 新增 `collab_broker_test.go`（登记→心跳→发单→领取→回传→重启恢复→吊销全链路、长等待模式、令牌不落盘、协作面关闭 404）；新增 `canvas_pipeline_test.go`（模块阶段执行、跨端阶段经网关闭环、cron/间隔校验、定时保存与 tick 执行）。

### Fixed
- **Windows 测试编译**：原 `dirOf` 仅定义在 `//go:build !windows` 的 `audit_key_shape_test.go`，导致无 build tag 的 `audit_key_container_test.go` 在 Windows 下 `undefined: dirOf`、`go vet ./...` / `go test ./...` 编译失败；现将 `dirOf` 移入 `audit_key_container_test.go`（`path/filepath.Dir`），保留 `!windows` 用例语义不变。
- **Windows 定时画布 IANA 时区**：Windows 单文件 EXE 无系统 zoneinfo，`Asia/Shanghai` 等 IANA 时区保存定时画布会被校验拒绝；`canvas_schedule.go` 内嵌标准库 `time/tzdata`，并在 `TestCanvasCronAndScheduleValidation` 补时区加载与 +08:00 偏移断言。

## [v5.5.97] - 2026-12-17

关键点编排与画布工作流轮：把「关键点」显式建模为网关请求链路，恢复职业系统与模型库的真实联动，并新增可拖拽画布，可直接编译并接入智能体运行。

### Added
- **关键点编排**：新增 `keypoint_orchestration.go`/`keypoint_apply.go`/`keypoint_http.go`，定义 9 个关键点（`security.inbound`、`persona.profile`、`model.select`、`policy.tune`、`agent.plan`、`tool.guard`、`model.execute`、`review.verify`、`audit.trace`），阶段顺序按安全等级强制排序；安全关键点锁定不可关闭、不可后移；配置经校验后可通过 `GET/POST /api/admin/keypoints` 查询与保存，`reset:true` 恢复默认。
- **职业 × 模型库 × 策略联动**：`resolveKeypointPlanWith` 综合职业编排档、职业模型组合、就绪模型、画布覆盖与关键点配置，输出主力/复核/兜底模型与有效策略；`effectiveModelPolicy` 接入关键点/职业默认模式（用户显式 `GatewayPolicy.Mode` 优先）。
- **画布工作流**：新增 `canvas_flow.go`/`canvas_http.go`，支持 `trigger/keypoint/model/agent/tool/condition/review/note` 节点与条件分支（`always`/`persona:`/`contains:`/`len`），最多 32 节点/64 边/32 画布；校验唯一触发器、环、可达性、工具注册表与条件表达式；内置 3 个模板（代码复核、学习计划、系统自检）。路由：`/api/admin/canvas`、`validate`、`activate`、`delete`、`compile` 与 `/api/agent/canvas/run`。
- **画布接入智能体**：`compileCanvasFlow` 将画布编译为关键点计划与 `agent.Plan`，`runCanvasCompiled` 复用 `agent.Loop`、工具适配器与出站检测执行；复核启用时调用配置的复核模型并返回 `review/reviewBackend/reviewError`，结果不伪造。
- **前端「关键点与画布」页**：新增 `frontend/app.11.canvas.js` 与 `app.12.canvas-panel.js`（均 ≤800 行、DOM API、无 innerHTML），支持关键点增删排序/模型覆盖/策略预设、画布模板新建与列表、1600×900 拖拽舞台与 SVG 连线、属性检查器、试编译与一键运行智能体；`frontend_assets.go` 放行多位数分节脚本（`app.12...`）。
- **模块**：新增 `keypointOrchestration` 模块（默认启用，依赖 `chatApi`），`node`/`sensor` 档禁止。

### Changed
- **聊天与智能体入口**：`/api/chat`、`/v1/chat/completions`、`/api/agents/{id}` 接入 `applyKeypointChat`（职业提示、模型选择、`KEYPOINT_CHAIN` 审计）；`agent_loop_http.go` 支持 `SystemPrompt`、`agent.plan` 门禁、职业预算与复核；`agent_plan_llm.go` 改为关键点驱动的规划器；职业切换接口返回 `keypoint` 计划。
- **模型策略**：`model_policy.go` 新增 `effectiveModelPolicyWithMode`，模块关闭或未配置时保持原有均衡行为。

### Tests
- 新增 `keypoint_canvas_test.go`（关键点注册/校验/锁定项拒绝、职业模型选择与策略联动、画布校验/环/条件/编译/运行与 HTTP 路由）；`frontend_bundle_test.go` 纳入 `app.11`/`app.12`。

## [v5.5.96] - 2026-12-16

Tars 生态互通与 Sidecar 契约轮：为 Tars 系列 MCP 仓库预留标准化接入面，并收口外部 MCP 与 sidecar 转发稳定性。

### Added
- **插件契约**：新增 `plugin_contract.go`，定义 `tars.plugin/v1` manifest `gateway` 描述（`apiVersion`/`kind`/`capabilities`/`meshRoles`/`tools`/`minTsgVersion`），扫描 manifest 时校验并拒绝非法声明；`GET /api/admin/modules/contract` 返回契约说明，`GET /api/v1/mcp/ecosystem` 汇总生态契约、集成列表、运行态能力与 mesh 能力。
- **MCP Registry 扩展**：`pkg/mcp/registry.go` 扩至 17 个 Tars 系列集成，工具名与真实仓库对齐；新增 `docs/mcp-registry.json` 作为机器可读清单。
- **Mesh 能力动态化**：本机 mesh 卡片 `caps` 由运行中 MCP 适配器与 sidecar 插件声明的 `capabilities`/`meshRoles` 动态汇总。

### Changed
- **MCP 适配器启动**：`pkg/mcp/manager.go` 按集成声明的 `StdioArgs` 启动子进程，不再硬编码 `--stdio`；`mcp.go` 的外部 MCP 调用改用最小环境并注入 `TARS_MCP_MODE=stdio`。
- **Sidecar 转发**：`sidecar_transport.go` 改为每请求独立 `context.WithTimeout` 与 `NewRequestWithContext`，显式处理读取错误并设置 1 MiB 响应上限，连接池参数收紧；`sidecar_http.go` 复用每模块 ReverseProxy 并剥离客户端敏感请求头后注入模块自身 token；`sidecar_lifecycle.go` 在锁内初始化 HTTP 客户端与代理；`module_plugins.go` 外部插件列表透传 `gateway`/`capabilities`/`meshRoles`。

### Tests
- 新增 `ecosystem_v596_test.go`，覆盖 Registry 与 `docs/mcp-registry.json` 一致性、插件 gateway 校验与兼容、契约/生态路由、sidecar 并发独立超时与响应上限、代理复用与敏感头剥离。

## [v5.5.95] - 2026-12-16

模块与插件化 / 知识库 Markdown 轮：把「设置 → 模块与插件」做成可开关、可扩展的插件管理面，同时让知识库原生支持 Markdown 并可导出到 Obsidian / Notion。

### Added
- **模块与插件管理**：新增 `module_plugins.go`，模块清单返回 `locked`/`lockReason`/`source` 与外部插件条目（`plugin:<id>`）；`GET/POST /api/admin/modules` 支持插件开关并保留 `plugin:<id>` 配置键；新增 `POST /api/admin/modules/settings`，按插件 manifest 的 `settings` schema 校验类型/范围/可选项并热写入 `sidecar.modules.<id>.config`；敏感设置脱敏返回、留空保持原值。
- **外部插件扩展点**：`sidecarManifest` 支持 `description`/`category`/`settings`/`settingsSchema`；`sidecarScan` 尊重管理员插件开关并纳入变更指纹；新增 `docs/PLUGIN_MODULES.md` 说明 manifest、SHA-256 钉扎、子进程协议与设置 schema。
- **不可变模块**：`security-core`、`semanticGuard`、`chatApi`、`localModels` 强制加载，`setModuleEnabled`/配置热重载/编译档案均不能关闭，并在清单中给出原因。
- **知识库 Markdown**：`KnowledgeEntry` 增加 `format`/`front_matter`/`links`；新增 `knowledge_markdown.go`，解析 YAML frontmatter、`[[wikilink]]`、`#tag`，新增 `POST /api/kb/markdown/import` 批量导入与 `POST /api/kb/markdown/export` 导出：
  - `target=obsidian`：标准 Obsidian Vault zip（`.obsidian/app.json`、目录笔记、YAML frontmatter、双向链接与标签，兼容社区插件的通用约定）；
  - `target=notion`：Notion「Markdown & CSV」导入 zip（去 frontmatter、元数据转引用块、wikilink 转 Markdown 链接）；
  - `/api/kb/ingest` 支持 Markdown 自动识别/编辑已有自建条目，覆盖内置条目返回 409。
- **前端**：新增 `frontend/app.10.extensions.js`（454 行，无新增 innerHTML）；设置页新增「模块与插件」卡片（内置模块开关、外部插件列表、按 schema 自动渲染插件设置表单、`modules.d` 添加插件指引）；功能开关页支持内置模块直接开关与外部插件卡片；知识库页新增 Markdown 导入/导出/预览、条目编辑与 Markdown 标记；`app.1.core.js` 注册 `kbEdit`/`kbExportMd` 动作，`index.html` 与 `frontend_bundle_test.go` 同步脚本清单。
- **测试**：新增 `extensions_v595_test.go`，覆盖不可变模块锁定、插件清单/开关/设置校验与脱敏、Markdown 导入（frontmatter/wikilink/tag）、Obsidian/Notion zip 导出与内置条目覆盖保护。

### Changed
- `modules.go` 的模块拓扑回写与 `setModuleEnabled` 保留 `plugin:<id>` 配置键；`sidecar_hub.go` 心跳扫描校验插件启停开关。
- 版本统一为 5.5.95，相关代码/配置/测试断言同步。

### Verification
- `gofmt`、`go build ./...`、`go vet ./...`、`go test ./...`、`bash scripts/check.sh --attacks` 全绿。
- 事实表与结构账本重生成：主树 518 Go 文件 / 93,236 行（详见 `docs/spec/_facts.md`）；`docs/API_ROUTES.md` 192 条路由、接口文档覆盖 187/187。

## [v5.5.94] - 2026-12-16

模型库与流式整合轮：补齐调研发现的遗留缺口，把协议透传接入统一执行层并支持真实 SSE 流式，新增统一模型库与用户可选的模型驱动网关运行策略；同时拆分全局互斥锁、补齐安全链与后台任务生命周期收口。

### Added
- **统一模型库**：新增 `model_library.go`，合并内置主流模型种子（约 60 条，覆盖 OpenAI / Anthropic / Google / DeepSeek / Qwen / Kimi / GLM / Llama / Mistral 等）、已启用 provider 声明的模型、本地 GGUF 模型与 Hugging Face 在线索引，按 ID 去重并补充上下文、能力标签、开源/许可/下载量等元数据；HF 索引缓存到 `state/model-library-hf.json`，支持检查待更新、刷新落盘与后台定时自动更新（`modelLibrary.autoUpdate` / `updateHours` / `maxModels` / `query`）。
- **模型驱动运行策略**：新增 `model_policy.go`，内置 `speed`（速度优先，45s/0 重试/缓存优先）、`balanced`（均衡，90s/1 重试/缓存自动）、`stability`（稳定优先，180s/2 重试/缓存自动）三档预设，支持自定义超时/重试/缓存模式/兜底模型；按模型画像微调（reasoning ×1.6、fast ×0.8、本地/HF ×1.3、上下文过半 ×1.4、稳定优先时本地/HF 重试 +1），超时钳制 5s–280s。
- **模型库与策略管理接口**：新增 `model_library_http.go` 与 5 条路由：`/api/admin/model-library`、`/api/admin/model-library/status`、`/api/admin/model-library/refresh`、`/api/admin/model-library/check`、`/api/admin/gateway-policy`；前端“模型与路由”页新增策略编辑与模型库搜索/检查/刷新/自动更新卡片。
- **真实 SSE 流式**：新增 `llm_stream.go`、`chat_stream_exec.go`、`protocol_exec.go`，`/v1/chat/completions`、`/v1/messages` 与 Gemini `:streamGenerateContent` 支持 `text/event-stream` 原生流式输出；首个分片写出前失败可按候选回退，写出后不重试；流式出站 tripwire 累积扫描超过 1MB 保留尾部。
- **协议统一执行层**：Anthropic/Gemini 透传接入 provider 熔断（`cbAllow`/`cbRecord`）、模型策略超时/重试/兜底模型、非流式响应缓存（受 `cacheMode` 控制）、观测与同协议多 provider 回退。
- **新增测试**：`feature_v594_test.go` 10 个用例，覆盖模型库合并/过滤、HF 检查与刷新/自动到期、模型库 HTTP 接口、策略三档预设与模型微调、策略保存校验、OpenAI 流式回退、流式出站阻断、Anthropic 缓存/兜底/流式/熔断、Gemini 缓存/流式。

### Changed
- **协议执行统一**：`/api/chat`、`/v1/chat/completions` 与协议入口统一走 `routeChatExecWithPolicy`/协议执行层，支持兜底模型候选、按策略超时与 `1+maxRetries` 尝试上限；路由智能选路 `routeChatSmartRich` 支持候选回退并把云端 provider 纳入候选，路由状态 `state/router.json` 防抖持久化。
- **全局锁拆分**：`runtime_globals.go` 移除单把全局 `mu`，拆为 `logMu`、`wafLogMu`、`statsMu`、`modelMu` 四把职责锁，相关读写点全部迁移；观测环 `obsRing` 改为固定长度环 + head 索引，O(1) 写入。
- **安全链补齐**：`handleUrgent`、`handleAgent`、`agent_loop_http.go` 接入统一入站安全链与出站扫描（含工具调用参数），聊天循环出站增加 `checkLoopOutbound`。
- **生命周期与错误处理**：`rate_limit.go`、`pool.go` 后台协程改由启动/停止钩子管理并在退出时停止；修复 `i18n_engine.go`、`models.go`、`web.go` 中若干忽略响应读取/请求构造错误的点。
- **前端脚本拆分**：把网关策略与模型库 UI 拆出到 `frontend/app.3b.models-policy.js`（207 行），`app.3.chat-models.js` 保持 635 行，`index.html` 与分包测试同步脚本清单。

### Fixed
- 修复 `gemini-*` / `models/gemini-*` 前缀回落返回不存在的 provider ID `gemini`，导致 Gemini 透传 503 的问题（改为 `google-gemini`）。
- 修复 `routeChatSmartRich` 把后端名当作模型传入 `routeChatEx` 的问题。
- 修复新增错误路径缺少 `%w` 包装的问题，`spec-check` ERR-WRAP 基线 275→271。

### Verification
- `gofmt`、`go build ./...`、`go vet ./...`、`go test ./...`、`CGO_ENABLED=1 go test -race -count=1 . ./internal/mesh`、`bash scripts/check.sh --attacks` 全绿（攻击集 45/45）。
- 事实表与结构账本重生成：主树 515 文件 / 91,599 行 / 1031 测试函数；根包 179 文件 / 44,402 行；`docs/LAYERING.md` 指纹 `784d92385b7f`。

## [v5.5.93] - 2026-12-16

聊天入口安全收口与稳定性加固轮：不新增功能、不改变默认策略，把 /v1 系列协议入口拉到与主聊天入口一致的安全链，并修掉本轮调研发现的稳态问题。

### Changed
- **聊天入口统一安全链**：新增 `chat_guard.go`，抽出 `prepareChatSecurity` / `guardChatOutbound` / `writeOpenAIError`；`/v1/chat/completions`、`/v1/messages`、`/v1beta/models/...` 统一执行上下文注入、tripwire 入站、PII 脱敏、语义护栏与出站扫描，出站拦截按原协议返回 403。
- **流式请求显式拒绝**：`ChatRequest` 增加 `Stream`；`/v1/chat/completions`、`/v1/messages`、Gemini `:streamGenerateContent` 在 `stream:true` 时返回 501，不再假造流式或静默降级。
- **租户缓存键贯通**：`ChatOpts.Tenant` 与 `cloudBackend.Chat` 把租户传入 `callProviderChatFull`，跨租户不再共享响应缓存。
- **后端失败语义**：聊天路由失败改为 503 JSON（OpenAI 错误对象），不再 HTTP 200 嵌错误文本；`bumpSuccessReq` 仅在出站检查通过后记录。
- **上游响应读取加固**：新增 `llm_io.go`，`readLLMResponse` 统一 32MB 上限并检查读错误（`%w` 包装）；错误详情截断到 512 字符；云端适配器、Ollama 执行与协议透传全部改走该入口，读失败/非 200 时记录熔断失败。
- **降载自愈**：`chain_opt.go` 增加 `recordOptSuccess` 清零失败计数；失败窗口过期自动清零解除降载，修复失败累积到阈值后永久 429 的锁死。
- **热重载一致性**：`loadConfig` 在局部 `Config` 上完成默认值与解析再一次性替换全局 `cfg`，消除解析窗口读到零值配置（含 WAF 关闭）的撕裂；校验失败前也写入安全默认值。
- **退出与配额收尾**：`graceful.go` 先排空在途请求，再停 worker/本地模型，最后无条件 `quotaPersist`；`tenant_quota.go` 增加 `quotaPersistMu` 串行化后台循环与退出落盘。
- **热路径锁优化**：`stageMark` 改用 `atomic.Pointer` 无锁读；`obsTraceFinish` 原地移位 obsRing 零分配；`setSecurityHeaders` 正常路径改 RLock 快路径并双重检查。
- **版本统一**：代码版本常量、断言测试、Tauri 配置与 README 同步到 5.5.93。

### Added
- `chat_hardening_test.go`：8 个回归测试，覆盖响应读取上限与读错误、降载自愈、`/v1` 入站 tripwire、三协议流式 501、出站 tripwire、租户缓存隔离、后端失败 503 不增加成功计数。

### Verification
- `gofmt`、`go build ./...`、`go vet ./...`、`go test ./...`、`CGO_ENABLED=1 go test -race -count=1 . ./internal/mesh`、`bash scripts/check.sh --attacks` 全绿（攻击集 45/45）。
- 事实表与结构账本重生成：主树 507 文件 / 87,279 行 / 1021 测试函数；根包 172 文件 / 40,786 行；`docs/LAYERING.md` 指纹 `cf2bb4bf7ad3`。

## [v5.5.92] - 2026-12-16

热路径压缩整合轮：不改默认安全姿态、不新增功能；只把响应 gzip/PII 脱敏与 WAF 归一化里的每请求重复分配收敛掉，版本号统一到 5.5.92。

### Changed
- **响应 gzip 压缩池化**：`pii_response.go` 用 `sync.Pool` 复用 `*gzip.Writer`（保持 `BestSpeed`）与压缩 `*bytes.Buffer`，压缩后直接写响应，不再每个大响应新建 Writer/缓冲区。
- **PII 脱敏提前放行**：`maskPII` 增加数字/`@` 快速预筛（六条 PII 规则都必须命中其一）；`maskPIIJSON` 先扫字符串内是否可能存在 PII，无候选时零分配原样返回，扫描时直接切原始 JSON 字节并用栈上小写缓冲查结构字段，去掉每键字符串分配。
- **WAF 归一化零分配快路径**：`foldFullWidth` 与 `stripZeroWidth` 无命中时原串返回；URL/字段窗口改为直接切片循环，不再生成临时 `[]string`；默认头清单无增补时复用只读全局切片。
- **版本统一**：代码版本常量、断言测试、Tauri 配置与 README 同步到 5.5.92。

### Added
- `pii_response_perf_test.go`：gzip 池化往返/并发复用测试、PII 快路径等价测试，以及响应压缩/脱敏四项可复现基准。

### Verification
- 基准对比（Go 1.27.0，linux/amd64，`-cpu=1 -benchtime=300ms -count=3`，同机同输入）：
  - `BenchmarkPIIResponseWriterGzipNoMask`：324–360µs/op、820,960 B/op、32 allocs/op → 约 16µs/op、6,224 B/op、14 allocs/op。
  - `BenchmarkPIIResponseWriterGzipWithMask`：638–675µs/op、906,185 B/op、108 allocs/op → 约 30µs/op、11,281 B/op、34 allocs/op。
  - `BenchmarkMaskPIIJSONBenign`：约 310µs/op、85,116 B/op、76 allocs/op → 约 12.7µs/op、5,064 B/op、20 allocs/op。
  - `BenchmarkMaskPIIBenign`：约 120µs/op、24,674 B/op、18 allocs/op → 约 0.98µs/op、0 B/op、0 allocs/op。
  - WAF 字段扫描 allocs：JSON 136→86、Form 36→16、URL 5→3；耗时在基准噪声内持平或略降。
- `go build ./...`、`go vet ./...`、`go test ./...`、`bash scripts/check.sh --attacks` 全绿，攻击集 45/45；WAF 基准 5 项不退化。

## [v5.5.91] - 2026-12-16

夜间收口轮：不新增功能、不改默认安全姿态，只做四组纯移动拆分、鉴权错误链补包装和 WAF 扫描基准门禁，版本号统一到 5.5.91。

### Changed
- **拆 `waf.go`**：1,075 行拆为 `waf.go` 276、`waf_rules.go` 396、`waf_scan.go` 432 行，规则/匹配原语与字段/请求体扫描分文件；拆分前后 `func` 35/35、顶层 `var` 15/15、`type` 1/1 一致。
- **拆 `tenant.go`**：1,029 行拆为 `tenant.go` 24 行索引与 `tenant_identity.go` 197、`tenant_config.go` 408、`tenant_quota.go` 178、`tenant_audit_view.go` 198、`tenant_http.go` 72 行；拆分前后顶层声明 48/48、声明体 AST 文本一致。
- **拆 `adapters.go`**：937 行拆为 `adapters.go` 26 行索引与 `adapters_request.go` 234、`adapters_response.go` 186、`adapters_cache.go` 271、`adapters_provider.go` 241 行；拆分前后顶层声明 44/44、声明体 AST 文本一致。
- **拆 `sidecar_hub.go`**：926 行拆为 `sidecar_hub.go` 346 行与 `sidecar_lifecycle.go` 282、`sidecar_transport.go` 112、`sidecar_http.go` 219 行；拆分前后顶层声明 39/39、声明体 AST 文本一致，拉起/停机顺序未变。
- **OAuth 错误链**：`oauth.go` 的 discovery / JWKS / token endpoint / 签名校验四处 `%v` 改 `%w`，错误文案不变；`spec-check` ERR-WRAP 279→275。
- **版本统一**：代码版本常量、断言测试、Tauri 配置与 README 同步到 5.5.91。

### Added
- `oauth_error_chain_test.go`：4 个用例，用不联网的 `RoundTripper` 返回 `context.Canceled`，discovery / JWKS / token 三处断言 `errors.Is(err, context.Canceled)`。
- `waf_bench_test.go` + `scripts/check-bench.sh` + `docs/spec/bench-baseline.txt`：5 项 WAF/字段扫描基准 + 独立标尺 `BenchmarkWAFCalib`；`-cpu=1 -benchtime=500ms -count=5` 取中位数、标尺归一化，退化 >10% 报红，首轮超阈值自动复测合并样本；`check.sh` 第 6.7 步默认执行（`--fast` 跳过）。

### Verification
- `go build ./...`、`go vet ./...`、`go test ./...`、`bash scripts/check.sh --attacks` 全绿，攻击集 45/45；`CGO_ENABLED=1 go test -race -count=1 . ./internal/mesh` 通过。
- 云端交叉编译：Windows amd64 12,754,944 字节（SHA256 `794cce986ed794f35a1dbb5dbea8950c96430c1c6fb1f7a9e4b9049746f614cb`）；Linux amd64 12,361,888 字节（SHA256 `40fcffc0e01bef6d8d4093ee7eb08fe522253d9c5aa584e81ec587fc68c1b273`），`version` 输出 `TarsSecureGuard v5.5.91`；README 体积口径按 Linux amd64 12.3 MB 回填。
- N6 基准基线在收口时于当前宿主环境重新采集（同一 N6 提交 `d42a4e2` 复测同样偏慢，确认不是 N1–N7 代码退化）；`check-bench.sh` 的 10% 阈值与抗抖动口径未改。

## [v5.5.90] - 2026-12-15

代码质量轮：不改行为，只把两个最长的注册/登记函数拆开，并用测试守住拆分后的不变量。

### Changed
- **工具注册表拆组**：`tools.go` 从 799 行降到 192 行，`initTools` 从 398 行降到 10 行，`registerV322Tools` 从 239 行降到 8 行；工具声明按基础/模型/文件/网络/智能体/治理分组到 `tools_registry.go`。
- **单一名称来源**：删除 34 处与 map 键重复的 `Name: "tars_..."`，由 `mergeTools` 在合并时把键写回 `Tool.Name`；`emptyObjectSchema()` 收敛 11 处重复的空参数 schema。
- **防护面板拆层**：`defense_ladder.go` 的 `defenseControls`（339 行）拆成快照读取 + L1–L5 五个分层函数，单函数最长 85 行；控制点、顺序与文案保持不变。

### Added
- `tools_registry_test.go`：守住“键等于 Name、描述非空、Handler 非空、数量不异常”四条不变量，防止以后新增工具时再次出现两处维护。

### Verification
- `go build ./...`、`go vet ./...`、`go test ./...`（含根包）通过；`bash scripts/check.sh --attacks` 全绿、攻击集 45/45。

## [v5.5.89] - 2026-12-14

派工单轮：把“谁在干什么、卡在哪、要不要我点头”做成编号 + 状态的闭环，接在 v5.5.88 的团队组网上。

### Added
- **派工单**：`/api/mesh/tasks` 列出自己派出的和派给自己的工单，每张有 01–99 编号、标题、说明、负责人和状态（已派工 / 执行中 / 待验收 / 已完成 / 已退回）。
- **派工**：`POST /api/mesh/tasks/dispatch` 由老板/管理员发起，可选指定设备或发给全部已连接设备；一张单一个目标，避免多人共用一张单互相覆盖回执。
- **回执**：`POST /api/mesh/tasks/receipt` 由被派工的一方“接单 / 交回执”，回执原文回到派工人的同一张单上。
- **验收**：`POST /api/mesh/tasks/verdict` 由派工人“通过验收 / 退回并写原因”；退回后状态回到可再提交，不会发出去就没下文。
- **只提醒要拍板的**：团队页顶部显示“N 张待验收”，只有待验收数量增加才弹站内/系统通知；执行中的单不打扰。
- **团队页派工单卡片**：编号徽章 + 状态标签 + 一行回执摘要；按钮只有接单、交回执、通过验收、退回四个。

### Changed
- 发现 socket 新增 `TSG-TASK/1` 协议标记，和团队通知 `TSG-TEAM/1` 分开；两者共用 UDP 18891，不额外开端口。
- 工单账本落盘 `state/team-tasks.json`，最多 200 条，权限 0600；重复包按消息 ID 去重。

### Security
- 工单用 mesh Ed25519 私钥签名，接收端只认 Hub 里已信任的能力卡；派给自己的单必须 `toFingerprint` 等于本机。
- 本机钉了 `mesh.ownerFingerprint` 时，只接受这台老板设备派来的工单；其他已信任设备自称老板也派不进来。
- 时间窗口 ±10 分钟，超时拒收；UDP 只发私网/回环地址，拒绝公网目标。
- 角色只决定“谁能派工”，准入仍由访问密钥 + 公钥指纹信任决定。

### Tests
- 根包新增签名/篡改、编号推进、状态机、错误目标、过期工单、重复派工、老板钉扎 7 条测试。
- `internal/mesh` 新增 `TSG-TASK/1` UDP 端到端送达与公网目标拒绝测试。
- 本版新增 4 条 HTTP 路由；接口文档与路由索引同步重新生成。

## [v5.5.88] - 2026-12-13

团队轮：把之前留在“角色模板”里的职业系统接回主界面，并把昵称、团队角色、访问密钥和群发通知接到多设备组网上。

### Added
- **我的团队页**：`frontend/app.9.network.js` 增加“我的团队身份 / 我的职业 / 团队通知”三块。昵称 1–32 字，角色分老板（owner）、管理员（admin）、员工（member）；只保留“保存身份”“生成/轮换”“发送”等少量按钮。
- **职业系统回到主线**：团队页直接显示当前职业并可切换；职业决定 AI 回答与模型，团队角色决定谁能发通知，两者分开。侧栏“角色模板”改名“职业模板”，“我的设备”改名“我的团队”。
- **团队身份签名广播**：`internal/mesh/profile.go` 新增 `Profile`，用 mesh Ed25519 私钥签名，随发现包 `TSG-DISCOVER/1` 广播；旧能力卡 canonical 不变。发现列表显示昵称/角色，并标 `profileValid`，冒充昵称不会被当成有效身份。
- **访问密钥**：`POST /api/mesh/access-key` 生成 24 字节随机钥，配置只存 `sha256` + 末尾 6 位提示，明文只返回一次；老板/管理员可生成/轮换，新设备信任时必须带对，已信任设备不受轮换影响。
- **老板通知**：`POST /api/mesh/notify/send` 由老板/管理员发 1–2000 字通知；消息用 mesh 私钥签名，复用发现器 UDP socket（`TSG-TEAM/1`）推到已连接设备，不再对局域网暴露第二个 HTTP 端口。接收端验签、只认已信任卡，并可用 `mesh.ownerFingerprint` 只收指定老板设备。
- **收件箱**：`GET /api/mesh/inbox` / `POST /api/mesh/inbox/read`，落盘 `state/team-inbox.json`，最多 200 条；前端 5 秒轮询，站内 toast + 浏览器系统通知。
- **发现端口修正**：v5.5.87 的 worker 未传 `Port`，实际绑定了随机端口，两台机器互相看不见；本版固定 `mesh.DiscoveryPort=18891`，测试服务已实测 `addr=0.0.0.0:18891`。

### Changed
- `mesh.trust` 请求体增加 `accessKey`；设置过访问密钥时必须带对，错误只返回笼统提示，不泄露卡片是否有效。
- `mesh.discover` 的 peer 增加 `nickname` / `role` / `profileValid`；`mesh.profile` 返回 `canNotify` / `ownerFingerprint` / `accessKeyHint`。
- 配置新增 `mesh.nickname` / `mesh.role` / `mesh.accessKeyHash` / `mesh.accessKeyHint` / `mesh.ownerFingerprint`；旧配置角色默认 `member`（最小权限）。

### Security
- 角色是团队分工，不是安全凭证；准入由访问密钥 + 公钥指纹信任决定，通知再由 Ed25519 签名和已信任卡二次校验。文档不把“自称老板”说成权限提升。
- 通知 UDP 只发私网/回环地址，拒绝公网目标；消息时间窗口 ±10 分钟，按 ID 去重，收件箱上限 200 条。
- 员工第一次信任一位自称老板的设备时，如果本机还没有老板指纹，会自动钉住该设备公钥；之后只收这台老板设备的通知。员工自己改角色不会改变这条钉扎。

### Tests
- `internal/mesh` 新增 Profile 签名/篡改、发现昵称角色、UDP 公网目标拒绝、UDP 团队消息端到端送达测试。
- 根包新增团队消息验签/篡改/重复入箱、访问密钥散列测试。
- 本版新增 5 条 HTTP 路由；`check-api-docs.py --write` 后 175 条已叙述 / 幽灵 0 / 未叙述 0。

## [v5.5.87] - 2026-12-13

小白化与多设备互联轮：把"看懂的按钮"和"找得到的桌面端"补回来，同时让组网从一张说明卡变成可用的自动发现。

### Added
- **我的设备页**：新增 `frontend/app.9.network.js`，从 `app.5.settings-hub.js` 拆出。页面只保留本机状态、附近设备、已连接、一键开启、搜索和首次"信任并连接"；DRF/QUIC/sidecar 等排查信息收进折叠的"高级信息"。
- **局域网自动发现**：`internal/mesh/discovery.go` 用纯标准库 UDP 广播签名能力卡（`TSG-DISCOVER/1`，端口 18891，10 秒一次，35 秒过期，单包上限 16KB）。收到只进"附近设备"，不自动授予任务执行权；`/api/mesh/trust` 验签、查过期、拒本机、按公钥指纹去重后才登记 Hub。
- **发现状态可诊断**：`/api/mesh/discover` 返回 `moduleEnabled` 与启动错误，页面能区分"未开启 / 功能开关没开 / 启动失败"，不再无限显示"正在启动"。
- **Tauri 可见入口**：关于页新增桌面客户端下载入口；`src-tauri` 版本与运行时同步到 5.5.87。

### Changed
- **导航收敛**：侧栏从 28 个页面/7 组改成常用 8 项 + "全部功能"（复用 Ctrl K），页面标题改成"防护设置 / 接口能力 / 共享状态 / 安全记录 / 角色模板 / 拦截记录 / 用量与费用"等白话。
- **轮询收敛**：设备页 5 秒刷新，离开页面立即清定时器，避免后台空转与 429。
- **Tauri 发布链**：`tauri-action` 改为 `includeRelease: false`，只构建矩阵产物，由最终 `release` job 统一创建 Release，避免矩阵任务和汇总任务争抢同一 Release。
- **托盘文案**：原"暂停防护/恢复防护"实际执行的是 `strict/normal`，改为"提高防护/恢复常规"，不把没有关闭分支的动作说成暂停。

### Fixed
- `frontend/index.html` 末尾多出的孤立 `</script>` 标签。
- 侧栏、命令面板与页面元数据三处旧技术标签不一致；UI 测试断言同步到新标签。

### Tests
- 新增 `mesh_discover_http_test.go`：篡改卡 403、过期卡 403、信任落盘且同一指纹只写一次、本机拒绝、禁用时发现页仍返回引导数据。
- `CGO_ENABLED=0 go test ./internal/mesh` 通过；根包 `CGO_ENABLED=0 go test .` 通过（约 17s）；前端事件门禁 11 文件 / innerHTML 106 / 内联事件 0。
- Tauri 本机无 Rust 工具链，未做编译验证；发布链只在 workflow 层修正，需下一次 tag 实跑确认。

## [v5.5.86] - 2026-12-13

维护轮：把"能过校验但语义不对"的密钥细节、无界出站和静默写失败收口，并把 v5.5.85 之后漂移的文档对齐。

### Fixed
- **密钥容器头部 keyid 从未被校验**：`internal/keyfile.Decode` 只算 `sha256(payload)[:8]` 覆盖到返回值，不比对头里存的 `[8:16]`；`cmd/tsg-audit-verify` 的独立解析器同样漏了，且第一版修法误用"容器整体校验和"前 8 字节当 keyid。现在两处都按载荷重算并比对，头部与载荷不一致即拒收。新增 `TestHeaderKeyIDMismatchRejected` 与 `TestLoadKeyAcceptsCanonicalEncoder` 黄金交叉测试——后者当场打回了第一版错误实现。
- **审计锚点写入失败是静默的**：`auditV3Checkpoint` 的 `MkdirAll`/`OpenFile`/`Write`/`Close` 错误全部直接 return，磁盘满或权限坏时现场看不到任何提示。现在每类失败都落 `[AUDIT-V3]` 日志，验签仍按锚点缺失/损坏处理，可用性口径不变。
- **更新资产下载无体积上限**：`pkg/update.downloadFile` 原来把响应体直接 `io.Copy` 到磁盘，坏镜像/恶意服务端可写满盘。现在 512MB 上限（Content-Length 预检 + `LimitReader` 溢出检测），失败清理半截文件。
- **社区 MCP 包下载可永久挂住**：`http.Get` 无总体超时，100MB 限制只截断不报溢出。现在 30 秒超时、超限即报错并删临时文件。
- **本地模型探测无超时**：就绪轮询与 LM Studio/Ollama 探测用裸 `http.Get`，端口能连但不回包会挂住启动路径。统一改 3 秒超时的回环专用 client（`Proxy=nil`）。

### Changed
- **文档对齐实现**：`AUDIT_CHAIN_SPEC` 补容器 v2 与 keyid 口径；`RELEASE_SIGNING` 重写为 Ed25519 + ML-DSA 双签、`.sig.pq`、`trustedPQKeys`/`requirePQ` 策略；`MESH_DESIGN`、`HOST_GUARD`、`AGENT_COLLAB`、`configuration`、`auto-update` 同步；`COMPATIBILITY` 加"仍停在 Go 1.22 口径"的显式警告，避免旧矩阵被当承诺。
- **门禁扩面**：覆盖率基线纳入 `internal/keyfile`（78%）与 `pkg/pqsign`（72%）；CI `race` 作业从根包扩到根包 + 四个新密码/签名包。
- **`set-version.sh` 支持无 git 副本**：云端交付目录没有 `.git`，原脚本 `git grep` 直接失败。新增 `find + grep` 回退，代码/文档提示/残留自检三条路径都可用。

### Tests
- 新增 keyid 错配、CLI 黄金交叉、更新下载上限、社区包下载、覆盖率门禁扩面相关测试；主树 473 文件 / 82,714 行 / 34 包 / 981 测试（`scripts/spec-facts.sh` 实测）；`check.sh --attacks` 全绿（攻击集 45/45）；`CGO_ENABLED=1 go test -race . ./internal/keyfile ./pkg/pqsign ./pkg/update ./pkg/mcp/community` 通过（根包 30.5s）。

## [v5.5.85] - 2026-12-13

后量子签名落地：密钥改成带头的容器，签名面统一为 Ed25519 + ML-DSA 双签，工具链抬到 Go 1.27。

### Added
- **密钥容器 v2（`internal/keyfile`）**：固定 28 字节头（magic `TSGKEY` / version / alg / keyid=sha256(payload)[:8] / created / payload 长度）+ 载荷 + 8 字节校验和。`Decode` 对 magic 不匹配返回 `ErrNotContainer`，magic 命中但校验失败绝不回退裸钥，避免损坏容器被当成裸钥读。
- **`pkg/pqsign`**：`Proof{Alg,Pub,Bind,Sig}`；Ed25519 身份钥给 ML-DSA 公钥签 `tsg-pq-bind-v1|sha256(edPub)|sha256(pqPub)` 绑定；`Verify` 先验绑定再验 ML-DSA；`VerifyWithPolicy` 用 `require` 决定 nil 证明的去留。
- **双签面**：更新清单（`.sig.pq` 资产发现、下载、白名单与 `requirePQ` 策略）、mesh 能力卡/信封、collab 委托票据、hostguard 报告（`.sig` + `.sig.pq` 两份分离签名）、community 社区包（`sig` + `pq` 字段）。旧 Ed25519 验签路径全部保留。
- **发布签名**：`release.yml` 支持 `TSG_SIGN_PQ_KEY_B64` 与 `TSG_SIGN_PQ_ALG`，有 PQ 密钥时给两份 `SHA256SUMS` 各生成 `.sig.pq`；缺密钥只发 Ed25519 并打 warning。
- **密钥工具**：`tsg-sign keygen` 额外生成 `id_mldsa65` 与 `.pub`；`sign` 支持 `-pq-key/-pq-alg/-pq-out`；`verify` 支持 `-pq-sig/-pq-pub`。三处密钥读取都先试容器 v2 再回退裸格式。

### Changed
- **工具链 Go 1.25 → 1.27**：`go.mod` 写 `go 1.27.0`，CI / nightly / release 共 9 处 `go-version` 改 1.27；README badge 与安装说明、`docs/BUILD.md`、`scripts/check.ps1` 同步。`CGO_ENABLED=0 go build ./...`、`go vet ./...` 在 1.27.0 下全绿，`go.sum` 仍为 0 字节。
- **审计钥 / mesh 钥落盘改容器**：`audit_v3.go` 新增 `auditDecodeKey`，读取先试容器再回退 32 字节裸钥，生成统一写 `AlgHMACSHA256` 容器；mesh 私钥支持 `AlgEd25519` 容器，并修正旧实现"读失败就生成新钥覆盖"的静默换身份问题——文件存在但不可读/不可解析时拒绝重建。
- **社区包策略**：`community.trustedPQKeys` / `community.requirePQ` 接入配置与 `SetTrustPQ`；`requirePQ=true` 时未签名包不能被 `allowUnsigned` 放行。

### Fixed
- mesh 私钥读取失败时静默生成新钥、导致节点身份漂移。
- `VerifyReport` 的错误构造改为 `errors.New` + `fmt.Errorf`，去掉 `errors.New(fmt.Sprintf(...))`。

### Tests
- 新增 `internal/keyfile`、`pkg/pqsign`、各签名面的双签测试；主树 470 文件 / 82,482 行 / 34 包 / 974 测试（`scripts/spec-facts.sh` 实测）。

### Known remaining
- `go test -race` 需要 CGO 与 gcc；本版已在云端 linux-amd64 跑根包 `CGO_ENABLED=1 go test -race .` 通过（30.4s），本机 Windows 无 gcc 时不跑。
- 真正的发布私钥、`TSG_SIGN_PQ_KEY_B64` 仍由外部保管，仓库内不落私钥。

## [v5.5.84] - 2026-12-13

维护期还债：先修正确性，再拆安全核心，最后把"对外说过头"的地方改成可核对的口径。

### Fixed
- **`cfgMu` 嵌套读锁可自死锁**：`userFromRequest` / `identityFromRequest` 在持读锁时再调 `gatewayAPIKey()` 取同一把读锁；Go 的 `RWMutex` 在有写者排队时会让新读者阻塞，形成"读锁等写锁、写锁等读锁"。新增 `gatewayAPIKeyLocked()` 供已持锁路径调用，`gatewayAPIKey()` 仍负责自己取锁。
- **`cascadeClampTenants` 在锁外改共享快照**：原实现直接改 `tenantsConfig()` 返回的切片，已发给请求的旧快照会被静默改写。新增 `cloneTenantsCfg()` 深拷贝（Tenants / Enabled / Router / Groups / Quota），改完整体替换。
- **配额落盘是每请求同步整文件写且失败静默**：`quotaRecord` 改为内存记账 + `atomic.Bool` 脏标记，1 秒 ticker 合并落盘；`quotaPersist` 改同目录 `.tmp` + `os.Rename` 原子写，失败留日志；`quotaLoad` 读/解析失败不再从 0 计。
- **WAF 关闭分支**：删除 `wafCheck` 开头的 `if !wafEnabled() { return "" }`。配置载入层会把 `false` 纠正为 `true`，防护层不再保留任何关闭出口；新增 `TestWAFHasNoOffSwitch` 守住。
- **更新器落 `.ps1` 再执行**：`pkg/update/restart.go` 不再往二进制同目录写脚本，改用 `-EncodedCommand`（不落盘、不需要 `-ExecutionPolicy Bypass`），参数按 PowerShell 单引号规则转义；库内不再 `os.Exit`，常驻进程用 `RestartAndExit`。
- **测试顺序依赖（`-shuffle` 暴露）**：`TestCollabDelegationChain` / `TestMCPPinFilterFlow` 只改 `TSG_APP_DIR` 却没有重置审计链，`t.TempDir()` 清理时审计文件句柄还开着，Windows 上 RemoveAll 失败。新增 `isolateAuditForTest()`，进/出测试各关闭并清空链缓存。
- **hostguard 的 `-ExecutionPolicy Bypass`**：`-EncodedCommand` 本来就不受执行策略约束，去掉多余特征串。

### Changed
- **`waf.go` 拆分**：PII 响应脱敏（规则、`piiResponseWriter`、flush）整体搬到 `pii_response.go`，`waf.go` 1,316 → 1,075 行；只移动代码，`TestPII|TestWAF|TestStage` 全过。
- **请求上下文贯通**：`ChatOpts` 增加 `Ctx`；openai-compat / ollama / custom / Anthropic / Gemini 出站全部 `NewRequestWithContext`，HTTP 入口传 `r.Context()`，客户端断开即取消上游。
- **provider 档案自报实测状态**：31 份 JSON 增加 `verified`（日期或 `unverified`），`/api/admin/v32/providers` 返回该字段；设置页对未实测档案标灰。按测试引用证据，OpenAI / Anthropic / DeepSeek / Ollama / HuggingFace 5 份有自动化回归（mock 后端），README 不再写"31 家都跑通了"。
- **发布矩阵标注实验构建**：所有 `*arm64*` 与 Android 资产名带 `-experimental`，Windows ARM64 的 Tauri 安装器加 `experimental-` 前缀；Release 说明单列"正经支持 / 实验构建"。
- **体积口径**：README 的 9.9 MB 改为"约 10 MB（以 Release 资产为准）"。

### Added
- `scripts/check-coverage.sh` + `docs/spec/coverage-baseline.txt`：`internal/defense` 90% / `internal/policy` 83% / `internal/core/audit` 52%，CI 新增 `coverage` job（实测 92.3 / 85.8 / 54.6）。
- `scripts/check.ps1`：Windows 本地门禁入口，自动找 Git Bash（拒绝 WSL 的 `System32\bash.exe`）与 Go。
- 测试：`TestWAFHasNoOffSwitch`、`TestCascadeClampDoesNotMutateSnapshot`、`TestChatOptsContextCancelsOutbound`、`TestProviderVerifiedField`、`TestProvidersAPIReturnsVerified`、更新器源码级 AV 约束 2 条。

### Fixed（门禁自身）
- `check-cfg-publish.py`：`ROOT` 按脚本位置解析，从任意 cwd 调用不再"扫 0 文件却 PASS"；根包文件数 <50 直接报错。
- `spec_lib.py`：`go` 不在 PATH 或 `go list` 失败时抛错并 `exit 2`，不再生成"Go 包 = -1"的假事实表。
- `check.sh` 第 7 步：非 git 仓库时打印 `SKIP`，不再误报"工作区干净"。
- `check-av-heuristics.py`：新增 `.go` 专用规则，程序内联 `"-ExecutionPolicy", "Bypass"` 即 FAIL；安装脚本里的手动 Bypass 不误判。

### Docs
- `docs/spec/_facts.md` / `docs/LAYERING.md` 重新生成：主树 458 文件 / 80,400 行 / 925 测试；根包 150 文件 / 38,159 行。
- README / README.en 数字改为引用事实表；provider 与体积口径同步。

### Known remaining（未在本版收口）
- `fmt.Errorf` 未包装 279 处、`http.Error` 33 处、裸 `WriteHeader` 36 处：需要按端点语义逐个改，不能机械替换；`style-check` 仍为 WARN。
- 审计链外部锚点（把每日链头发到本机之外）与 Authenticode 签名仍缺外部条件；`docs/OPTIMIZATION_BACKLOG.md` 标 `blocked`。
- 知识库族（`knowledge_base.go` 642 行 + `knowledge_merge.go` 316 行）与租户/认证族尚未搬包。

## [v5.5.83] - 2026-12-12

编译稳定性收口：同一份源码在不同路径能编出同一份二进制，每个模块都能单独编。

### Added
- **`scripts/check-modules.sh`**：25 个包逐个 `go build` + `go test -c`；`pkg/*` → `internal/*` 依赖白名单；九个重要模块存在性检查，缺一个即 FAIL。
- **`scripts/check-repro.sh`**：源码复制到两个路径各编一次比 SHA256，带「不带 `-trimpath`」对照组证明参数有效。
- **`scripts/build.ps1`**：Windows 构建入口，固定 `CGO_ENABLED=0`，没装 gcc 也能编。
- **`docs/BUILD.md`**：三条入口、四个固定参数的理由、模块清单与白名单、可复现实测、六类常见失败与处置。

### Changed
- `scripts/build.sh`：补 `-trimpath -buildvcs=false` 与版本注入（`VERSION` > `git describe` > 源码常量）；版本号统一剥掉 `v` 前缀，避免二进制里印出 `vv5.5.83`。
- `check.sh` 增至 18 项；CI 新增 `modules` job（模块门禁 + 可复现校验）。
- 版本号 5.5.82 → 5.5.83。

### Fixed
- 直接 `go build .` 在 Windows 无 gcc 时因默认 cgo 失败；README 源码构建段改为指向脚本。

## [v5.5.82] - 2026-12-12

杀软误报面收口：兼容层从「自动改系统安全设置」退回只读，卡巴斯基误报的代码根因被拔掉。

### Added
- **`scripts/check-av-heuristics.py`**：扫 `*.go` / `*.js` / `*.ps1` / `*.sh`，命中「改 Defender 排除 /
  关实时防护 / 卷影 / 改启动配置 / 批量改防火墙」即 FAIL；带 `--self-test`，已挂进 `check.sh` 3.85 步。
- **`docs/AV_COMPAT.md`**：误报成因、卡巴斯基隔离区恢复与排除项路径、OpenTIP 误报申诉、SHA256 校验，
  以及「不要整目录排除」的风险说明。
- **`AVCompatStatus` 新字段**：`vendors`（厂商归类）、`signed`（`present` / `none` / `unknown`）、
  `autoSystemChange`（恒 false）、`manualSteps`（用户侧处置步骤）。
- **`detectSelfSignature`**：用标准库 `debug/pe` 读自身证书目录表，判断有没有 Authenticode 签名块。
  只判断有无，不校验证书链——有签名块不等于证书可信。
- **`av_compat_test.go`** 五条：源码级禁串、快照字段形状、卡巴斯基步骤必须指到「管理排除项」、
  通用兜底不为空、前端不得再宣称「已登记为受信任程序」。

### Changed
- `av_compat_windows.go`：进程探测加卡巴斯基 `avp` / `avpui` / `kavfs` / `klnagent`；
  `isProcessRunning` 改成按 CSV 首列整行精确比对（`avp` 不再误命中 `avpui`）。
- `frontend/app.3.chat-models.js`：体检卡文案改为「程序不会自动修改系统安全设置」；
  检测到卡巴斯基时直接给出菜单路径；`signed === 'none'` 时补一句「未知发布者更容易被拦截」。
- `av_compat_other.go`：非 Windows 分支去掉已删除的 `Recommendations` 字段引用，保持只读语义。

### Removed
- `tryAddDefenderExclusion`（PowerShell 加 Defender 排除）、`tryRegisterTrusted`（写 HKCU 信任键）、
  `hasString`。这三个函数构成的「启动即关闭防护」链路是卡巴斯基判 HEUR:Trojan 的直接原因。

### 安全自审
- **删掉的是一条攻击链，不是一个便利功能**：无签名二进制 + 隐藏窗口 + 绕过执行策略 + 改安全设置，
  四件事同时出现即 T1562.001。任何一家杀软按规则判恶意都不算误判。
- **兼容字段不撒谎**：`defenderExcluded` / `trustedRegistered` 保留是为了不破坏老前端与外部脚本，
  值恒为 `false`；新增 `autoSystemChange: false` 让调用方一眼看出语义变了。
- **二进制实测**：交叉编译 `GOOS=windows` 产物里 `Add-MpPreference`、`Set-MpPreference` 各 0 次；
  `-ExecutionPolicy` 剩 1 处，来自 `tier1.go` 的智能体 shell 白名单**只读判定**，不是执行，未动。
- **未做（如实记录）**：代码签名（无证书）、Windows 版本资源（本机无 `rc.exe`/`windres`，生成不了 `.syso`）、
  更新器「落盘 ps1 + 绕过策略执行」的改造（动更新链路，需真机验证后再合）。

## [v5.5.81] - 2026-12-12

刀 3 第七刀：审计哈希链**本体**搬进 `internal/core/audit`，根包只留策略与 HTTP 面。

### Added
- **`internal/core/audit/entry.go`**：`Entry`（字段、JSON 标签、序列化顺序与历史文件逐字节一致）、
  `Genesis`、`AlgHMAC`、`MaxLineBytes`（8MB，与 `cmd/tsg-audit-verify` 对齐）、`DayLayout`。
- **`internal/core/audit/chain.go`**：`Options`（Dir / RetentionDays / Logf / Sanitize / HashForWrite /
  HashWant / KeyReadOnly / OnAppended / CheckAnchor / Now；前四项必填，缺了 `New` 直接报错）、
  `Chain` 方法 `FilePath` / `Append` / `SeedFor` / `Verify` / `ListDates` / `Reset` / `Close`。
- **`chain_test.go`** 两条：调用方预设的 `Hash`/`Alg` 被覆盖；损坏行（空 `prevHash`）验签报错不 panic。

### Changed
- `audit_v2.go` **523 → 310 行**：只保留 `AuditV2Entry` 别名、两个常量旧名、HMAC 策略
  （`auditHashForWrite` / `auditHashWant`，密钥不可用降级 legacy 且只告警一次）、目录缓存
  `auditV2DirPath`、装配 `mustAuditChain`、薄委托（`auditV2Write` / `auditV2FilePath` /
  `auditV2Verify` / `auditV2ListDates` / `auditV2SeedFor`），以及 verify/export 两个 handler。
- 链格式零变化：`Entry` 字段与标签原样搬；写盘仍是 `json.Marshal` + `\n`；HMAC 仍签
  `prevHash + 规范化 JSON`；`seedFor` 的"读中止不跨坏行续链""末行损坏 fail-close"两条语义原样保留。
- 续链与重置从"测试直接改包级变量"改为 `Chain.Reset()`：显式丢弃内存链头与文件句柄，
  下次 `Append` 重新 seed。生产里它也覆盖"审计文件被外部轮转"这一合法场景。

### 安全自审
- **收紧了信任边界**：`Append` 不再接受调用方传入的 `Hash`/`Alg`，一律清零后由 `HashForWrite`
  重算。原实现是"Hash 非空就信任"，上游一个 bug 就能写出看似带签名、实则未签的条目。
- **修掉一个验签器 panic**：错误信息里 `prev[:8]` / `e.PrevHash[:8]` 遇到空/短字段会崩，
  验签器最不该在"文件坏了"时自己先崩；改 `shortHash()` 安全截断。
- **清洗口径统一**（行为变化，如实记录）：旧实现只对 `detail` 做 `scrubSecretValues`，其余字段
  仅 `SanitizeField`；现在六个字段走同一口径（`scrubSecretValues(SanitizeField(s))`）。
  单向更严，不影响历史链（历史文件的 hash 按旧字节算，验签用的是 `HashWant` 而非写入路径）。
- 并发语义未变：写入走内部 mutex，`Verify`/`ListDates` 仍不加写锁（历史行为，读到半写行会被
  JSON 解析挡下并上报断点）。未引入新锁，不存在与 `cfgMu` 的锁序问题。

### 实测
- `go test ./...` 全绿（含审计 v3、锚点、seed 中止、读中止 fail-close 全族）；`check.sh --attacks` ALL PASS。
- 账本：149 文件、顶层 var 383→378（6 个链状态变量进结构体，新增 `auditChain`）、38,168→37,955 行、init 仍 6。

### 未做
- 知识库族（`knowledge_*` 3 文件 1,097 行）、租户/认证族（`tenant.go` 962 行 + `auth.go`/`authz_decide.go`）
  仍在根包，留刀 3 后续两版；刀 4（`routes.go`/`handlers.go` → `internal/httpapi`）未开始。

## [v5.5.80] - 2026-12-12

刀 3 第六刀：审计入口从"连调五个通道"改成"一个 Event + 有序分发"，落在 `internal/core/audit`。

### Added
- **`internal/core/audit`**：`Event`（原值 + `Safe*` 预清洗字段）、`Sink` 接口、
  `SinkFunc` 适配器、`Fanout`（保序分发、nil 跳过、**单通道 panic 隔离**并回调上报）、`Names()`。
- 根包 `audit_log_test`：通道顺序（filelog→memlog→chain→syslog→SSE）、文本行格式逐字符比对、
  未预清洗时退回现场清洗（防裸换行伪造）、真实 fanout 上的 panic 隔离。

### Changed
- `audit_log.go`：`auditLog(action, user, detail)` 签名不变，内部改为构造 `Event` 后分发给五条通道；
  通道顺序从"隐含在代码行序"变成显式登记。
- 同一条 detail 的清洗从 **3 次降到 1 次**（原来文本行算一次、SSE 再算一次）；JSONL 链与 syslog
  仍用原值——取证与篡改检测必须按落盘原文算，这一点没变。

### 安全自审
- 输出逐字节不变：文本行格式有专门用例逐字符比对（`[ts] ACTION=… USER=… IP=- DETAIL=…`）；
  JSONL 链字段、syslog 载荷、SSE 载荷的入参来源逐一对照过。
- 新增行为只有一条：某条通道 panic 时，后续通道**继续执行**，并且失败写进运行日志
  `[AUDIT_SINK_FAIL]`。原实现里 syslog 崩了 SSE 就收不到，属于"部分成功看起来正常"，
  这次是修正而非放宽。
- 未做：审计的哈希链本体（`audit_v2.go` 523 行）、锚定与签名（`audit_anchor_index.go` 483 行）
  仍在根包，下一版再搬；本版只动"入口与分发"，随时可回退。

### 实测
- `go test ./...` 全绿（16.3s）；`check.sh --attacks` ALL PASS。
- 账本：149 文件、顶层 var 382→383（`auditFanout`）、38,118→38,168 行、init 仍 6。

## [v5.5.79] - 2026-12-12

刀 3 第五刀：热路径无锁读清零（16 → 5，剩下全是启动期），顺带修掉一个真死锁。

### Changed
- **六处热路径无锁读改为锁保护读**：`allCloudCfgs`（模型列表，5 处）、
  `externalServerNames`、`callExternalMCPOpt`、`serperSearch`、`deriveSystemKey`（密钥派生）。
- **`callExternalMCPOpt` 改为锁内取副本**：原来 `server = &cfg.MCP.ExternalServers[i]`
  直接拿全局切片元素地址，然后持着它起子进程、跑满 60s 超时。热重载换数组后这个指针
  指向旧数组，且与并发写共享同一元素；现在复制一份局部值再用。
- **模块开关两个写入点拆锁**：`applyModuleStates` / `setModuleEnabled` 原来在 `modMu` 里
  直接写 `cfg.Modules`（等于无锁写配置，且违反 locktiers 的 TierConfig→TierRuntime 顺序）。
  改为先在运行态记状态、释放 `modMu`，再单独进 `cfgMu` 改配置并发布。
- **`saveConfig` / `saveConfigChecked` 加锁**：`SchemaVersion` 写入与序列化放进 `cfgMu`，
  磁盘写仍在锁外（TierConfig 内不做 IO）。
- `persona.go` 两处修正：`applyPersona` 原来 `defer cfgMu.Unlock()` 包住整个函数、
  中途调 `saveConfig`；`writePersonaMemory` 同样在锁内落盘。都改成"锁内改+发布 →
  解锁 → 落盘"。

### 出过一次真死锁（如实记录）
- 给 `saveConfig` 加自锁之后，`go test .` 直接卡死超时。`go test -timeout 45s` 的栈显示
  `persona.go:298` 在 `cfgMu` 写锁内调 `saveConfig`，而新 `saveConfig` 又要取同一把写锁。
- 修复后根包测试 16s 全绿。这次没有绕过去，而是把这条规则做成了门禁。

### Added
- `scripts/check-cfg-publish.py` 新增 **lock-io 规则**：函数体内 `cfgMu.Lock()` 之后、
  对应 `Unlock()` 之前出现 `saveConfig(`，或函数用 `defer cfgMu.Unlock()`
  却在锁内 `saveConfig`，都判违规。反向验证过：两个探针函数分别命中两条规则。

### 实测
- 无锁读 **16 → 5**（持锁 92 → 99）。剩下 5 个全是启动期单线程：
  `runGateway`、`discoverLocal`、`resolveInstallDataRoots`、`initModelAliases`、
  `configureServerMTLS`——保留在台账里不洗白，基线锁死 5。
- `go test ./...` 全绿；`check.sh --attacks` ALL PASS；账本 149 文件 / 382 var /
  38,118 行 / init 6。

## [v5.5.78] - 2026-12-11

刀 3 第四刀：给"读 cfg"立账，清掉连接层 8 个无锁读，并修正读口径。

### Added
- **`scripts/gen-cfg-read-audit.py`**：静态统计根包"读 cfg 的函数"分三类
  —— 持锁读（`cfgMu.RLock/Lock` 或 `withConfigSnapshot`）、构建期读（`loadConfig` 调用链、
  `init`）、**无锁读**。生成 `docs/CFG_READ_AUDIT.md` 与基线 `scripts/cfg_read_baseline.txt`。
  `--check` 模式只拦"新增无锁读"，`check.sh` **3.56 步**。
- 脚本第一版有假阳性：把 `d.cfg.Enabled`（DynadefEngine 自己的配置副本）当成全局 cfg，
  34 个"无锁读"里多出 10 个假的。用 `(?<![.\w])cfg\.` 修正后是 24 个。

### Changed
- 连接层 8 个读取函数由无锁读改为**锁保护读**：`v32RespCacheEnabled/TTL/Max`、
  `v32CircuitDefaults`、`providerEffectiveURL/APIKey/Enabled/EffectiveModels`。
  无锁读 **24 → 16**，持锁读 84 → 92。

### 安全自审（一次被测试打回的方案）
- 最初把这 8 个函数改成读 `cfgSnapshot()`，**8 个测试立刻红**：测试直接 `cfg.X = …`
  构造场景、没有发布快照，读方拿到零值（熔断阈值 5/30/60、缓存 TTL 全失效）。
- 这不是测试的错，是方案的纪律成本：只要还有任何一条"改 cfg 不发布"的路径，
  快照就静默过期。因此读口径改为**锁保护优先**（与既有 84 个函数一致、零分配、
  不依赖发布纪律），`state.Store` 降为"长期持有配置"的补充能力，
  并如实标注**目前无生产消费者**——不假装它已在主链路上生效。写进 ADR-0013 新增章节。
- 死锁排查：这 8 个函数的调用点（`cbAllow`、provider 选择、缓存读写）均不持 `cfgMu`，
  改动后 `go test .` 16s 全绿，含熔断状态机与缓存 TTL 用例。

### 实测
- `go test ./...` 全绿；`check.sh --attacks` ALL PASS（17 项，新增 3.56 步）。
- 账本：文件 149、顶层 var 382、行数 38,070→38,086、`init()` 仍 6。

## [v5.5.77] - 2026-12-11

刀 3 第三刀：运行期写入点全部"改完即发布"，并把这条规则做成门禁。

### Changed
- 四个运行期写入点补 `publishCfgLocked()`（锁内调用，不自锁）：
  `firewallReconcile` 降级回 passive、`setModuleState`、`setSecurityHeaders`（CSP 默认启用）、
  `wlRollbackKind`（白名单完整性失配回退，两个分支）。
- `setSecurityHeaders` 特意只在**真的改动时**发布：这是每请求都会走到的路径，
  无条件复制一份配置会造成每请求分配。
- `publishCfg()` 改为自取写锁后调用 `publishCfgLocked()`，两个入口语义写清：
  无锁上下文用前者，已持锁用后者。

### Added
- **`scripts/check-cfg-publish.py`** + `check.sh` **3.55 步**：根包任何函数只要写了
  `cfg.<字段> = …`，必须出现 `publishCfg(` / `publishCfgLocked(` / `saveConfig(` 之一。
  构建期函数（`validateAndCorrectConfig`/`resolvePaths`/`applyModulesFromConfig`/
  `applyTenantsFromLoad`/`enforceDefaultKeyChannel`/`wlValidateOnLoad`）在白名单，
  脚本额外**核对它们的调用点只在 `config.go`**——别人一调用，白名单立刻失效报错。
- **`docs/adr/0013-shared-state-ownership.md`**：A 案立项（背景、三备选、决定、后果、未做）。

### 安全自审
- 门禁有效性做过反向验证：临时加一个只写 `cfg.Security.WAFEnabled` 的函数，
  脚本报 1 处违规并以退出码 1 失败；删掉后回到 0。不是"永远绿"的空检查。
- 死锁风险：`publishCfgLocked` 不取锁，只可在已持 `cfgMu` 写锁的位置调用；
  四处新调用点全在 `cfgMu.Lock()` 与 `Unlock()` 之间（`wlRollbackKind` 的第一处在
  `withConfigSnapshot` 回调内，该封装本身持写锁）。
- 未解决项照实记：`cfg` 变量本身在 `loadConfig` 构建期仍是无锁写；
  读取点尚未切到 `cfgSnapshot()`。两条都写进了 ADR-0013「仍未解决 / 未做」。

### 实测
- `go test ./...` 全绿（根包 16s）；`check.sh --attacks` ALL PASS（新增第 3.55 步后共 16 项）。
- 账本：文件 149、顶层 var 382、行数 38,058→38,070、`init()` 仍 6。

## [v5.5.76] - 2026-12-11

刀 3 第二刀：配置快照载体 `state.Store` 落地，`loadConfig` 出口发布快照。
本版**不改任何读取点**，因此零行为变化；目的是先把"发布"这条腿立住。

### Added
- **`internal/state/store.go`**：`Store`（`atomic.Pointer[Config]`）+
  `Save`（复制后发布，传 nil 保持上一份）/ `Load`（未发布时返回零值而非 nil）/
  `Published`。快照发布后视为**不可变**，读方可无锁长期持有。
- **`config_store.go`**（根包）：`cfgStore`、`publishCfg()`（锁内取 cfg 复制后发布）、
  `cfgSnapshot()`。
- **测试**：`internal/state/store_test.go` 四条（副本语义 / 未发布返回零值 /
  `Save(nil)` 不清空 / 20 万次并发读的撕裂检测——两套配置的
  `SchemaVersion`+`Mode`+`APIKey` 必须一一对应，混搭即失败）；
  `config_store_test.go` 三条（发布值与 cfg 一致 / 发布后改 cfg 不影响快照 /
  `loadConfig` 出口必有快照且含默认值）。

### Changed
- `loadConfig` 注册 `defer publishCfg()` 于**最前**（故最后执行），
  确保 schema 迁移、默认值补齐、别名重建之后才对外可见；schema 失败的提前返回
  分支同样会发布——此时发布的是"已补齐的安全默认值"，不会让读方拿到 nil。
- `resetConfigForTest` 在恢复全局 cfg 后补一次 `publishCfg()`，
  避免用例之间把过期快照留给后续用例。

### 安全自审
- 为什么这版敢"不改读取点"：快照没有消费者，行为不可能变；
  但它把"改完不发布 → 读方看不到"变成一个新的可观测状态，
  所以下一版必须先处理运行期写入点（79 处 `cfg.X =`，其中 35 处在 `config.go`
  构建期、其余散在 `whitelist`/`sec_profile`/`csp`/`persona`/`handlers`/`adapt` 等）。
- 未发布路径的读方拿到零值配置：对 `WAFEnabled=false` 这类默认开启项是危险的，
  因此 `Published()` 一并提供，切读取点时要先断言"启动后必已发布"。

### 实测
- `go test ./...` 全绿；六目标交叉编译通过；`check.sh --attacks` ALL PASS。
- 账本：文件 148→149（新增 `config_store.go`）、顶层 var 381→382（`cfgStore`）、
  行数 38,018→38,058、`init()` 仍 6。

## [v5.5.75] - 2026-12-11

刀 3 第一刀（A 案）：配置类型族 39 个类型搬进新建的 `internal/state`，根包保留类型别名。

### Changed
- **`internal/state/config_types.go`**（新）：`Config` 及其依赖闭包共 39 个类型
  （`CloudCfg`/`FirewallCfg`/`User`/`Tenant*`/`Persona*`/`Pricing`/`MTLSConfig`/`CSPConfig` …）。
  闭包由 AST 独立统计得出：涉及 14 个源文件，全部类型**零方法**，跨包依赖只有
  `encoding/json` 与 `time`——这是能整族搬走的前提。
- **`config_alias.go`**（新）：39 行 `type X = state.X`。别名不产生新类型，
  根包 59 个文件的 `cfg.Security.X` 读法、`saveConfig(cfg)` 传值、JSON 标签全部零改动。
- 源文件已删对应类型定义（`config.go` 等 14 个），行数净变化见账本。
- **`.gitignore`**：运行时目录规则 `state/` 会误伤源码包，加 `!internal/state/` 例外。

### 为什么先只搬类型、不搬变量
`cfg`/`cfgMu` 是两个不同的东西：类型是**形状**，变量是**生命周期**。先把形状搬走，
调用点零改动就能验证"这族类型确实自成闭包"；变量搬迁（原子快照 holder）留到下一版，
届时 diff 只会碰到读写点，不会和类型定义混在一起。一次改两件事，出问题分不清是谁的。

### 安全自审
- 类型搬走但**别名指向同一底层类型**，不存在"新旧两个 Config"——`reflect` 看到的仍是 39 个类型，
  JSON 反序列化、schema 迁移链、审计里的 `cfg` 打印口径均不变。
- 无方法体搬迁 = 无逻辑改动；`go vet` 与根包 16s 测试全绿。
- 隐性风险一条：若后续给这些类型加方法，必须写在 `internal/state` 里
  （Go 不允许给外部包类型定义方法），这一点已写进包注释。

### 实测
- 六目标交叉编译通过；`bash scripts/check.sh --attacks` ALL PASS。
- 账本（只统计根包）：文件 147→148（新增 `config_alias.go`）、顶层 var 381→381
  （别名不是 var）、行数 38,359→38,018、`init()` 仍 6。

## [v5.5.74] - 2026-12-11

刀 2 第四刀：SSRF 判定与拨号实现搬进 `internal/platform`，**审计点改成入参**。
这是本项里第一条"有副作用"的适配器搬迁——它原来直接调 `auditLog`。

### Changed
- **`internal/platform/ssrf.go`**：`SSRFSafeDialContext` / `SSRFGuardedClient` /
  `SSRFRedirectURL` / `SSRFBlockReason`。判定逻辑一字未改，只是把"拒绝了要记哪条审计"
  从写死的 `auditLog("SSRF_BLOCKED", ...)` 换成注入的 `report func(detail string)`。
- **根包 `ssrf_guard.go`** 只剩四行委托 + `auditSSRFBlocked`（事件名与 here 不变：
  `SSRF_BLOCKED` / actor `system`）。调用点与两个回归测试（`ssrf_regression_test`、
  `ssrf_transition_test`）零改动，`ssrfBlockReason` 留薄委托。
- 分界的意义：平台包里的判定代码**没有 auditLog**，谁想在不记审计的情况下复用这套判定，
  必须显式传 `nil`——是个有意识的动作，而不是忘写。

### 安全自审
- 判定口径未变：仍走同一份 `isPrivate`/回环/链路本地/云元数据/过渡形式检查，
  `SSRFBlockReason` 导出后根包测试用同一函数断言，未出现两套口径。
- 审计未丢：报告函数是函数值直接传入（不是启动期注册的钩子），不存在"忘记 wire 就静默失声"的路径。
- 测试证据：`go test .`（根包，16s）全绿，含 SSRF 回归与过渡形式两组用例。

### 实测
- 六目标交叉编译通过；`bash scripts/check.sh --attacks` ALL PASS（15 项）。
- 账本：文件 147→147（`ssrf_guard.go` 留根包做策略与委托）、行数 38,546→38,359，`init()` 仍 6。

## [v5.5.73] - 2026-12-11

刀 2 第三刀：磁盘容量与窗口属性这两条平台实现搬进 `internal/platform`。
选它们是因为零业务耦合——只调 `Statfs` / `GetDiskFreeSpaceExW`，不读配置、不写审计。

### Changed
- **`internal/platform/disk*.go`**：`DiskUsage` 结构 + `GetDiskUsage(path)`（Unix `Statfs` /
  Windows `kernel32!GetDiskFreeSpaceExW`）+ `HideWindowAttr()`。
- 根包用**类型别名 + 薄委托**接住旧名：`type diskUsage = platform.DiskUsage`、
  `getDiskUsage` / `hideWindowAttr` 各一行转发。这三个名字在 `doctor`、`hardware`、
  `device`、`clientlauncher` 里直接使用，改名只会制造无意义 diff。

### 实测
- `go test ./...` 全绿；linux / windows / darwin 三平台编译通过。
- 账本：文件 148→147、顶层 var 381→381、行数 38,595→38,546（`device.go` 留根包、新增一行委托文件），`init()` 仍 6。

## [v5.5.72] - 2026-12-11

刀 2 第二刀：Rust 守卫 sidecar 的**传输侧**搬进 `internal/platform`，根包只留策略。
这一刀原本被当成"必须先有 `internal/state`"的代表，实际做下来发现**不成立**——
它的状态依赖只有一处"读配置决定开不开"，把这一处上移就够了。

### Changed
- **`internal/platform/rustguard*.go`**：UDS 长连接、行 JSON 协议、每次请求重设 deadline、
  失败即重置连接，以及 `RustGuardMinBytes` / `RustGuardTimeout` 两个阈值常量。
  搬过去的代码不认识 `cfg`、不写审计。
- **根包 `guard_rust.go` 只回答三个只有网关知道的问题**：现在启用吗（读 `cfg`）、
  多长值得送 sidecar、对拍不一致记哪条审计（`GUARD_RUST_DIFF` / `_UNAVAILABLE` / `_COMPARE_ACTIVE`）。
  `rustGuardScan` / `rustGuardPII` 留薄委托，影子对拍脚本与测试沿用旧名。

### 决策（写进 ADR-0012）
不是所有"碰共享状态"的适配器都要等 `internal/state`：先问一句**这个状态是"策略"还是"机构"**。
"要不要走 sidecar"是策略，天然属于根包；"连接怎么建、超时多重"是机构，属于适配器。
策略上移之后，适配器就不需要认识配置——这比先造一个 state 包再往里塞指针干净得多。
`av_compat` 不属于这一类：它自己就是个 HTTP handler 带缓存、带审计，是"核心逻辑裹 I/O 外衣"，
要动它得先拆 handler 与扫描器，仍留到后面。

### 实测
- `go test ./...` 全绿（影子对拍测试按 `TSG_GUARD_SOCK` 条件跳过，行为不变）；
  linux / windows / darwin 三平台编译通过。
- `bash scripts/check.sh --attacks` **ALL PASS，15 项**。
- 账本继续下降：**文件 150→148、顶层 var 383→381、行数 38,734→38,595**，`init()` 仍 6。

### 未做（如实记录）
- 刀 2 剩余的 `av_compat` / `circuit` / `pool` / `self_protect` 未动（要拆 handler 与扫描器，
  或者要给根包的共享 HTTP 客户端做注入）。
- 刀 3（核心层分块）、刀 4（HTTP 面收尾）未开始；`internal/state` 仍未创建——
  本轮结论是它没到该出现的时候。

## [v5.5.71] - 2026-12-11

根包拆包**刀 2 的第一刀**：把适配器层里两条真正的 I/O 通道搬出去——系统日志（`log/syslog` /
`eventcreate`）与日志文件句柄管线（常开句柄 + 按天轮转）。选它们当试点，是因为它们碰的状态
全是包内私有的（互斥锁、句柄表、目录），不需要先把 `cfg`/`mu`/`logs` 的归属定下来。

### Changed
- **`internal/platform/syslog.go` + `syslog_{unix,windows}.go`**：`SyslogLevel` 与
  `SyslogInit/Write/Close` 搬进平台包。根包 `syslog.go` 只保留"一条事件同时落三条通道"
  的策略（系统日志 + 按前缀文件日志 + 内存日志）——这三条通道各有各的宿主，缝它们的胶水
  必须留在根包，否则平台包就得反向依赖网关。级别常量用 `type SyslogLevel = platform.SyslogLevel`
  别名 + `const` 一一映射，调用点零改动。
- **`internal/platform/filelog.go`**：`InitFileLogging(dir)` / `FileLog(prefix,line)` /
  `CloseFileLogHandles()` / `LogFileDir()`。根包 `logging.go` 从 98 行降到 25 行，只剩
  "日志目录 = exe 同目录的 logs/"这条部署知识 + 两个薄委托；`handlers.go`、`tenant.go`
  读审计日志文件改走 `platform.LogFileDir()`，不再直接读根包的 `logFileDir`。
- **测试跟着实现搬**：`TestV322FileLog{PersistentHandle,DayRollover,Concurrent}` 与两个
  A/B 基准从 `perf_filelog_http_test.go` 切到 `internal/platform/filelog_test.go`，
  原文件改名 `perf_pool_http_test.go` 只留池化与 tier1 解析用例。用例名保留 `TestV322`
  前缀：仓库 spec 统计按全仓计 `TestV/TestM` 命名数，改名会让基线无故漂移。

### 实测
- `go test ./...` 全绿，`go test ./internal/platform/` 新增的三条日志用例与两个基准通过。
- 六目标交叉编译通过；`bash scripts/check.sh --attacks` **ALL PASS，15 项**。
- 账本继续下降：**文件 152→150、顶层 var 391→383、行数 38,913→38,734**，`init()` 仍 6。

### 未做（如实记录）
- **刀 2 的其余部分（`av_compat` / `guard_rust` / `circuit` / `pool` / `self_protect`）未动**。
  它们依赖 `cfg`/`cfgMu`/`mu`/`logs` 这类跨 59/39/26/14 文件的共享状态，必须先有
  `internal/state` 的形状决策；本轮试点的结论是"胶水留根包"这条路可行，但还没有到
  能给状态定归属的程度。
- 刀 3（核心层）、刀 4（HTTP 面）未开始。

## [v5.5.70] - 2026-12-11

根包拆包的**刀 1**：把适配器层里真正"无状态"的平台叶子搬进 `internal/platform`。
判据不是"看着像适配器"，而是用 `go/ast` 算出来的：搬走它，既不用把根包状态传进去，
也不用它反向调用根包。159 个文件里满足这个条件的只有 13 个，属于适配器层的 7 个本轮搬完。

### Changed
- **平台叶子进 `internal/platform`**：`PhysicalMemoryGB()`（linux/windows/darwin）、
  `ApplyHiddenWindow(cmd)`（windows / 非 windows 双实现）、`Tier1ExecCmd(cmd, timeout)`
  （unix 进程组 / windows Job Object）。根包侧 7 个文件删除，调用点 8 处改限定名，
  行数与文件数同步下降：**159 → 152 文件、39,224 → 38,913 行、398 → 391 顶层 var**。
- **darwin 内存探测去掉 `runCmd` 依赖**：改用 `syscall.Sysctl("hw.memsize")`。内存总量是只读常量，
  不该占一条 tier1 命令白名单条目——搬包正好把这层依赖消掉，而不是搬过去再塞回来。
- **Windows 进程树清理去重**：`tier1_windows.go` 与 `sidecar_hub_windows.go` 此前各写一份
  "建 KillOnClose Job + 按 pid 绑定 + 失败降级单进程 Kill"，现共用 `platform.AttachKillTree(cmd)`。
  `sidecar_hub_windows.go` 从 70 行降到 38 行。

### Added
- `internal/platform/proctree_windows.go` 新增 `AttachKillTree`，把 Job Object 的"建、绑、降级、幂等强杀"
  收成一处；`Tier1ExecCmd` 与 sidecar 都走它。

### 实测
- 六目标交叉编译通过（linux/amd64·arm64、darwin/amd64·arm64、windows/amd64·arm64）；
  其中 windows 目标此前因 Job 符号被搬走而红过一次，正是这次去重解决的。
- `go test ./...` 全绿；`bash scripts/check.sh --attacks` **ALL PASS，15 项**。
- 账本三项全部下降（文件 −7、顶层 var −7），符合 ADR-0012 的"每刀数字必须下降"验收。

### 未做（如实记录）
- **刀 2–4 未开始**。刀 2 的前提是共享状态归属决策（`cfg` 59 文件、`cfgMu` 39、`mu` 26、`logs` 14），
  这个决定需要真机行为对照，不适合在一轮里顺手做掉；刀 3（核心层）、刀 4（HTTP 面）在其后。
  详见 `docs/adr/0012-root-layering-plan.md`。

## [v5.5.69] - 2026-12-11

这一版对根包 god package 只做一件事：**立账**。四项链路债的前三条（前端单文件、
三条授权轨、接口文档无账）都已收口，最后一条是 159 个文件装在一个 `package main`
里。拆之前先取证，取证结果直接推翻了"按文件搬"的思路，所以这轮**刻意不搬任何代码**：
先把"拆什么、按什么顺序、怎么证明没拆坏"变成可校验的物，下一轮再动第一刀。

### Added
- **根包结构账本 `docs/LAYERING.md`**（自动生成）：结构快照（文件 159 / 39,224 行 /
  顶层 `var` 398 / `init()` 6）、6 处 `init()` 的副作用摘录、跨文件共享状态榜（`cfg` 被
  59 个文件引用、`cfgMu` 39、`mu` 26、`logs` 14、`kb` 11）、逐文件画像（行数 / 顶层 var /
  init / 顶层符号被外部引用数）。
- **`scripts/gen-layer-map.py`**：`--write` 生成账本，`--check` 校验。校验只认三项结构性数字
  （文件数 / 顶层 var 数 / init 数），**行数只记录不校验**——根包每天都在长行数，拿行数当红线
  只会逼出"改基线"这种绕过方式。
- **`check.sh` 3.9 步**接入上述门禁：结构变了没重新生成账本就红，改动必须出现在 diff 里。
- **`docs/adr/0012-root-layering-plan.md`**：四刀顺序（适配器无状态叶子 → 适配器剩余 →
  核心层按依赖倒序逐块 → HTTP 面收尾）、每刀六条验收（172 路由不变 / 审计格式不变 /
  21 项安全矩阵不变 / 无循环依赖 / 每刀一个可 revert 的 commit / 账本数字必须下降），
  以及被判掉的四个方案（一次性全拆、按目录搬、先立空壳包、用重写工具改包名）。

### Changed
- `docs/INDEX.md`：权威表加 `LAYERING.md` 一行；待办里把这条债写成"进行中（已立账未动刀）"，
  并记下本轮取证的关键结论。
- 顺手修了 `docs/INDEX.md` 里一处过期口径：`spec/api-docs-uncovered.baseline` 的"当前 120"
  在 v5.5.68 已改成 0，索引没跟上。

### 实测
- 账本数字与 `go/ast` 独立统计**逐项一致**：文件 159、行数 39,224、顶层 var 398、`init()` 6；
  Python 口径（列 0 的 `var (` 块成员 + 单行 `var X`）与 ast 结果同为 398，可放心用于门禁。
- 反例验证：临时加一个只含一行顶层 `var` 的新文件，`--check` 立刻报"账本过期"（文件160/var399），
  删掉即恢复 PASS（临时文件已清理，未入仓）。
- `bash scripts/spec-facts.sh && bash scripts/check.sh --attacks` 全绿（15 项，新增 3.9 步）。

### 未做（如实记录）
- **一行 `.go` 都没动**：不新建包、不导出符号、不调 `init()` 顺序。第一刀（适配器层无状态叶子）
  留到下一轮，连带要定"`cfg`/`mu`/`logs` 这类跨文件共享状态归核心层还是抽独立 state 包"——
  这个决策需要带耦合数据讨论，不在本轮凭感觉写死。
- 身份解析那处已知不一致（中间件认 OAuth 会话、`requireRole` 只认 API Key）仍未动，
  属改默认安全姿态，须真机验证。

## [v5.5.68] - 2026-12-11

这一版收口剩下两条在"能用但会滚雪球"的结构债：前端那个 6,300 行的单文件，和
172 条路由里 120 条没人写过的接口文档。两件都不是新功能，而是**让下一次改动
不至于踩空**——前者让前端不再是一个巨石，后者让"加了接口不写文档"当场报红。

### Changed
- **前端从单文件拆成"入口 + 样式 + 8 个脚本"**：`frontend/index.html` 从 6,243 行
  降到 166 行（只剩骨架），样式整段移到 `frontend/app.css`，脚本按文件里**原有的分节注释**
  切成 `app.1.core`（状态/API/事件委派/路由）、`app.2.dashboard`、`app.3.chat-models`、
  `app.4.security`、`app.5.settings-hub`、`app.6.chrome`（主题/Toast/命令面板/弹窗）、
  `app.7.defense-ops`、`app.8.data-init`。
  - 切法是机械的：去掉 IIFE 外壳，按分节切片，每片自带 `'use strict'`，按序加载、
    共享同一全局脚本作用域——**没有重排、没有改写任何一行逻辑**；拆分脚本对每处切点
    都做断言（分节标记唯一、总行数守恒），任何一条不符就整体不写盘。
  - `go:embed frontend/*` 与单二进制交付形态不变；新增 `frontend_assets.go`，只放行
    `/app.css` 与 `/app.<序号>.<名字>.js`（正则钉死形状，`loading.html` 这类桌面壳专用
    文件不外露），并与入口同属公共路由（内容是固定静态资源，不含租户/密钥）。
  - 拆完暴露出一个副作用：顶层 `const State` 现在仍是脚本作用域而非 `window` 属性，
    与 IIFE 时的封装程度一致（浏览器里 `window.State` 依旧 `undefined`，实测确认）。
- **接口文档补齐 120 条叙述**：`docs/api-reference.md` 新增第 15–26 节（站点与搜索、
  对话与上游协议兼容、本地模型与设备、安全中心、管理运维、租户与共享上下文、
  更新与 MCP 市场、智能体与工具、观测、治理层 v3.2–v3.8、国际化、OAuth），按
  `docs/API_ROUTES.md` 的注册分组逐条写方法、角色下限、参数与"能做什么/不能做什么"。
  未叙述路由从 **120 降到 0**，`docs/spec/api-docs-uncovered.baseline` 写 0，
  `docs/API_COVERAGE.md` 刷新为 167/167。

### Fixed
- **接口文档门禁的两处覆盖盲区**：`/` 与 `/v1`、`/v1beta/`、`/oauth/`、`/mcp`、`/metrics`
  这类非 `/api` 前缀此前**永远算"未叙述"**——因为匹配正则只认 `/api/…`、`/health`、
  `/ws/events`。现在根路径按行内代码 `` `/` `` 认（正文里的斜杠不算），非 `/api` 前缀
  按白名单前缀并入，`--self-test` 同步加了"根路径只认内联代码"的反例。
- **`TestV420EmbedCompleteness` 由硬编码清单改为按目录枚举**：前端一拆，硬编码清单必漏项。

### Added
- `TestFrontendBundleIsSplit`（`frontend_bundle_test.go`）：锁住"已经拆开"这件事——
  入口不许有内联 `<style>`/`<script>`、8 个脚本按序号顺序引用（顺序即依赖）、
  每个文件 ≤800 行、每文件开头必须 `'use strict'`。另加测试辅助 `frontendSource()`，
  把"前端里有这段"的断言从"只读 index.html"改为读整包（入口+样式+脚本）。
- `scripts/check-html-events.py` 适配拆模块：规则 A（内联事件）逐文件查且报文件名；
  B/C/D/E 在整包文本上查（escHtml 与动作表在 `app.1`，使用点分散在各模块）；
  新增规则 F——**入口不许再出现内联 `<style>`/`<script>`**，防止东西塞回去。
  `--self-test` 仍是 6 反例 + 1 正例。

### 实测
- 静态资源：`/` 200 text/html、`/app.css` 200 text/css、`/app.1.core.js` 与
  `/app.8.data-init.js` 200 application/javascript；`/loading.html` 401（鉴权挡住，
  未暴露）、`/app.9.evil.js` 404（正则不放行）。
- 浏览器（无头 Chromium，同一脚本分别跑 v5.5.67 与 v5.5.68 对比）：样式命中值一致
  （`.nav-item` 计算样式 `flex|10px|12px`），10 个一级导航逐个点击内容全渲染，
  主题 `null→light`、语言 `tsg_lang=en`、事件委派仍生效；
  **报错类别与 v5.5.67 完全一致**（`Transition was skipped` 与限流的 429），
  没有新增错误类别。
- 门禁：`check-html-events.py` 10 个文件、内联事件 0、动作 55/55 对应、innerHTML 107 ≤ 107；
  `check-api-docs.py` 167 条路由、幽灵 0、未叙述 0（基线 0）。

### 未做（如实记录）
- **根包 god package 三层拆包（HTTP 面/核心逻辑/适配器）本轮未动**。根包现在 ~90 个文件、
  5.6 万行，处理器之间通过包级状态（`mu`/`cfg`/`dyna`/`waf`/`kb`…）与数百个未导出符号
  耦合，拆包要先批量导出符号并重接所有调用点，属"改一次、全线动"的工程，
  塞进一轮必然以半成品或红灯收场。它是四项链路债里最后一项，需要独立一轮 + 分文件
  依赖清单工具，不在本轮假称完成。


## [v5.5.67] - 2026-12-11

这一版拆的是前端那条"有转义函数、但仍然能注入"的结构债：`escHtml` 一直在，可它只保护
HTML 层；事件全写成内联属性后，参数又落进属性里的 **JS 字符串字面量**，只要值里带一个
单引号就能闭合字符串、逃出属性。两层转义，只做了一层。

### Changed
- **79 处内联事件改为事件委派**：`onclick="fn('…')"` / `onchange="fn(this.value)"`
  全部改成 `data-tsg-click` / `data-tsg-change` / `data-tsg-move` 加
  `data-tsg-arg(N)`、`data-tsg-idx`，由页内唯一一层委派按事件类型分派到
  `TSG_ACTIONS`。改动覆盖静态 markup（14 处）与模板字符串（65 处），含
  拼接实参（`_mcpAct`、`_govTab`、`_kbDel`、`opsLoad/opsWrite`）与嵌套模板（Hub 卡片的 `_nav`）。
- **动作名与实现一一对应**：`nav`、`switchSecurityTab`、`togglePwdVisibility` 等 55 个动作
  集中在一张表里，handler 收到的元素就是被点的元素（`el`），比原来追加的 `this` 更准——
  点中按钮里的 `<span>` 也能命中同一动作。
- **动态实参一律过 `escHtml`**：拼接进属性的值（条目 id、MCP 名称、运维键名等）统一包裹；
  数字索引与"两个字面量二选一"的三元表达式除外。
- `mouseenter` 改用 `mouseover` + `relatedTarget` 判重（命令面板的悬停高亮），
  语义与原来一致：只在真正进入元素时触发一次。

### Fixed
- `escHtml` 补齐单引号：`& < > " '` 五字符全转。此前漏 `'`，凡是把值拼进属性里 JS 字符串的
  位置（v5.5.67 之前有 79 处）都能被一个单引号闭合逃逸。转义函数本身从"够用"变成"该转的都转"。

### Added
- `scripts/check-html-events.py`：五条规则，任何一条不满足就失败。
  1. **零内联事件**：源码里不许再出现 `on<事件>="`（这个形状只可能是内联属性，无误报空间）；
  2. `escHtml` 必须转全五个字符（漏一个就红）；
  3. 动作名与实现**双向**对应：`data-tsg-*` 用了没实现的（点了没反应）红，
     实现了没人用的（改名后的死代码）也红；
  4. 拼进 `data-tsg-arg(N)` 的表达式必须过 `escHtml`（数字索引、字面量三元除外）；
  5. `innerHTML` 计数钉天花板（当前 107，只减不增），防止收口之后又悄悄涨回去。
  `--self-test` 用 6 个反例 + 1 个正例先证明门禁抓得住问题。
- `check.sh` 3.8 步接入上述门禁（先自测再校验），与 3.7 的接口文档门禁同一套路。
- `docs/INDEX.md` 新增一行权威口径：`frontend/index.html` 的事件写法与实参转义由该门禁守。

### 实测（真机，非推断）
- 起真实二进制（内嵌前端）后用无头 Chromium 跑：`document.querySelectorAll('[onclick],[onchange]')`
  = **0**；10 个一级导航逐个点击，标题与内容全部切换；安全与审计页 4 个 tab 点击后
  `active` 全部落到目标 tab；设置页 👁 切换 `password ↔ text` 往返正常；主题按钮
  `null → light`；语言下拉 `tsg_lang=en`；命令面板打开 33 行、悬停第 3 行
  `aria-selected` 正确、点背板关闭；治理页 tab 的**拼接实参**点击后 `btn-primary` 正确迁移
  （`overview → memory`）；控制台零 `pageerror`、零 `tsg:` 告警。
- 未实测且如实说明：职业切换（`selectPersona`）与知识库删除（`kbDel`）的按钮在当前环境
  没有渲染出来——职业页的三条管理接口有一条返回 429，页面停在"正在读取职业配置…"；
  知识库只有 23 条内置只读条目，按设计不出删除按钮。这两处的动作名对应关系由静态门禁覆盖，
  没有做点击实测。
- 顺带记录一个**未修**的健壮性缺口（已写进 `docs/INDEX.md`）：`initPersona` 的
  `Promise.all` 无 catch 复位，任一管理接口失败（如 429 限流）页面就永久停在加载态。

## [v5.5.66] - 2026-12-11

这一版拆的是"同一条请求被三套逻辑各判一次"的结构债：`requireRole` 的静态角色白名单、
`rbacCheck` 的角色矩阵、`policyDecideHTTP` 的统一入口，三套结论此前靠人肉保持一致。

### Changed
- **三条授权轨合并为单一决策函数** `authzDecide`（新增 `authz_decide.go`）：
  角色×端点类矩阵 → 路由角色下限 → 结论。`policyDecideHTTP` 与 `requireRole` 都调它，
  不再各自实现判定；`ADMIN_SCOPE` 标注也一并搬进该函数，避免两处各记一遍。
- **角色下限进入中间件**：新增 `guardRoles(路径, handler, 角色…)`，注册期把 11 条
  带角色白名单的路由（`/api/admin/mcp/pins`、`/api/admin/agent/tokens`、
  `/api/agent/shell|intent|plan|plan/run|capabilities` 等）的下限登记到 `routeRoleFloor`。
  此前"矩阵放行、handler 才拒"的角色（如 `team_lead` 访问 `/api/admin/mcp/pins`）
  现在在中间件就被拒，审计里会有一条 `POLICY_DECIDE … code=role_denied`，
  而不是策略审计记 allow、handler 另记一条 ACCESS_DENIED 的两本账。
- `requireRole` 保留为 handler 入口纵深（防有人绕开中间件直接挂 handler），
  但它与中间件共用同一函数与同一份下限，两层不可能给出不同结论。

### Added
- `authz_single_decision_test.go`（4 条，均为属性/静态检查而非快照）：
  1. 每条角色下限都注册在真实路由上，且出现在自动生成的 `docs/API_ROUTES.md` 里；
  2. 对 11 条路由 × 11 个角色 × GET/POST，中间件结论与 handler 结论逐格相同；
  3. "矩阵放行但下限不放行"的组合必须被中间件拒绝，且原因能看出是下限拦的
     （并要求这类组合数量 > 0，避免测试空转）；
  4. `routes.go` 里带字面路径的角色守卫必须走 `guardRoles`，静态防回退。

### Fixed
- 合并顺带消掉一处两本账：下限拒绝以前只写 `ACCESS_DENIED`（handler 层），
  策略审计里看不到；现在统一由 `POLICY_DECIDE` 记录，可按 `code` 聚合。

### 未合并（刻意）
- 身份解析仍是两处：中间件用 `identityFromRequest`（认 OAuth 会话 `tsg_s_*`），
  `requireRole` 仍用 `userFromRequest`（只认 API Key）。把后者换成前者会让 OAuth
  会话角色在 agent 类路由上从 401 变为可达，属放宽默认安全姿态，按仓库约定须先在
  真机验证（Windows 桌面壳 / Tauri 读钥 / 脚本部署）后再合，本轮只把它记进 `docs/INDEX.md`。

## [v5.5.65] - 2026-12-11

### Added
- `scripts/check-api-docs.py`：让 `docs/api-reference.md`（手工叙述）与
  `docs/API_ROUTES.md`（自动生成的 172 条）互为标尺。
  - **幽灵路由**：叙述文档里写了代码里不存在的接口 → 门禁直接失败。这是最坏的
    文档缺陷（读者照抄必然踩空），零容忍。
  - **覆盖缺口**：代码里有、文档没提的条数写入
    `docs/spec/api-docs-uncovered.baseline`（当前 120），只许降不许升。
  - `--write` 生成 `docs/API_COVERAGE.md`：172 条逐条标"已叙述/未叙述"，谁想补照表挑。
  - `--self-test`：喂构造数据验证"幽灵"与"缺口"都抓得到、全叙述时零误报。
- `check.sh` 3.7 步接入上述校验，且**先跑自测再跑真实校验**——避免检查脚本自己
  坏掉却长期打印 PASS。
- `api-reference.md` 补 28 条叙述：Mesh 组网 6 条、知识库 6 条、首启引导 4 条、
  审计链 2 条、运行状态与探针 5 条、观测面状态 5 条。

### Fixed
- `api-reference.md` 通用规范与实现不符：原文写死"默认密钥 `tars-gateway-key`"，
  而实际是网关在 `gateway-key.txt` 自动轮换、根本不存默认密钥；鉴权头也只写了
  `Authorization: Bearer`，漏了优先级更高的 `X-API-Key`。两处按代码改正。
- 说明 `X-TSG-Mask: off` 的存在意义（Mesh 能力卡/成员列表要原样交对端验签，
  打码即签名失效），避免后来者顺手"统一脱敏"再踩一遍 v5.5.64 的坑。

### Fixed（门禁侧）
- `TestV32SplitProviderModel` 存在顺序依赖：它要在 provider 注册表里查前缀，却没先
  `loadProviderRegistry()`，全靠别的测试先跑过才通过。`go test -shuffle=on` 本轮把它
  真抓了出来（`-shuffle` 门禁自 v5.5.63 起就在，这次是第一次咬到根包）。补上加载步骤。

### Changed
- `docs/INDEX.md`：把"172 条逐条写人话"这条待办从"纯写作量"改成"可追踪的账"，
  并登记 `API_COVERAGE.md` 与基线文件。

## [v5.5.64] - 2026-12-11

这一版修的是"组网做完了却通不了"的那类问题：功能都在，被自家过滤器拦在第一步。

### Fixed
- **脱敏层把能力卡的 endpoint 打码，导致对端验签失败**：`/api/mesh/card` 返回的 `endpoint` 被 IPv4 规则替换成 `****:9443`，把这张卡原样 POST 回 `/api/mesh/join` 得到 `card_signature: 能力卡签名不匹配`；手工还原 endpoint 后立刻 `{"ok":true}`。卡本身签名有效，是中间那层过滤器改了签名载荷。
  - `maskPIIJSON` 增加**结构字段白名单**（`endpoint`/`pubKey`/`sig`/`hash`/`checksum`/`nodeId`/`agentId`/`id` 等）：需要机器照原样复算的字段不再参与脱敏。
  - 新增响应级开关 `X-TSG-Mask: off`：签名载荷类响应整条跳过脱敏，且该内部头不会出现在响应里。能力卡与成员列表已采用。

### Added
- **Mesh HTTP 面测试**（`mesh_http_test.go`，4 条）：默认关闭时四个端点一律 404、取卡→过脱敏层→回 join 必须 200、结构字段白名单生效、`X-TSG-Mask: off` 生效且默认路径仍然脱敏。此前这一层一条测试都没有。
- **`build.sh --with-mesh`**：可选构建 Rust sidecar（`cargo build --release`），cargo 缺失时打印 SKIP、失败只报错不阻断主二进制。避免"sidecar 永远不存在"成为默认状态。

- **连接池复用测试的假通过**（`perf_filelog_http_test.go`）：原来断言全局累计计数器，正常顺序靠"别的用例已经加过 1"蒙混，`-shuffle=on` 一打乱立刻 `reused=0` 失败；而且 `Body.Close()` 前没读完，连接压根没回池。改为先取基线只看本用例增量 + 读完再关。这是 v5.5.63 新门禁第一次抓到的真问题。

### Fixed（门禁侧）
- `TestV32SplitProviderModel` 存在顺序依赖：它要在 provider 注册表里查前缀，却没先
  `loadProviderRegistry()`，全靠别的测试先跑过才通过。`go test -shuffle=on` 本轮把它
  真抓了出来（`-shuffle` 门禁自 v5.5.63 起就在，这次是第一次咬到根包）。补上加载步骤。

### Changed
- `docs/INDEX.md` 收录 `MESH_DESIGN.md`，并把组网现状写进"待办"：只到身份与准入，跨机任务下发仍未实现。

## [v5.5.63] - 2026-12-10

这一版不新增防护件，做的是「把会长成雪球的结构性隐患提前拆掉」：两套知识库合成一套、脱敏层不再改坏 JSON、路由与文档自动对齐、测试顺序依赖纳入门禁。附两条实验分支（默认密钥通道、审计链断链处置）供取舍。

### Added
- **统一知识库**（`knowledge_merge.go`）：`/api/kb/*` 从"v1 存储 + v2 内存索引各说一套"合并为**一套存储 + 一个索引**。索引以 `kb:<entryID>` 映射存储条目，是投影、可由存储重建；写路径一律先落盘再建索引。新增 `POST /api/kb/reindex` 一键重建，`GET /api/kb/stats` 同时报存储条数与索引块/词项数。
- **内置常识只读**：种子条目带 `builtin` 标记，删除返回 409。此前"只读"只是 UI 文案，接口其实能删，且升级不会把删掉的种子补回来。
- **中文二元组索引**（`pkg/kb/index.go`）：分词从"按标点切"改为中文 bigram + 英文整段。修掉"库里明明有、查两个字却搜不到"——`回滚` 现在能命中"回滚脚本保留到验证通过"。
- **路由索引自动对齐**（`scripts/gen-route-index.py` + `docs/API_ROUTES.md`）：扫描 `routes.go` 生成 172 条路由清单（含 `requireRole(...)` 包装原文），`--check` 在门禁里挡住"文档说有的接口其实没有"。
- **测试顺序无关门禁**：`check.sh` 新增 `go test -shuffle=on .`，专挡"单跑过、整包跑就红"的顺序依赖（v5.5.61 的工具白名单缓存即此类）。

### Fixed
- **响应脱敏把 JSON 改坏**（`pii_response_json.go`）：脱敏中间件原本把整段 JSON 当纯文本喂给 PII 规则，信用卡规则（16 位数字，分隔符可省）会吃掉任何 16 位连续数字，实测 `{"latencyMs":1234567890123456}` → `{"latencyMs":****}`、`{"score":3.3333333333333335}` → `{"score":3.****}`，两种都不是合法 JSON。现在只脱敏字符串取值，键名与数字原样保留，卡号仍会被打码。
- **`pkg/kb` 死 HTTP 处理器**：`HandleIngest/HandleQuery/...` 已不挂路由却留着，删除，避免以后被误接成第二套接口。
- **`ERR-WRAP` 基线**：内置条目删除校验改用 `%w` 包装哨兵错误。

### Changed
- `/api/kb/query` 返回 `hits[]`（带 `entryId`/`title`/`chunkId`），同时保留 `chunks[]` 兼容旧调用方；`/api/kb/docs` 增 `builtin`/`preview`/`levelName`，`level` 改为数值。
- 前端「知识库」页从"内置常识 + 索引库"两栏改为一套条目列表（内置标"内置·只读"、无删除按钮），并新增"从存储重建索引"按钮。

### 审计链断链工具（原 `exp/audit-chain-break`，已并入 main）
验签器 `cmd/tsg-audit-verify` 新增 `-plan` / `-mark`：`-plan` 只读算账（断点位置、要重写多少条、作废几个日锚点、是否需要 HMAC 密钥），`-mark` 在 `audit/breaks/` 写旁路标记，**绝不自动改写 `audit-*.jsonl`**。纯 CLI 增强，不改变网关运行时行为，故直接并入。

### 保留在分支，未并入 main
- `exp/default-key-keychannel`（`c1b336a`）：引导完成或设置真钥后关闭默认密钥通道（`tars-gateway-key` 不再长期可用）；若此刻密钥仍是占位值，先轮换 64 位随机钥写入 `gateway-key.txt` 再关。**没并的原因**：它改的是"默认安全姿态"的初值，影响 Windows 桌面壳首启、Tauri 客户端读钥路径与脚本化部署；要等真机三条路径各验一遍再决定，且应带配置开关进 v5.5.64。

## [v5.5.62] - 2026-12-10

这一版不加防护件，只做「让已有的东西可被验证、可被证明、可被看见」。起因是 v5.5.61 那条假红的门禁用例——防护没坏，是证据链坏了。

### Added
- **请求链阶段顺序表**（`internal/defense/stage.go`）：18 个阶段、5 层、每个阶段带失败语义（block/observe/pass/shortcut）。`gatewayMiddleware` 在每个阶段入口打标记，`stages_order_test.go` 用真实请求走一遍链做逐项比对——**顺序一动测试必红**，这是以前完全不存在的约束。
- **`GET /api/admin/limits/effective`**：返回限流生效值（已套用默认）+「0 = 默认」清单。攻击回归集改为问网关要配额，不再 sed 猜 config.json。
- **前端「运维出口」页**：把 14 条只有接口没有界面的安全运维能力做成可点入口（9 只读 + 5 写动作，写动作二次确认 + 坏 JSON 拦截 + 结果原样呈现）。
- **`scripts/set-version.sh`**：一个版本号改到所有代码/构建文件，且明确不改 CHANGELOG 与 docs 里的历史版本。
- **`docs/INDEX.md`**：56 个文档分成「权威 / 参考 / 历史」三档，避免把归档材料当现行口径。

### Changed
- **安全口径统一**：`/api/admin/security/status` 增加 `grade` / `gradeCounts` / `gradeGaps`（来自五层），0-100 分降级为「检查项覆盖率」。前端安全中心页头部改为展示五层评级，评分环标签同步改名——三个"我有多安全"的数字变成一个有权威 + 一个明确标注的辅助值。
- **矩阵文档**新增「6. 请求链阶段顺序」，与 `StagePlan` 一一对应，缺一项测试就红。
- **配置文档**新增「数值字段的 0 语义」：0 一律表示用默认，不是零配额。

### Fixed
- **配置保存与审计脱敏的锁序倒置（真死锁）**：`saveConfig` 持 `cfgMu` 写锁后调 `invalidateSecretCache`→`Invalidate()` 求 `valMu`；而 `auditLog`→`secret.Values()` 持 `valMu` 再回调 `source()` 求 `cfgMu` 读锁。两条路径锁序相反，一次并发即永久挂死——表现就是 `check.sh --attacks` 全量测试 600 秒超时、网关请求不再返回。现在 `Values()` 先取快照来源、出锁后再调用 `source()`，并把结果写回缓存。`internal/secret/lockorder_test.go` 用"假 cfgMu"精确复刻该交叉，旧实现 3 秒内必崩，新实现秒回。
- **智能体工具调用超时后可能报成功**：`loopToolAdapter.Run` 在 ctx 已取消时 `select` 两分支同时就绪，Go 随机取一支，于是超时调用有概率返回成功结果（`TestLoopToolAdapterTimeoutDoesNotRace` 偶发 `want ctx error`）。现在进入 select 前与拿到结果后各判一次 `ctx.Err()`，超时语义确定。
- **守门人凭据路径误判**：`gkSensitivePath` 用 substring 匹配 "credentials"，导致写 `credentials-guide.md` 这类文档也被拒。改为按文件名/目录名精确判定（`credentials`、`credentials.*`、`/credentials/`），`.aws/credentials` 等真实凭据路径仍拦。
- **攻击集限流用例**：不再依赖"前面用例刚好消耗过额度"，改为按生效配额的 2 倍发送（上限 800），任何顺序都能稳定打穿。

### Tests
- **鉴权三轨一致性**（`authz_consistency_test.go`）：从 `routes.go` 抽出 92 条 `/api/admin` 路由，断言 viewer 与空角色对 GET/POST/DELETE 全拒、每个路由至少一个内置角色可达、global_admin 全可达、拒绝必带稳定 code——先在测试里钉住"三条授权路径今天结论一致"，再谈合并。
- **锁序回归**（`internal/secret/lockorder_test.go`）：2 条，死锁用例 3 秒内必须给出结论（旧实现必挂）。
- 新增决策表测试 6 组，安全关键文件覆盖率变化：`gatekeeper.go` 31.5%→65.4%、`tripwire_bridge.go` 6.2%→62.5%、`circuit.go` 35.2%→54.5%、`tier1.go` 55.1%→62.9%、`semantic_guard.go` 55.0%→63.1%、`csp.go` 60.1%→67.4%、`ip_rep.go` 57.6%→67.8%。根包 45.3%→46.4%。
- 测试只加断言，不放宽任何既有门槛。

### Scope
- 非测试代码 60,574 行；本轮新增约 1.6k 行（含测试）≈ 2.7%，判定路径零改动，未触发 25% 上限。

## [v5.5.61] - 2026-12-09

### Added
- **五层防护体系**（`defense_ladder.go`）：把散在 20 多个开关、26 个文件里的防护件按 L1 边界 / L2 身份 / L3 数据 / L4 执行 / L5 审计登记成 **33 个控制点**，每个写清"拦什么 / 开关在哪 / 关掉失去什么"。状态全部现读配置与运行时，不缓存、不写死。
- **`GET /api/admin/defense/ladder`**：按层分组返回 count/controls/gaps/grade，缺口只收 `off + 非 info`，避免可选项（mTLS、租户）把真问题淹掉。评级 A/B/C/D 由 critical/warn 数决定。
- **启动打点**：每次启动打一行 `[DEFENSE] 五层 … 缺口 n（critical m）评级 X`，critical 缺口落 `DEFENSE_GAP` 审计——不需要进 UI 也能在日志里看到哪层薄。
- **前端「防护体系」页**：五层手风琴 + 状态点图例 + 缺口卡（现状与修复建议）+ 三张操作卡：WAF 分档（balanced/strict/relaxed，走既有 `/api/admin/security/profile`，落 SEC_PROFILE_CHANGED 审计）、IP 信誉明细与解封（`iprep/status` + `iprep/unban`）、MCP 工具钉扎与批准（`mcp/pins` + `pins/approve`）。
- **总览页防护摘要条**：`A · L1 6/8 L2 4/6 …` 一行，最弱层点名，点进五层页。

### Fixed
- **工具白名单缓存会在注册前定格成空表**：`initTools()` 注册完工具后不失效缓存，只有当 config 热重载时才失效。任何在注册前查过一次注册表的代码（防护面板、测试）都会让缓存停在空 map，之后 `filterRequestedTools` 把所有内置工具当成"未登记"丢掉——`TestToolAllowlistBuiltinKept` 在整包跑时失败、单独跑却通过，就是顺序依赖复现。现在 `initTools()` 末尾强制 `invalidateToolAllowCache()`。
- **MCP 钉扎 fail-closed 没有人工出路**：接口 `/api/admin/mcp/pins/approve` 一直存在，但界面上没有入口——工具定义一变就被拒载，用户只能改代码/查文档。现在 MCP 页底部有「工具钉扎」卡，列出每台服务器的指纹并支持按服务器批准。
- **IP 被误封只能等**：`/api/admin/iprep/unban` 有实现无入口，现在防护页可看分数并解封。
- **WAF 分档只能改配置文件**：`security.profile` 原本要重启生效，现在在防护页三档直接切（接口本来就支持热改）。

### Docs
- `docs/DEFAULT_SECURE_MATRIX.md` 新增「五层归位」：21 个默认保护项映射到 L1-L5，并说明层与权限三档是正交关系（三档管后果轻重，五层管要过几道关）。

### Tests
- `defense_ladder_test.go` 5 条：控制点不少于 30 且 ID 不重复、状态四值合法、层不少于 4 件、面板计数与明细逐条一致、缺口只来自 off+非 info、评级与 critical/warn 自洽、GET 200 / POST 405。
- `TestFrontendDefenseLadderWired`：页面必须注册、必须请求真接口、三个写动作必须走既有端点、缺口为空要有解释文案、总览必须挂摘要。

### 范围说明
本次改动为**只读面板 + 既有写接口的 UI 出口**，没有改任何判定路径：WAF/RBAC/限流/审计的决策代码零改动。新增代码约 1.1k 行，占非测试代码（59.9k 行）约 1.8%，远低于 25% 上限。

## [v5.5.60] - 2026-12-09

### Fixed
- **7 个页面从占位接回真实数据**（v5.0 视觉重构时只留了 `renderPlaceholder()`，后端接口一直在跑）：Token 计量（`/api/admin/v34/meter`）、回退策略（`fallback/status`）、模块管理（`modules`）、连接器（`v34/connectors`）、MCP 工具（`v1/mcp/marketplace` + `community/sources`）、网页搜索（`POST /api/search`）、治理面板（`tenants/status` + `context/memory` + `context/info` + `audit/verify` 四个 tab）。
- **审计链页同样是占位**，现在接了 `audit/verify`（锚点行数、MAC、断链序号）、`audit-logs`（500 条，带动作名筛选）、`group-summary`（分组摘要）、`audit/export`（ndjson 下载），并把"第 N 条 prevHash 断链"这类问题直接摆在卡面上。
- **首次启动引导恢复**：v4.27.0 的三步引导（设密钥 / 一键 Demo / 完成）在 v5.0 重构时被整块删掉，只剩一个没人用的 `firstRun` 状态。现在按现行密钥规则（32-256 字符，旧版 6 位校验已过时）恢复，且首启时 401 不再叠一层密钥弹窗。
- **死按钮**：安全总览页的「刷新」指向从未定义的 `window._loadSecurity`，改指新的 `_refreshSecurity`（读 `/api/admin/security/status`）。
- **过期标注**：连接页的 MCP 工具、连接器、网页搜索，策略页的配额与治理、Token 计量、回退策略，全部从「规划中 · v5.5」改为「已实现」——这些后端早就好了。
- 智能体页不再写死 7 张卡，改读 `/api/agents`。

### Added
- **知识库页（新）**：侧栏 + 命令面板 + 连接页三个入口。文档说明双库事实——内置常识（`/api/kb/list`，23 条只读）与索引库（`/api/kb/docs|query|ingest|delete`）分开显示，检索只覆盖索引库，避免"列表有 23 条但搜不出来"的困惑。
- **设置页新增两张卡**：软件更新（`update/status` + `check` + `apply` + 回滚，无新版本时按钮置灰；远端 403 等失败如实显示不吞）、硬件体检（`hardware/assessment` 的 CPU/内存/磁盘评分与建议 + `device/scan` 重新扫描）。

### Tests
- `TestFrontendDataPagesWired`：8 个页面（含审计链）不得退回 `renderPlaceholder`、必须在 renderers/inits 注册、必须接 21 个真实接口、`规划中 · v5.5` 清零。
- `TestFrontendOnboardingRestored`：引导 DOM/函数/三个接口/32 位校验/首启让位逻辑。
- `TestFrontendNoDeadOnclickTargets`：8 个 onclick 目标必须挂在 window，旧死链不得回归。

### 已知限制
- 索引库按词面切分，中文长句切不准，检索提示里已写明"换原文短词"。
- 市场包的下载/启用会真的走网络与磁盘，本轮只验证了按钮与接口路径，未在本机执行安装。

## [v5.5.59] - 2026-12-09

### Added
- 管理面九个子面标注：新增 `admin_scope.go`，把 `/api/admin/*` 拆成审计、租户、观察期、模型、模块、资源池、配置、导出、主机九个子面，各自标 L1/L2/L3（写方法在只读子面上抬到 L2）。只做标注与审计，不动 `rbacMatrix`：细分的目的是让用户看得见"哪一档能碰哪块"，不是顺手放开权限。
- 审计补 `ADMIN_SCOPE`：只在"写方法或请求被拒"时落一条，避免 5 秒轮询的读请求把审计刷满。
- `/api/status` 新增 `adminScopes`（九个子面的档位与说明）。
- 权限风险扫描 `permTierRisks()`：扫 `mcp.externalServers`，根为整盘（`D:\`、`/`）标红，含 fetch/http 的抓取型服务器标橙，并给出可直接落地的收窄建议。
- 最近被挡记录 `permTierStats().recent`：保留最近 5 个被挡工具名，观察期结束时用户能回溯"到底拦过什么"。
- 配置白名单：`permTier.l3`、`permTier.mode` 可在管理面写入，值走枚举校验（`l3`: deny|confirm；`mode`: observe|auto|off），非法值直接拒。

### UI
- 策略页新增「权限分档」卡：三档方块（看 / 动 / 管 + 一行代价说明）、生效/观察期状态徽章、本会被拦与已拦计数、「管」档口径下拉（直接拒绝 / 每次确认）、风险条目、九个子面一行摘要。下拉改完即存，卡片就地回显"已保存"，失败只就地提示、不弹窗。
- 首屏提示卡新增三类权限提示：观察期剩余天数（橙）、已拦计数（橙）、MCP 配置过宽（红/橙）。与原有四类提示一起排序，权限风险排在业务风险之前。

### Tests
- `admin_scope_test.go`（3 组）：九个路由归类、写方法抬档、`TestAdminScopeDoesNotChangeRBAC` 锁死"admin 仍不能写 models"——细分没有偷偷放开矩阵。
- `frontend_visual_test.go` 追加 `TestFrontendPermTierCard`：断言卡片挂载点、三档文案、「管」档下拉两个取值、策略页初始化注册、两类首屏提示键。

## [v5.5.58] - 2026-12-09

### Added
- 权限后果档（看 / 动 / 管）：`internal/policy` 新增 `Tier` 三档与自动推导。档位只描述"这件事做下去有多难收场"，与角色正交：工具/端点有"要求档"，角色有"上限档"，实际授予 = `min(上限, 要求)`，不够就拒而不是静默降级。
- 外部工具自动分档：名字 token → MCP 工具注解 → 服务器底档，三者取最严；推不出来时落 L2（要一次确认），不直接放行、也不直接拒绝。注解只允许加严（`destructiveHint=false` 不能把 `delete_*` 降档），因为 MCP 规范明说注解只是 hint 且默认值全是最坏情况。
- 范围收窄：路径越出服务器声明的根（如 filesystem 的 `D:\`、桌面、文档、下载）无条件抬 L3；URL 指向 localhost / 回环 / 私网 / 169.254 / CGNAT 也抬 L3（SSRF 面）。抓公网仍是 L1。
- 接线：`executeToolAs` 在 DLP 之后、守门人之前插入档位门；Agent 循环里的 `mcp:server:tool` 直接调用也补同一道判定。内置 `tars_*` 工具不参与分档——它们的安全语义由守门人 GK-D1/D2/C1~C3 硬编码，两套规则不打架。
- Step-up 确认复用守门人的两段式令牌（60 秒、单次、绑定 用户+工具+参数哈希），确认一次后同一工具 30 分钟内免再问；确认请求本身受 20 次/分钟限流。
- `getConfig` 新增顶层 `permTier` 段：`mode` = `observe`（默认，只记不拦）/ `auto`（生效）/ `off`；`l3` = `deny`（默认）/ `confirm`（每次确认后放行一次）。默认观察期 7 天，到期自动折算 `auto`，用户不用手动改配置。
- `/api/status` 新增 `permTier` 字段（模式、`wouldBlock` 计数、`denied` 计数、观察期起点），供首屏提示卡写"有 N 个外部工具本会被拦"。

### Tests
- `internal/policy` 新增 7 组单测：角色上限、档位解析 fail-closed、真实工具名 fixture（filesystem/fetch/github/notion 共 17 条）、注解只加严、越界与私网抬档、授予取小。
- 新增 `perm_tier_test.go`（9 组）：只对外部工具生效、观察期只记不拦、off 不参与、user 干 L3 被拒 / 干 L2 要确认、global_admin 放行、`l3=confirm` 令牌消费与 30 分钟记忆、config 根路径越界、私网 URL、状态字段口径。

### Changed
- 回滚方式：`permTier.mode` 改成 `off` 即等价于本版本不存在（无其他代码改动依赖它）。


## [v5.5.57] - 2026-12-09

### Added
- 首屏「需要关注」提示卡：排在体检台下面、KPI 上面，按红（必须处理）/黄（注意）/蓝（建议）三档列出，每条都写清「看到什么 → 为什么要管 → 需要做哪一步」，右侧给一个直接可点的处理按钮。
- 提示全部由真实字段推导：`/api/admin/av-compat/status` 的 `detectedAVs` 拼出「检测到 火绒安全、360安全卫士，可能和它冲突」并给出复制程序路径；`device.diskFree/diskTotal` 判断磁盘吃紧；`stats` 的失败率与 WAF 拦截数；审计验签的 `intact/anchored`；离线模式；以及系统通知未开启。
- 每条可单独忽略（`tsg_tips_ignored` 记 id 与「级别+标题」指纹，状态一变自动重新出现），整卡可收起（`tsg_tips_collapsed`），全部正常时显示一条绿色「没有需要处理的问题」。

### Changed
- 仪表盘 5 秒轮询会给提示卡做签名比对，内容没变就不重排，避免鼠标悬停被反复打断；AV 兼容状态缓存 2 分钟，不额外增加请求压力。

### Tests
- 新增 `TestFrontendHealthTipsAreEvidenceBased`：断言数据来源、四档严重度、忽略/折叠记忆与两种动作都在，且不允许硬编码「某款软件冲突」文案。


## [v5.5.56] - 2026-12-09

### Added
- 系统通知：设置页新增「系统通知」开关与「发送测试通知」，走系统自带的 Web Notification 通道——桌面浏览器与桌面客户端进 Windows/macOS 通知中心，手机浏览器用同一条 API 进下拉通知栏；页面切到后台也照发，没有接任何第三方推送服务。
- 告警心跳：开启后每 10 秒拉一次 `/api/status`，只在「WAF 拦截数增加」「失败请求数增加」「成功率跌破 50%（总量 ≥5）」「连续两次心跳失败（网关掉线）」四类事件上推送，同类告警 60 秒内只推一次，首次心跳只记基线不补推历史。
- 支持 `navigator.setAppBadge`：有告警推送时给应用图标挂未读角标（浏览器/桌面支持时）。

### Changed
- 设置页补上 `initSettings` 初始化（此前渲染后供应商列表一直停在「正在读取供应商…」），顺带把通知权限的真实状态（未开启 / 已授权 / 已拒绝 / 环境不支持）显示出来。

### Tests
- 新增 `TestFrontendSystemNotifications`：断言权限申请、开关、发送、心跳与角标链路都在，并禁止出现 firebase/onesignal 这类第三方推送端点。


## [v5.5.55] - 2026-12-09

### Added
- 列表行操作：模型页从表格改成 iOS 分组列表，每行左滑（触屏）/ hover（鼠标）/ focus（键盘）都会从行右缘滑出一层「复制 / 详情」按钮，三者共用同一个 `.row-actions` 层，不会手机一套电脑一套。
- 左滑跟手：`--swipe-tx` / `--swipe-p` 两个变量由脚本按手指位移实时写入，`touch-action: pan-y` 把纵向手势留给页面滚动；拉过按钮区再往左按 0.25 系数阻尼，松手过 80pt 阈值才吸附打开，否则按弹簧曲线回弹。
- 行详情抽屉 `#model-detail`：复用现有 iOS sheet（抓手可拖、Esc 关闭），逐字段展示模型的 id/name/type/status/source/backend。

### Changed
- 模型页空态、加载骨架保持不变；行内按钮在左滑时覆盖右侧类型/状态胶囊，名字始终留在原位不被裁掉（内容整体横移会把短模型名滑出可视区，实测过）。

### Tests
- 新增 `TestFrontendRowSwipeActions`：断言三种触发路径共用一层按钮、跟手变量、阻尼系数、阈值常量与详情抽屉都存在。


## [v5.5.54] - 2026-12-08

### Fixed
- 手机窄屏（390pt）体检台右侧被裁：`@media (max-width:900px)` 里的 `grid-template-columns: 1fr` 被 v5.5.47 视觉层后写的 `.hero-panel { grid-template-columns: minmax(0,1fr) 208px }` 按顺序盖掉，于是 390 下仍是 206px+208px 双列，「查看防护详情」和几枚 chips 直接被挤出屏幕。现在在两列声明之后再声明一次单列，并断言顺序，防止下轮又被盖回去。
- 窄屏顶栏「中文」按钮、体检台第二枚按钮与全部 chips 不再贴边溢出：`width=device-width` 补上 `viewport-fit=cover` 后，用 `env(safe-area-inset-*)` 给顶栏、内容区底部、抽屉底部留出刘海拔与 Home 指示条的位置。

### Changed
- 窄屏体检台更紧凑：环 136px、按钮恢复并排（各占一半、46pt 触控高度），整卡高度从 482pt 收到 428pt，首屏能多看到一档 KPI。
- 窄屏分段控件铺满整行并可横向滑动：`flex: 0 0 auto` 不压缩文字，选中项若滑出可视区，脚本只滚控件容器把它带回来，不带动整页滚动。

### Tests
- 新增 `TestFrontendMobileNarrowLayout`：断言 viewport-fit、安全区变量、分段控件铺满与自动滚入逻辑都存在，并断言窄屏单列声明出现在双列声明之后（这是本轮 bug 的根因）。
- 实测：390×844 视口下遍历 24 个页面，`documentElement.scrollWidth` 全部等于 390，无横向溢出。


## [v5.5.53] - 2026-12-05

### Fixed
- 抽屉/命令面板自身被脚本聚焦时会吃到全局 `:focus-visible` 的 2px 蓝色描边，看起来像整块面板被框住。改成只有面板内的按钮、键帽保留焦点环，容器本身不出环。


## [v5.5.52] - 2026-12-05

### Added
- 加载态换成骨架表格：`skeletonTable(rows, cols)` 生成 iOS 式整行占位（首列更粗），模型页与 WAF 页在接口回来之前先占位，不再是一行"加载中"或两根细线。
- 系统外观三档适配：`prefers-reduced-transparency: reduce` 把侧栏/顶栏/面板/Toast 换成实色并关掉 blur，`prefers-contrast: more` 把边框、选中态、标签描边加深，`prefers-reduced-motion` 下骨架停掉 shimmer。
- `?` 拉出「键盘快捷键」说明面板：复用同一个 iOS sheet（可拖拽关闭），列出 ⌘K、↑↓、↵、esc、?、/ 六条；`/` 直接聚焦顶栏搜索。

### Tests
- 新增 `TestFrontendRespectsSystemAppearance`：断言三段媒体查询与骨架函数都在。
- 新增 `TestFrontendKeyboardShortcutsSheet`：断言面板结构、`?` 触发与复用 `openSheet`。


## [v5.5.50] - 2026-12-05

### Added
- 页面切换接同文档 View Transitions（`document.startViewTransition`）：旧页 0.16s 淡出上移、新页 0.32s 弹簧淡入；不支持的浏览器、或用户开了"减少动效"时直接瞬时切换，功能不受影响。
- 每页记住自己的滚动位置：切走时记、切回时还，不用每次从顶部重新找。

### Tests
- 新增 `TestFrontendRouteTransitionsDegradeGracefully`：断言过渡命名、降级分支、滚动记忆都在，防止把降级路径删掉导致老浏览器白屏。


## [v5.5.49] - 2026-12-05

### Changed
- 表格按 Apple HIG「内嵌分组列表」重排：表头当分组标题（11px、弱色）、行高 44pt 以上、分隔线从内容内缩 16px 起（窄屏 14px）、末行不出分隔线，悬停/按下用 fill 层级而不是换边框。
- 表格已经嵌在卡片里时不再套第二层边框（`#page-content .table-wrap`），避免"卡中卡"。

### Tests
- 新增 `TestFrontendTablesUseInsetGroupedStyle`：断言行分隔线尺寸、末行去线、表头内缩都在，防止退回普通 `<table>` 外观。


## [v5.5.48] - 2026-12-05

### Added
- 命令面板覆盖全部 24 个页面（原来只索引侧栏 7 个）：页面元数据收敛成唯一数据源 `PAGE_META`（标题、面包屑、分组、图标），渲染宏标题和面板索引读同一份，不再各写一版。
- 面板按「工作区 / 控制面 / 安全 / 模型 / 工具 / 治理 / 系统 / 协作 / 操作」分组，组名吸顶，滚动时仍知道自己在哪一段。
- 动作补两条：复制当前页链接、刷新页面。

### Changed
- 补齐 17 个页面图标（防护决策 / WAF / 计量 / 回退 / 搜索 / MCP / 连接器 / 治理 / 审计 / 日志 / 模块 / 关于 / 智能体 / 职业系统），不再一屏全是同一个方块。
- 结果区高度 46vh → 56vh，30 条结果滚动时不再只露出 6 行。

- **密钥弹窗改成真正的 iOS 抽屉**：底部上滑出现、顶部抓手可见，拖动跟手（抽屉位移 + 背板透明度联动），松手位移 > 110px 或速度 > 0.55px/ms 才关，否则弹簧回位；点背板、按 esc、点 ✕ 都能关，焦点回到打开它的按钮。桌面端居中成卡片，窄屏贴底并吃 `safe-area-inset-bottom`。

### Tests
- 新增 `TestFrontendSheetDismissable`：断言抽屉结构、抓手、拖拽阈值与指针捕获都在，且旧 `display=flex` 写法不能复活。
- 新增 `TestFrontendCommandPaletteCoversEveryPage`：断言 `PAGE_META` ≥ 24 条、`renderPage` 与面板共用同一份元数据、深页（models/risk/waf/logs/about/persona/mcp/audit）都有对应渲染器。


## [v5.5.47] - 2026-12-05

### Added
- **命令面板（Ctrl/Cmd+K）真落地**：原先只弹「搜索功能开发中」。现在覆盖 7 个页面入口 + 4 个动作（刷新状态、切换主题、录入 API Key、审计链），子序列模糊匹配（"安审"→"安全与审计"），↑↓ 选择 / ↵ 执行 / esc 关闭，最近使用记在 localStorage，焦点进出可还原。
- 体检评分接入审计链：`/api/admin/audit/verify` 的 `intact` / `anchorChainOk` / `anchor.mac_checked` / `anchorPermIssue` 占总分 45 分（30+10+5）；拿不到审计结果时把这项移出分母，不硬扣成"不及格"。仪表盘 chips 增加「审计链」「锚点」两枚。
- 分段控件滑块（`initTabThumbs`）：切 tab 时白色药丸从旧位置滑到新位置，布局未就绪时延迟 120ms 重量。
- 滚动后顶栏转为不透明卡片底：无头/低端 GPU 上 `backdrop-filter` 不生效时，底下的正文不会透出来糊住小标题。

### Changed
- **iOS 视觉层**：颜色换成系统色（#f2f2f7 / #000 / #1c1c1e，强调色 #007aff）、卡片圆角 24px、体检台 30px、按钮 14px、表 18px；顶栏与侧栏改为半透明材质（blur 24 + saturate 180%）；标题改 iOS 大标题，滚动后小标题从顶栏淡入；表格、分段控件、开关、Toast、弹窗全部按 iOS 观感重做。
- 圆角方案实测调整：Chrome 的 `corner-shape: superellipse()` 在常规半径下反而更"方"，故放弃，改用大半径圆弧 + 内高光。
- 成功率语义色：≥99% 绿、≥95% 橙、其余红，0% 不再显示成绿色。
- 数字收敛：四张 KPI 的值统一走主文字色，只有成功率保留语义色，彩色轨道仍留在卡片左侧；去掉满屏彩虹数字。
- 按钮层级：体检台里「查看防护详情」从蓝色描边改为灰填充次级按钮，一屏只留一个主按钮（系统蓝）。
- 命令面板图标直接用侧栏同一套线性 SVG，替换掉原来重复的「›」占位符。

### Tests
- `frontend_visual_test.go` 增至 9 条：命令面板结构/快捷键/最近记录、评分读审计链、iOS 表面规则（含"禁止 superellipse"）。反向验证仍有效。

## [v5.5.46] - 2026-12-05

### Added
- 仪表盘新增「安全体检」台：大圆仪表显示 0–100 安全评分（成功率 60 分 + 模型可用 20 + 防护模式 10 + WAF 计数 10，口径写在 `healthScore()` 注释里），右侧四个实时 chip，一键体检会重拉 `/api/status` 重算，不做假扫描。
- 趋势图补上绘制逻辑：此前 `<canvas id="trend-chart">` 存在但没有任何绘制代码，卡片一直空白。现在按 5 秒采样 `totalRequest` 增量，最多 30 点，画面积+渐变折线+末端点；样本不足时明确写"采样中"。
- 动效：KPI 数字滚动（同值不重播）、仪表环扫入、页面切换子块依次浮起、按钮涟漪、卡片悬停抬升、Toast 右侧推入、导航项横移；`prefers-reduced-motion` 全量短路。

### Changed
- 视觉语言向「体检台式」靠：品牌青蓝渐变、KPI 左侧彩色轨道、卡片顶光与悬停描边、侧栏渐变发丝线、顶栏渐变分隔线；360 安全卫士的布局语汇借了仪表/一键/磁贴三件事，没有逐像素对齐。
- 小屏（≤620px）收敛顶栏与体检台间距，隐藏运行时长与面包屑。

### Fixed
- **修复 v5.5.45 引入的回归**：`renderNav()` 里内层 `const current` 遮蔽外层同名变量，浏览器抛 `ReferenceError: Cannot access 'current' before initialization`，整页 JS 不执行、导航与内容全空。改为 `ariaCurrent`，并补断言防再犯。
- 数字滚动不再依赖单一路径：rAF 被后台标签/无头环境节流时用定时器兜底落终值，避免 KPI 停在占位符。

### Tests
- 新增 `frontend_visual_test.go` 6 条：体检台结构、评分非随机、减少动效开关、同值不重播、趋势图渲染器、无外链资源。反向验证（删 hero / 去掉动效短路 / 去掉同值跳过）3 条转红。

## [v5.5.45] - 2026-12-05

### Changed
- 前端可访问性一轮（`frontend/index.html`）：侧栏导航项由 `<div onclick>` 改为 `<button type="button">`，当前页带 `aria-current="page"`，侧栏 `<nav>` 补 `aria-label`；搜索入口同样由 div 改为 button 并加 `aria-label`；主内容区补 `role="main" tabindex="-1"`。

### Fixed
- `#toast-container` 补 `role="status" aria-live="polite"`：此前所有操作反馈对读屏用户完全静默。
- 密钥弹窗补 `role="dialog" aria-modal="true" aria-labelledby="key-dlg-title"`；打开时聚焦密钥输入框、关闭（`closeKeyDialog()`）时把焦点还给触发元素；新增 Esc 关闭。
- 导航项改按钮后补 `button.nav-item` 样式重置（`width:100%`、去边框、`font:inherit`、左对齐），视觉与原先一致。

### Tests
- 新增 `frontend_ui_a11y_test.go` 4 条：toast 播报、导航可达性与 `aria-current`、弹窗语义与 Esc/焦点归还、搜索入口与 main 地标。反向验证（撤掉 aria-live / 把导航改回 div / 去掉 aria-modal）3 条转红，还原即绿。

## [v5.5.44] - 2026-12-05

### Security
- **SSRF 判定补 IPv6 过渡形式。** 旧判据只看外层地址（回环/私网/链路本地/组播/未指定）。NAT64 `64:ff9b::/96`（RFC 6052）与本地前缀 `64:ff9b:1::/48`、6to4 `2002::/16`（RFC 3056）、Teredo `2001::/32`（RFC 4380）、IPv4 兼容 `::a.b.c.d`、ISATAP（`:5efe:` 结尾）这些前缀本身"全球可路由"，`net.IP.IsPrivate` 一律放行，但内核/转换网关会把包原样交给内嵌的 IPv4——`64:ff9b::7f00:1` 就是 127.0.0.1，`64:ff9b::a9fe:a9fe` 就是云元数据。
- 判据改成两层：先按外层地址判，再解出内嵌 IPv4 复判一次（`ssrfBlockReason` / `ssrfEmbeddedIPv4`）。拒绝原因写明形式与内嵌地址（如"NAT64 嵌入 169.254.169.254（非公网地址 …）"），写进 `SSRF_BLOCKED` 审计与错误文案。
- 重定向字面量预检同步复用同一判据：`Location: http://[64:ff9b::a9fe:a9fe]/…` 在跟随前就被拒，不等拨号。
- 不破坏正常出站：NAT64/6to4 里内嵌的是公网地址（如 `64:ff9b::808:808`）照旧放行，IPv6-only 子网不受影响；例外通道语义不变（回环例外仍只放行回环，云元数据任何通道都拒）。

### Notes
- 这是 2026 年一整类被连续披露的绕过手法（SiYuan CVE-2026-74905、Cloudreve CVE-2026-79913、Dozzle、pyload-ng 同源），共同点都是"只判外层地址、不解内嵌 IPv4"。
- 新增 5 条用例（`ssrf_transition_test.go`）：8 种过渡字面量拨号即拒、5 个公网过渡/普通地址放行、拒绝原因含形式名、例外通道边界、重定向字面量预检；反向验证把解码函数短路成恒返回 nil 后 4 条立刻变红。
- 依据：[CVE-2026-79913 / GitLab Advisory（Cloudreve SSRF guard bypass，含 NAT64/6to4/兼容地址解码修复）](https://advisories.gitlab.com/golang/github.com/cloudreve/cloudreve/v4/CVE-2026-79913/)、[CVE-2026-74905 / VulnCheck（SiYuan SSRFSafeDialer 同缺口）](https://www.vulncheck.com/advisories/siyuan-before-ssrf-via-ipv6-transition-address-bypass)、[RFC 6052](https://www.rfc-editor.org/rfc/rfc6052)、[RFC 3056](https://www.rfc-editor.org/rfc/rfc3056)。

## [v5.5.43] - 2026-12-05

### Security
- **锚点文件权限宽于 0600，锚点即按"可被他人改"处理。** 锚点是链外证据，专门补 HMAC 链自己看不见的两种篡改——尾部截断与整日删除（链每天从 genesis 重起，删一天不留断点）。此前只校验锚点内容与 mac，不看权限：文件被打包/备份/误操作放成 `0666` 后，攻击者改掉锚点即可让"截断"和"删日"同时失去证据，而链照样全绿。新增 `auditAnchorInsecurePerm()`，响应带 `anchorPermIssue`，`intact` 随之为 false。
- 两种情况措辞分开：属主以外**可写**（`perm&0022 != 0`）报"可写入或替换锚点，尾部截断与整日删除的证据可被伪造"，仅**可读**（`perm&0077 != 0` 且不可写）报"可读锚点（含每日根哈希），证据链元信息已泄露"——前者是完整性失守，后者是机密性失守，处置优先级不同。
- 判据只看当前权限、不粘滞：改回 0600 后下一次验签立刻恢复 `intact`（有对照用例）。仍然只 `stat` 不改权限。

### Notes
- 不把"睡在 0700 目录里"当作免检理由：目录权限可能被放开、文件可能被备份还原到别处，文件自身的位才是能带走的属性。
- 新增 4 条用例（`audit_anchor_perm_test.go`）：0600 正常、0666 报可写且翻 intact、0640 只报泄露不报可写、0644→0600 恢复可信；反向验证把探测改成恒返回空串后 3 条立刻变红。
- 依据：OWASP Logging Cheat Sheet 要求"对文件日志的目录与目录内文件施加严格权限"，并"内置篡改检测以知道记录被改或被删"——[OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)；OWASP WSTG 的日志审查项同口径（日志完整性、文件权限）。

## [v5.5.42] - 2026-12-04

### Security
- **密钥文件权限宽于 0600，按已泄露处理。** HMAC 链的全部保证是"没有密钥就算不出 hash"，前提是密钥只有属主能读。此前只检查密钥"存在且 32 字节"，不看权限：文件被 `chmod 644`（备份脚本、打包、误操作都很常见）后同机任何用户都能读走密钥并离线伪造，验签却照样报 `intact:true`。新增 `auditKeyInsecurePerm()`：可执行位之外的组内/所有人权限（`perm&0077 != 0`）即判不可信，响应带 `keyPermIssue`（写明实际权限位与"应为 0600"），`intact` 随之为 false。
- 判据只看当前权限、不粘滞：改回 0600 后下一次验签立刻恢复可信（有对照用例）。代码只 `stat` 不改权限——修权限是运维动作，不该由验签这种读路径代做。
- Windows 没有 POSIX 权限位（`Mode().Perm()` 是合成值），该平台跳过检查，避免整片误报。

### Notes
- 为什么"不可信"而不是"拒绝服务"：密钥可被别人读，等于攻击者具备离线伪造能力，此时链算得通也不构成证据，故用 `intact=false` + 明确原因，而不是把接口打成 5xx。
- 新增 4 条用例（`audit_key_perm_test.go`）：0600 正常、0644 判不可信、0640 组可读判不可信、0666→0600 恢复可信；反向验证把探测改成恒返回空串后 3 条立刻变红。
- 依据：OpenSSH 对私钥权限的处理（组内/所有人可读即拒绝使用，`UNPROTECTED PRIVATE KEY FILE`）——[OpenSSH ssh 手册](https://man.openbsd.org/ssh#UNPROTECTED_PRIVATE_KEY_FILE)、[NIST SP 800-57 Pt.1 Rev.5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)（密钥一旦可能泄露即视为受损）。

## [v5.5.41] - 2026-12-04

### Added
- **验签接口暴露"写入签名状态"。** `intact` 只回答"历史链有没有断"，回答不了"今天新写的条目还能不能被验"：密钥在运行中失效后新条目降级旧链，链本身完好、`intact` 仍为 true，运维看不出这批条目已经不含 MAC。新增只读探测 `auditSigningState()`（不写文件、不生成密钥），`GET /api/admin/audit/verify` 响应增加 `signing`（`hmac` / `degraded`），降级时附 `signingReason`；审计日志行加 `signing=`。
- **同一把密钥恢复即自动回切，并留恢复日志。** 写入路径降级时置 `auditSigningDegradedFlag` 与原因；复核通过（文件仍在且内容与缓存钥 `hmac.Equal`）时清标记并记一条"审计密钥已恢复：审计写入与锚点回到 HMAC 链"。此前只有一条 warn-once 的"已降级"日志，恢复与否全靠猜。

### Notes
- 换钥（文件内容与缓存钥不同）仍不会运行中自动接受：`signingReason` 会写明"密钥文件与进程内缓存钥不一致（运行中被替换）"，需人工确认后重启——这是密钥轮换的 epoch 语义，不在本轮假装解决。
- `intact` 语义未改：它只描述历史链完整性；"新条目是否已不含 MAC"由 `signing` 单独表达，避免把"降级写入"误报成"历史被篡改"。
- 新增 5 条用例（`audit_signing_state_test.go`）：健康态、密钥被删、密钥被换、密钥截断、同钥恢复自动回切；反向验证把探测改成恒返回 `hmac` 后有 4 条立刻变红。
- 依据：[NIST SP 800-92](https://csrc.nist.gov/pubs/sp/800/92/final)（日志管理须能识别"日志完整性机制当前是否生效"，而非只看历史是否可读）、[RFC 5424 §7](https://www.rfc-editor.org/rfc/rfc5424#section-7)（安全审计设施应有运行态可见性）。

## [v5.5.40] - 2026-12-04

### Fixed
- **运行中密钥失效，不再"签到重启"才暴露。** `auditKey()` 的进程内缓存（`auditKeyOnce`）是进程级的一次性加载：密钥文件在运行中被删除、被换成另一把、或被截断，缓存里的旧钥照样继续签 `hmac-sha256` 条目与锚点。这些签名在**当下**看起来完美，重启后却一条都验不过——现场没有任何异常，只是历史突然全部"损坏"。现在写入路径走 `auditKeyForWrite()`：先吃缓存，再按 1 秒节流复核"文件还在、内容没变"（`hmac.Equal` 比对），不符即返回错误、当条降级旧链，锚点也不再追加（锚点 `prev` 链断掉比多一条假锚点更安全）。
- 节流是有意设计：每条审计 `stat`+`read` 一次 32 字节文件在高频写入下不划算，1 秒窗口意味着最坏情况下多出 1 秒的旧钥签名，之后立刻收敛。窗口是常量 `auditKeyRecheckEvery`，测试可置 0 关掉，行为可确定。
- 键被替换（长度仍是 32）同样识别：不是"文件还在就继续用"，而是内容必须与缓存钥一致。

### Notes
- 残留（下一轮候选）：写路径降级旧链后不会自动恢复到 HMAC——密钥恢复后必须重启才重新走 HMAC。要做"运行中自动回切"，得先定义"降级期间写下的旧链条目"在新钥衔接时如何不被误判为断链，属语义取舍。
- 依据：[NIST SP 800-57 Part 1 Rev.5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)（密钥生命周期事件须在发生时检测并响应，而非等到重启）、[RFC 2104](https://www.rfc-editor.org/rfc/rfc2104)（MAC 的可验证性依赖同一密钥在验证时刻仍可用）。

## [v5.5.39] - 2026-12-04

### Fixed
- **审计密钥不再被初始化逻辑静默轮换。** `auditKey()` 原本的写法是"读不到 32 字节就生成一把新的并覆盖写"。对"文件不存在"这是首次启动的便利；对"文件存在但空/半截/被换成目录/权限不足"却是**密钥的静默轮换**：旧密钥就地没了，此前所有 `hmac-sha256` 条目永久不可验，证据链被自己的初始化代码销毁，而且现场只留下一条"降级旧链"的日志。现在区分两件事：只有 `os.IsNotExist` 才生成；文件存在但长度异常报 `errAuditKeyShape`、不可读按原错误包装，两种情况都**不写**这个文件。
- 连带效果：密钥不可用时写路径照 v5.5.6 的设计降级为旧链（`alg` 空）而不是换钥，`/api/admin/audit/verify` 会如实报"密钥不可用"——v5.5.38 与这轮的判定口径对齐了。
- 轮换密钥从此必须是显式运维动作：先归档旧钥（保留可验能力），再放新钥。

### Notes
- 残留（下一轮候选）：`auditKeyOnce` 的进程内缓存仍会让"运行中密钥文件被删"继续用旧钥签名到重启为止；是否改成写入前轻量复核密钥文件存在性，需权衡每写一条审计一次 `stat` 的代价。
- 依据：[NIST SP 800-57 Part 1 Rev.5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)（密钥轮换须受控、留档，且须保留旧钥以验证历史数据）、[RFC 2104](https://www.rfc-editor.org/rfc/rfc2104)（换钥即换验证域，旧条目的 MAC 不可用新钥复核）。

## [v5.5.38] - 2026-12-04

### Fixed
- **验签读路径不再"顺手造密钥"，密钥缺失不再伪报篡改。** `auditV2Verify` 逐条复算 HMAC 时调的是 `auditKey()`——它的语义是"惰性加载，加载不到就生成一把新的并落盘"。放在写路径上这是首次启动的便利，放在验签这条**纯读**路径上就成了副作用：`state/audit-hmac.key` 一旦被删或写坏，一次 `GET /api/admin/audit/verify` 就会静默换钥，随后所有历史 HMAC 条目按新钥复算、全部对不上，接口回报"第 N 条 hash 不匹配（内容被篡改或损坏）"。密钥丢失被说成了数据被改，这是最坏的一种误诊：运维会去查审计文件，而真正该做的是恢复密钥。现在改成 `auditKeyReadOnly()`（v5.5.35 已有，锚点索引一直在用），只在当日确实出现 HMAC 条目时才读一次密钥文件，读不到就 fail-closed 并明说"HMAC 密钥不可用：`state/audit-hmac.key` 不存在或不是 32 字节……属密钥缺失，不是内容被篡改"。
- 顺带锁住两条边界：密钥长度不对（写坏成半截）同样算"不可用"，且验签**不得改写**这个坏文件；恢复原密钥后同一次判定必须重新验通——证明结论只取决于密钥可用性，与文件内容无关。

### Notes
- 已知残留（记入下一轮候选）：`auditKey()` 的内存缓存（`auditKeyOnce`）会让"密钥被删"在同一进程内继续用旧钥验通，直到重启才暴露；写路径首次启动仍会生成密钥。两者要不要一起收，取决于"密钥丢失后应停止写入还是降级旧链"的语义取舍，本轮不动。
- 依据：[RFC 2104](https://www.rfc-editor.org/rfc/rfc2104)（HMAC 校验必须用同一密钥，换钥即换验证域）、[NIST SP 800-57 Part 1 Rev.5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)（密钥丢失/损坏是密钥管理事件，应报告并恢复，不能当成数据完整性事件处理）。

## [v5.5.37] - 2026-12-04

### Added
- **`GET /api/admin/audit/verify?deep=1`：中段同尺寸改写的确定性复核。** v5.5.36 把"末行"堵住了，但增量索引判"文件没变"只有三条证据：`size` 没变、`mtime` 没变、末行原文没变。改中间某条锚点的 `at`、字节数不变、末行一字未动、再用 `utimensat` 把 `mtime` 设回旧值——三条证据全对，活着的网关一直回 `intact=true`。这类现场只有真把每条 `mac` 重算一遍才能定论，所以 `deep=1`（`true`/`yes` 同义）丢弃索引、整份重扫。
- 顺序上**先刷索引再验链**：`auditV2Verify` 内部的锚点比对读的就是这份索引，deep 若只用来出报告、不先刷新，判定仍是旧的。响应顶层 `deepCheck:true`，`anchor.deep_checked:true`、`anchor.deep_bytes` 报出这次重读的字节数；验签日志加 `deep=` 与 `deep_bytes=`。
- 参数只认明确正值，拼错/留空按"非深度"处理——不悄悄升级成 O(文件大小) 的扫，也不悄悄降级后还声称已经深验。

### Changed
- `auditAnchorLoadLocked` 增加 `force` 参数（`force=true` 跳过全部缓存判定）；`auditAnchorStats` 的取数逻辑抽成 `auditAnchorStatFrom`，新增 `auditAnchorStatsDeep`，避免两份结构体拼装各自漂移。默认请求路径完全不变：仍是增量索引 + 8KB 末行复核。

### Tests
- 新增 `audit_anchor_deep_test.go` 4 条：中段第 2 条改 `at`（字节数不变、`mtime` 设回）时增量路径确实 `bad_mac=0`（如实记录盲区），`auditAnchorStatsDeep` 报 `bad_mac=1`、首处第 2 行、`deep_bytes` 覆盖整份；干净文件 deep 不造假阳性、且 deep 之后追加仍走增量（只读新增字节）；接口层不带 `deep` 仍 `intact=true`、带 `&deep=1` 必改判 `intact=false` 且带 `"bad_mac":1`/`"deepCheck":true`；`deep` 参数取值表。
- 反向验证：把 `auditAnchorStatsDeep` 的 `force` 改回 `false`，两条核心用例立即失败（`bad_mac=0`，响应 `intact":true`）；恢复后全 PASS——证明 deep 真的强制重扫，不是"多了个字段"。

### Notes
- 引用：[fs-verity（Linux 内核文档）](https://www.kernel.org/doc/html/v6.2/filesystems/fsverity.html)（完整性靠对**内容**建 Merkle 树、逐块校验，损坏数据读取即失败；元数据不在保护范围内）、[stat(2)](https://man7.org/linux/man-pages/man2/stat.2.html)（`st_mtime` 可由 `utime`/`utimensat` 设置，不是内容指纹）。
- 遗留（下一轮候选）：deep 是"按需 + 全量"，锚点文件长期无界增长时它线性变贵——分块摘要/滚动哈希让"中段复核"变成有界的部分扫描，得先定每请求读多少；密钥仍单把无 epoch；`auditV3MissingDays` 读失败时明细仍为空。

## [v5.5.36] - 2026-12-03

### Fixed
- **同尺寸原地改写，常驻进程一直看不见**：锚点增量索引靠 `(path, size, 密钥指纹)` 判"文件没变"，可"把最后一条锚点的 `at`（或 `root`）改掉、总字节数保持不变"根本不改 size。v5.5.35 的真机验证是"停进程 → 改文件 → 重启"才抓到的；同一个改动落在活着的网关上时，索引一直拿着旧的解析结果和旧的 MAC 结论，验签照回 `intact=true`、`bad_mac=0`。结论：锚点漏检的窗口不是"文件被改"，而是"进程不重启"。
- 修法：索引记下最后一条有效锚点的原始行，**每次读**都拿"末尾 8KB、截止到已解析偏移"复核这一段末行是否还是当初那一行，对不上就整份重扫。复核必须在追加时也做：改完末行只要紧接着有一次正常追加，增量就只解析新字节，被改的那行会永久隐身（`TestAnchorIndexDetectsRewriteFollowedByAppend` 就是按这个现场写的，去掉复核即失败）。`mtime` 只在"没有新增字节"时当信号——追加本来就会改 mtime，拿它判断会退化成每次全量扫。复核只读末尾 `auditAnchorTailWindow`（8KB），锚点行两三百字节，`root`/`at`/`prev`/`mac` 全在窗口里；末行异常超长时退化为同长度尾部比对。
- 新计数 `auditAnchorProbeBytes` 单独记复核读的字节（每次 ≤8KB、与文件大小无关），`auditAnchorIndexBytes` 仍只表示解析扫描量——"文件未变不重扫""追加只读新增字节"两条增量断言不受影响。
- 反向验证（不是猜的）：把复核条件改成恒假，`TestAnchorIndexDetectsSameSizeRewrite` 与接口层用例同时失败（`bad_mac=0`、响应 `intact:true`）；恢复后全 PASS。

### Tests
- 新增 `audit_anchor_samesize_test.go` 6 条：常驻进程（不 reset 索引、不重启）改末行 `at` 且字节数不变，必须当场报 `bad_mac=1`、首处第 3 行；把 `mtime` 用 `Chtimes` 设回原值也必须靠末行复核发现，且复核只读一个尾部窗口；改完再正常追加一条也必须重算出被改的行；正常追加只走一个尾部窗口复核、解析只读新增字节；只 `touch`（mtime 变、内容不变）允许重扫但不得出现假阳性；接口层第一次 `intact=true`、改写后第二次必须 `intact=false` 且带 `"bad_mac":1`。

### Notes
- 引用：[stat(2)](https://man7.org/linux/man-pages/man2/stat.2.html)（`st_mtime` 是"最后修改时间"，可由 `utime(2)`/`utimensat(2)` 设置，不是内容指纹——所以只信 mtime 不够，必须复核末行原文）、[RFC 5848 §8.7](https://www.rfc-editor.org/rfc/rfc5848#section-8.7)（完整性判断以对内容复算摘要能否验通为准）。
- 遗留（下一轮候选）：中段同尺寸改写（改中间某条锚点的字段、字节数不变）在常驻进程里仍要等重启才可见——索引只对末行做廉价复核，中段要分块摘要或滚动哈希，得先定"每请求允许读多少"再谈。

## [v5.5.35] - 2026-12-04

### Fixed
- **锚点只校 prev 串联，挡不住"重写整条链"**：v5.5.33 的串联核对能抓"中间行被直接删掉"，但 `prev` 是明文——攻击者删掉一行后，把后续每条的 `prev` 改成前一条的 `mac`，再把 `seq` 顺延、`root` 照抄日志末条，串联就重新连续了，`chain_breaks=0`，接口照样回 `intact=true`。真正钉死锚点内容的是 `mac = HMAC(key, day|seq|root|at|prev)`；独立验签器带 `-key` 时一直校它，网关内置接口从来没校过。
- 修法：锚点增量索引在 `ingest` 时逐行复算 `mac`，与当前密钥不符即计 `bad_mac`（记首处所在的有效锚点行号）；`auditAnchorStat` 新增 `mac_checked` / `bad_mac` / `first_bad_mac_line`，`anchorEvidenceTrusted()` 把 `bad_mac>0` 算作不可信，`problem` 写"N 条锚点 MAC 与当前密钥不符（首处第 k 个锚点行）"。
- 密钥处理：新增 `auditKeyReadOnly()`，读路径只读密钥文件、绝不生成新密钥（否则密钥一被删就顺手造一把，旧锚点全被判不符，等于把"删密钥"变成重置信任）；索引缓存带密钥指纹，密钥换了就整份重扫，旧校验结果不作废会被沿用。
- 没有密钥时 `mac_checked=false`、`bad_mac=0`——"没法验"不等于"验不过"，不误报；此时 HMAC 链本身也会因"密钥不可用"报断裂，`intact` 仍然是 false。
- 验签日志加 `bad_mac` 与 `mac_checked`。

### Tests
- 新增 `audit_anchor_mac_verify_test.go` 5 条：写侧自产锚点 `mac_checked=true` 且全对；改最后一条的 `at`（串联连续、root 与日志一致，只有 MAC 能发现）报 `bad_mac=1`、首处第 3 行；无密钥时不报 MAC 不符且仍可信；换掉密钥后索引整份重扫、每条都报不符；接口层改 `at` 后 `intact=false` 且响应带 `"bad_mac":1`。
- 全包 `go test .` 17.1s 通过（既有合成锚点夹具在没有密钥的现场不会误报）。

### Notes
- 引用：[RFC 2104 §3](https://www.rfc-editor.org/rfc/rfc2104#section-3)（HMAC 覆盖消息本身，接收端复算密钥相关摘要才能判真伪）、[RFC 5848 §8.7](https://www.rfc-editor.org/rfc/rfc5848#section-8.7)（完整性判断以签名/摘要能否验通为准，串联顺序本身不构成证据）。
- 遗留（下一轮候选）：密钥仍只有一把、无 epoch，换密钥会把历史锚点全判不符（需要"按 epoch 单向演化"再谈轮换）；`auditV3MissingDays` 在读失败时 `missingDays` 明细仍为空；`auditAnchorDaysOfRaw` 中止仍会少算按日最大 seq。

## [v5.5.34] - 2026-12-04

### Fixed
- **锚点文件"在但读不了"被当成"没有锚点"**：`auditAnchorLoadLocked` 用一个 `ok=false` 同时表示"文件不存在/为空"（5.5.6 之前的旧库，属已知状态）和"读失败"（打不开、stat 失败、`ReadAt` 出错）。验签侧只看到 `anchor.Exists=false`，于是把"证据不可用"和"本来就没有锚点"混为一谈，回 `intact=true` 并给一条"该日无锚点"的 note。攻击者只要让锚点文件读不出来（例如把文件换成目录、改权限导致打不开），尾部截断与整日删除的证据就整体消失，而接口仍然报完好。
- 修法：`auditAnchorLoadLocked` 改为三态返回（读到 / 不存在为空 / 读失败），读失败带上原因；`auditAnchorStat` 新增 `read_error`；`anchorEvidenceTrusted()` 与 `untrustedProblem()` 把读失败算作不可信，`problem` 直接写"无法读取（…）"。
- `/api/admin/audit/verify`：读失败时 `anchorChainOk=false`、`intact=false`，且不再输出"该日无锚点"的 note（读不了不等于没有锚点）。
- `audit.chain` 只读检查器同口径：锚点读不了时直接报错，不再拿 HMAC 链的 verified 计数报健康。
- 顺带：删掉 v5.5.33 遗留的重复验签日志（同一次请求打两条，一条带锚点计数一条不带），统一为一条并加 `anchor_read_err`。

### Tests
- 新增 `audit_anchor_unreadable_test.go` 4 条：用目录冒充锚点文件（Open 成功、Stat 有大小、`ReadAt` 返回 EISDIR）稳定复现读失败——统计报 `read_error` 且不可信；文件不存在仍是"旧库没有锚点"不误报；接口层链本身完好但锚点读不了时必须 `intact=false` + `anchorChainOk=false` + problem 含"无法读取"且无"该日无锚点"note；`audit.chain` 必须报错。

### Notes
- 引用：[NIST SP 800-92](https://csrc.nist.gov/pubs/sp/800/92/final)（日志完整性依赖证据本身可用；证据不可用不能等同于"没有证据"）、[RFC 5848 §8.3](https://www.rfc-editor.org/rfc/rfc5848#section-8.3)（"在校验通过前不应假定消息是真实的"——验不了就是验不了，不能当通过）。
- 遗留（下一轮候选）：`auditV3MissingDays` 走 `auditAnchorSnapshot()`，读失败时仍返回空集（`intact` 已因此为 false，但 `missingDays` 明细为空）；锚点 MAC 真伪仍只有 CLI 带 `-key` 才验（等索引缓存 MAC）。

## [v5.5.33] - 2026-12-04

### Fixed
- **锚点文件被改过，HTTP 验签看不见**：v5.5.22 的增量索引只取"每日最大 seq / 末日锚点"，解析不了的行默默跳过，锚点之间 `prev` 是否等于上一条 `mac` 根本没看。攻击者删掉锚点文件中间一行后，末日锚点可能退回更早的一条，`auditV3CheckAnchor` 的"锚点落后属正常窗口"分支恰好把它当成正常窗口，尾部截断照样报 `intact=true`。独立验签器（`cmd/tsg-audit-verify -anchor`）一直校这条串联，网关内置接口是唯一的缺口。
- 修法：索引 `ingest` 时顺带核对串联——`prev != 上一条 mac` 记一处未声明断裂（记首个断裂所在的有效锚点行号），解析不了的行与非空垃圾行计入坏行；`auditAnchorStat` 增加 `chain_breaks` / `breaks_declared` / `bad_lines` / `first_break_line`。
- `/api/admin/audit/verify` 新增 `anchorChainOk`；锚点文件不可信时 `intact` 改判 false 并给出 `problem`（"锚点文件自身不完整……请用 tsg-audit-verify -anchor 复核"）。验签日志同步带 `anchor_breaks`/`bad_lines`。
- 不误报两类合法情形：v5.5.32 写侧声明的 `prev="aborted:…"` 中断只计 `breaks_declared`，不算篡改；5.5 早期"整份文件都没串联"的旧锚点按旧格式容忍，只有出现过串联后再冒空 `prev` 才算插入。

### Tests
- 新增 `audit_anchor_chain_health_test.go` 8 条：写侧自产链可信；删中间一行报断裂且首处在第 2 行；`aborted:` 声明中断不算篡改；旧格式未串联文件不误报；新链里插旧格式行级联报 2 处断裂；坏行计数；超长垃圾行计入坏行且不算有效行；接口层删一行锚点后必须 `intact=false` + `anchorChainOk=false`（旧实现在此场景回 true）。

### Notes
- 引用：[NIST SP 800-92](https://csrc.nist.gov/pubs/sp/800/92/final)（日志完整性依赖可信的完整性证据，证据自身被改必须能被发现）、[RFC 6962 §3](https://www.rfc-editor.org/rfc/rfc6962#section-3)（只追加日志的验证不能只看头部值，还要校链的连续性）。
- 遗留（下一轮候选）：`anchorChainOk` 只校不带密钥的 `prev` 串联，MAC 真伪仍只有 CLI 带 `-key` 才验（网关侧验 MAC 需要每次全量重算，等索引缓存 MAC 方案再动）；`auditAnchorDaysOfRaw` 读取中止仍会让 `missingDays` 少算。

## [v5.5.32] - 2026-12-04

### Fixed
- **锚点兜底扫描会把旧锚点当末条，削弱尾部截断检出**：尾读窗口涨到 1MB 还找不到有效锚点时，`auditAnchorScanLast` 退回全量扫（v5.5.20 的实现）。全量扫同样会撞超长行（>1MB）或读错误，旧实现不看 `sc.Err()`，循环中止后把"最后一条读到的"当末条返回。锚点明明记到 `seq=100`，读不到就报成 `seq=80`——日志被截到 90 条时正好落进 `auditV3CheckAnchor` 的"锚点落后属正常窗口"分支，本该报的截断反倒检不出。
- 修法：`auditAnchorScanLast` 与 `auditAnchorLastLocked` 增加中止原因返回值，命中 `sc.Err()` 即 `ok=false` + 原因，绝不再拿旧锚点冒充末条。
- `auditV3Checkpoint` 拿不到末条时不写空 `prev`（空 `prev` 会被当成新链起点，等于悄悄重置锚点链），改写 `prev="aborted:"+sha256(原因)` 的中断标记，让锚点链在验签里显形断开；同时落一条日志说明。

### Tests
- 新增 `audit_anchor_scan_abort_test.go` 4 条：兜底扫撞 1.5MB 行必须报中止且不声称拿到末条、干净文件仍取末条 seq=2、造一个 >2MB 的文件真正走到兜底再中止、中止后 `auditV3Checkpoint` 写出 `"prev":"aborted:` 标记。
- `audit_anchor_tail_test.go` 的 5 处调用同步改成三返回值，语义不变（正常尾读路径仍 O(1)，测试断言未动）。

### Notes
- 引用：[Go `bufio.Scanner` 文档](https://pkg.go.dev/bufio#Scanner)（"Scanning stops unrecoverably at EOF, the first I/O error, or a token too large to fit"）、[CWE-754](https://cwe.mitre.org/data/definitions/754.html)（异常路径被当成正常路径）。
- 遗留（下一轮候选）：`auditAnchorDaysOfRaw` 同根未改——全量扫按日取最大 seq，中止会让 `missingDays` 少算（整日删除可能漏报），改它要动 `auditV3MissingDays` 的签名与调用方，单独一轮做。

## [v5.5.31] - 2026-12-04

### Fixed
- **审计写路径会悄悄跨过读不到的内容**：`auditV2SeedFor` 是"当日首次写入前从文件末行恢复链头"的函数，它扫完整个文件找最后一条，却不看 `sc.Err()`。当日文件里只要有一条超过单行上限的行（审计 `detail` 由调用方给，写一条超长行就能做到），扫描就在那里中止，`last` 退回更早的一条完整行——新条目于是被接到"读得到的那条"后面，链悄悄跨过中间的内容。结果是写者认为续链成功、验签者看到断链，跟 v5.5.30 修的是同一个根，只是这次在写侧。
- 修法：`auditV2SeedFor` 增加第三个返回值（中止原因）。命中读错误时，链头换成 `sha256("seed-aborted:" + 最后一条可读行 + 错误)` 的中断标记，`seq` 仍接着最后一条完整行顺延（序号不倒退、不重号）；新条目照常写入——审计不能因为文件有坏行就停止记录——但它的 `prev_hash` 已不是上一条的 hash，下一次验签必然在断点处显形。
- 顺手对齐：种子的 `Scanner` 缓冲从 4MB 提到 `auditV2MaxLineBytes`（8MB），写侧与验签侧、独立验签器读同一条边界。
- 生效时写一条日志：`[AUDIT-V2] 续链种子读取中止（…）：只读到前 N 条完整行，链头改为中断标记，下一次验签会在断点报链断裂`。

### Tests
- 新增 `audit_seed_abort_test.go` 3 条：2 条正常条目 + 1 条超 8MB 行时，种子必须报中止、`seq` 仍为 2、链头不得等于第 2 条的 hash（这条断言正对着"静默续链"）；干净文件不误报且链头等于末条 hash；中止后照常写入时，新条目 `prev_hash` 必须是中断标记而不是第 2 条 hash。测试用 `reseedAuditState` 模拟进程重启强制重新种种子。

### Notes
- 引用：[Go `bufio.Scanner` 文档](https://pkg.go.dev/bufio#Scanner)（读错误/超长 token 后必须查 `Err`）、[NIST SP 800-92](https://csrc.nist.gov/pubs/sp/800/92/final)（日志完整性：记录必须可靠写入，且在写入路径上不能静默丢弃或跳过）。
- 遗留（下一轮候选）：`auditAnchorScanLast` 的 1MB 兜底扫描仍未查错误；锚点字节阈值只读告警；`auditV2SeedFor` 的"末行损坏"分支目前只返回 hash，日志里没说明。

## [v5.5.30] - 2026-12-03

### Fixed
- **网关自己的审计验签会静默截断**：`auditV2Verify` 用 `bufio.Scanner` 逐行验链，却从不看 `sc.Err()`。一条超过单行上限的审计行（以及任何读错误）会让循环直接结束，函数照样返回"已验 N 条、broken=0"，等于把"验了一半"说成"全链通过"。同一份文件交给独立验签器 `cmd/tsg-audit-verify`，它一直检查 `sc.Err()`——两边对同一份证据给出两个结论，是最糟的不一致。
- **审计导出会交出半截文件**：`/api/admin/audit/export` 同样不看 `sc.Err()`，把"读到哪算哪"的内容当 `200` 返回。导出是取证动作，少掉的那截会被当成"当天就这么多"，后续仲裁/审计全被带偏。
- 修法：`auditV2Verify` 在循环后判 `sc.Err()`，命中即按断点上报（`broken = seq+1`，说明写清"已验 seq=N，其余内容未被校验"）；导出命中读取中止直接 `500` 并说明"已读到 N 条，未返回不完整文件"，不再写响应头。
- 口径对齐：新增常量 `auditV2MaxLineBytes = 8MB`，与独立验签器的 8MB 单行上限一致（原先网关只有 4MB）。阈值不同本身就是个坑：网关停在 4MB 说验完，第三方工具还能再往下读。

### Tests
- 新增 `audit_read_failclosed_test.go` 4 条：2 条正常条目 + 1 条超 8MB 的行时，验签必须 `broken != 0`、文案含"读取中止/未被校验"且断点前计数为 2；干净链仍 `broken=0`、`total=3`；同一文件走导出接口必须 `500` 且不回半截内容；正常日导出 `200` 且条数正确。

### Notes
- 引用：[Go `bufio.Scanner` 文档](https://pkg.go.dev/bufio#Scanner)（"Scanning stops unrecoverably at EOF, the first I/O error, or a token too large to fit"，调用方必须查 `Err`）、[CWE-754](https://cwe.mitre.org/data/definitions/754.html)（Improper Check for Unusual or Exceptional Conditions：忽略错误返回，把异常路径当成功路径）。
- 遗留（下一轮候选）：`auditV2SeedFor` 写路径同样未查 `sc.Err()`，末行超长时会把链头接在更早一条上；`auditAnchorScanLast` 的 1MB 兜底扫描也未查错误。两者都属同根，但一个碰写链、一个碰锚点兜底，单独一轮改更稳。


## [v5.5.29] - 2026-12-03

### Added
- **审计锚点文件规模上报**：`/api/admin/audit/verify` 响应新增 `anchor: {exists, bytes, lines, days, tail_bytes}`；`audit.chain` 检查器输出追加 `anchor_exists/anchor_bytes/anchor_lines/anchor_days/anchor_tail`。
- 为什么补这个：锚点每写一条审计就追一行，"无界增长"从 v5.5.21 起一直只是注释里的风险描述——没有字节数、没有条数，压缩/轮转该不该做、做完有没有效，全靠猜。现在规模变成可查的数字，且与链验结果同一次返回，运维不用额外扫盘。
- 实现要点：把 `auditAnchorSnapshot` 里的"打开 + 增量推进索引"抽成 `auditAnchorLoadLocked`，新增 `auditAnchorStats()` 复用同一份缓存——统计不触发第二次全量扫描（有测试用 `auditAnchorIndexBytes` 断言读字节数不变）；`auditAnchorIndex` 增 `lines` 计数，只统计解析成功的有效锚点行，空行/坏行不计；`tail_bytes` 如实报末尾未成行的半行，正是写入被杀时的现场。
- 口径写明：只报数、不改文件、不轮转。压缩会改变"尾部截断检出"的粒度，属于语义变更，留作独立一轮决策。

### Tests
- 新增 `audit_anchor_stats_test.go` 4 条：3 行跨 2 天 + 1 个半行时 `bytes/lines/days/tail_bytes` 全对；锚点不存在时零值且 `exists=false`；先快照后统计不重扫（`auditAnchorIndexBytes` 不变）；`audit.chain` 检查器输出含 `anchor_lines=2 / anchor_days=1 / anchor_bytes=<实际>`。

### Notes
- 引用：[OWASP WSTG – Test Application Platform Configuration](https://owasp.org/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/02-Test_Application_Platform_Configuration)（日志不轮转会撑满文件系统；按大小轮转须防攻击者借此掩盖痕迹）、[OWASP Logging Cheat Sheet](https://wiki.owasp.org/index.php?title=Logging_Cheat_Sheet)（保留期与处置：不得早于也不得超过法定期限）。
- 取舍：锚点仍未设上限；先有度量再定策略，避免在"不知道长到多大"时拍一个会削弱截断检出的阈值。

## [v5.5.28] - 2026-12-02

### Added
- **智能体 shell 执行计数，并暴露到 `/api/status` 的 `agent_shell` 字段**：`exec`（已进入执行）、`timeout`（到点未返回）、`detached`（到点后仍在后台跑的当前条数）、`inflight`（当前执行中的 goroutine，含已超时未返回）。
- 为什么补这个：v5.5.26 把"单步到点不再等"落地时写明了一个取舍——进程内命令没有 context，超时后 goroutine 会继续跑到自己返回为止。但这条取舍没有任何计数，"现在漏了几条"只能靠猜。现在超时瞬间 `detached` +1、命令真正返回时 -1，泄漏从"心里知道"变成"状态接口可查"。
- 实现要点：`internal/shell` 用 `atomic.Int64` 四计数器，读侧不加锁、不参与执行路径的 `mu` 竞争；单次调用用 `atomic.Int32` 状态机（0 执行中 / 1 已超时 / 2 已返回）让计时器与 goroutine 用 CAS 决出先后，避免"超时与完成同时发生"时 `detached` 多算或漏减。
- 计数口径写明：被闸门拒绝（`Decision.Allowed=false`）和命令名不存在的调用**不计入**——它们没有进入执行，不该混进"执行健康"指标。

### Tests
- 新增 `internal/shell/stats_test.go` 3 条：成功调用后 `exec=1`、`inflight` 归零；超时瞬间 `detached=1`/`inflight=1`，放行后台命令后两者归零且累计计数不回退；被拒调用与未知命令四个计数全为 0。
- 新增 `agent_shell_stats_test.go`：`/api/status` 载荷带 `agent_shell`，类型为 `shell.Stats` 且新建执行器为零值。

### Notes
- 取舍：计数是进程内累计，不持久化、重启归零；这是运行态指标，不是审计事实，刻意不落盘。
- 引用：[Go sync/atomic 包文档](https://pkg.go.dev/sync/atomic)（原子计数器无锁读的官方口径）、[CWE-400](https://cwe.mitre.org/data/definitions/400.html)（未受控资源消耗）。

## [v5.5.27] - 2026-12-02

### Changed（只做质量，不加功能）
- **文件名统一为 `snake_case`**：按 `docs/CODE_STANDARD.md` §2.1 执行批次 F，`git mv` 123 个文件——1 个连字符名（`oauth-jwt.go` → `oauth_jwt.go`）、30 个版本号名（`v3xx_test.go`/`m*_test.go` 全部按领域改名，如 `waf_regression_test.go`、`provider_registry_chat_test.go`）、其余多词连写（`auditv2.go` → `audit_v2.go`、`sidecarhub.go` → `sidecar_hub.go`、`modellib.go` → `model_lib.go` 等）。纯重命名，零逻辑改动，`git mv` 保留历史。
- **文档名统一**：`SECURITY-AUDITS.md` → `SECURITY_AUDITS.md`，日期文档统一 `_` 分隔（`AUDIT_2026_11_30.md` 等）；规范类 UPPER_SNAKE、指南类 kebab、版本发布记录保留 `vX.Y.Z-kebab`，三种形态写进标准并由检查器机检。
- **测试间全局配置污染修复**：`profile_mode_test.go` 与 `config_security_test.go` 里有 7 处直接 `cfg = Config{}` 后不恢复，把 WAF 关闭的零值留给了后跑的用例；文件改名让执行顺序一变，`TestWafHeaderThroughWafCheck` 立刻失败。新增 `config_test_helpers_test.go` 的 `resetConfigForTest(t)` 快照夹具（t.Cleanup 原样恢复 + `invalidateSecretCache`），7 处全部换用，用例重新互相独立。
- **手写方法校验收口**：`pkg/kb`、`pkg/obsidian`、`pkg/voicecorrection`、`pkg/mcp/community`、`mesh_api.go`、`collab_http.go` 共 18 处 `if r.Method != ...` 改为 `kernel.RequireMethod`；OpenAI 兼容端点、interop 契约、双方法端点共 7 处保留自定义 405，逐行标注 `// stylecheck:allow-method <原因>`，由检查器识别。
- **库内打印收口**：`pkg/mcp/manager.go` 唯一的 `fmt.Printf` 改为 `log.Printf`；CLI 入口（`cmd/`、`tools/`、`main.go`、`doctor.go`、`update_cli.go`）的 stdout 明确为产品界面，写入标准并由检查器按路径豁免。
- **注释去角色名**：21 个文件、29 处「锦衣卫」按历史模块语义替换为「安全评审/安全评审组」，注释不再出现拟人化角色名（CODE_STANDARD §6.1 清零）。

### Added（门禁与规范，非功能）
- `scripts/style-check.py` 三项升级：识别 `stylecheck:allow-method` 白名单、按路径豁免 CLI stdout、新增「文档文件名」检查（kebab / UPPER_SNAKE 混用直接判 ERROR）。
- `scripts/check.sh` 新增第 4 项门禁 `python3 scripts/style-check.py --strict`，ERROR 级违规会直接 FAIL；`docs/AUTO_LOOP.md` 每轮流程补入命名规范与全局状态夹具两条硬要求。

### Tests
- 无新增用例；既有 375 个 Go 文件全量 `go test ./...` 通过，`go vet` 干净，`style-check --strict` 无 ERROR。

## [v5.5.26] - 2026-12-02

### Fixed
- **"单步 10 秒上限"只写在文档里**：`internal/shell` 的 `callTimeout` 从引入起没被任何代码用过——CHANGELOG 与计划注释都写着"单步 shell 有自己的 10 秒上限"，实际没有任何截止点，一条进程内命令想跑多久跑多久；计划级 60 秒预算也只能挡住"下一步不再开始"，挡不住正在跑的这一步。Go 官方对 context 的口径是取消必须协作（被调方要接收 ctx 并响应 done），没有 ctx 的进程内调用无法被中止——所以这里不能假装能杀，只能"到点不再等"。
- 新增 `(*Shell).ExecuteWithin(c, cmd, args, d, budget)`：上限取 `budget` 与 `callTimeout` 的较小值（budget<=0 用默认 10s），到点返回哨兵 `shell.ErrTimeout`，错误信息写明"进程内命令无 context，无法强制中止，可能仍在后台运行"。`Execute` 改为走默认上限；闸门未放行仍直接拒，上限改动不放宽任何判定。
- `internal/agent` 新增可选接口 `BudgetExecutor` 与哨兵 `ErrStepTimeout`：`Runner` 把 `budget - 已用` 传给实现了它的执行器；主程序 `agentExecAdapter.ExecuteWithin` 落到 `shell.ExecuteWithin` 并把 `shell.ErrTimeout` 映射成 `agent.ErrStepTimeout`。未实现该接口的执行器回落 `Execute`，第三方与裁剪档行为不变。
- 报告新增 `layer=step_timeout`：单步超时是资源预算，与 `plan_timeout` 一样**不计入 `denied`**（`denied` 只统计策略拒绝），并落审计 `AGENT_PLAN_STEP_TIMEOUT`（带该步剩余预算）。

### Tests
- 新增 `internal/shell/timeout_test.go` 3 条：90ms 命令给 15ms 预算 → `errors.Is(ErrTimeout)` 且 60ms 内就返回（没等满）、后台 goroutine 仍会自己跑完（证明没假装取消）；快命令照常成功；默认 `Execute` 有上限且 `Allowed=false` 依然被拒。
- 新增 `internal/agent/plan_step_timeout_test.go` 2 条：预算不足时该步标 `step_timeout`、`denied` 保持 0、报告文案是"执行超时"且计划结构校验仍通过；首步拿到的预算≈`MaxDuration`（减已用），旧执行器（未实现 `BudgetExecutor`）回落 `Execute` 仍通过。

### Notes
- 取舍写明：进程内命令无法被强制中止，超时后 goroutine 会跑到自己返回为止；换来的是请求、连接与执行槽及时释放（CWE-400 / CWE-770），且错误与审计如实说"可能仍在跑"。
- 引用：[Go 官方博客：Cancellation, Context, and Plumbing](https://go.dev/blog/context)、[CWE-400](https://cwe.mitre.org/data/definitions/400.html)。

## [v5.5.25] - 2026-12-02

### Fixed
- **计划的 check 步可以引用不存在的检查器**：`Plan.Validate` 只要求 `check` 字段非空，模型把名字写错（`audit.chian`）或手写抄错，都能生成成功，一直到执行期才在检查器适配器里报"未知检查器"。报告里因此多一条失败步，人还要回头区分"是模型幻觉还是网关坏了"。按 OWASP LLM05:2025 的口径，模型输出属于下游要执行/消费的不可信输入，**可执行符号（这里是检查器名）应在进入下游之前先对照注册表核验**，而不是等运行期自然失败。
- `internal/agent` 新增 `(*Plan).ValidateWithChecks(known []string)`：先跑原有 `Validate`，再把每个 check 步的名字对照传入清单，不存在就点名拒绝并列出可用名字；`known` 为空时保持旧行为（裁剪档/第三方复用不被绑死）。另加 `(*Plan).CheckSteps()` 回报本计划会调哪些检查器（去重、按出现序）。
- `LLMPlanner` 新增 `Checks []string`：既写进提示词（第 2 条规则直接给出可用名字，减少模型自己编），也用于生成后核验——提示词是"降低概率"，校验是"兜底"。
- 根包 `agentKnownChecks` 成为检查器名的唯一清单：`agentCheckAdapter.Run` 的未知名字错误信息、`POST /api/agent/plan` 的成功/失败响应、`POST /api/agent/plan/run` 的入参校验都以此为准；`GET /api/agent/plan` 也返回 `checks`。
- **计划超时后看不出是哪一步吃掉预算**：报告里只有整份计划的 `started/finished`，审计行只有 `ok`。60 秒预算被三个检查器吃掉时，"哪个慢"只能靠猜，也没法据此判断该拆计划还是该优化检查器。现在每步结果新增 `elapsed_ms`（真跑过的步骤记自身墙钟，被超时跳过的步骤为 0），步骤审计行同步带 `elapsed_ms=`——预算去哪了一眼能看到，且不改变任何判定口径（`passed/denied/partial` 语义照旧）。

### Tests
- 新增 `internal/agent/plan_checks_test.go` 5 条：拼错的检查器被点名拒（且旧 `Validate` 确实放行，证明洞真实存在）、合法名字通过且 `CheckSteps` 去重有序、不提供清单时保持旧行为、模型幻觉名字被拒且提示词里确实列了可用名字、合法名字正常出计划。
- 根包新增 4 条：`POST /api/agent/plan` 对未知检查器返回 422 且带 `availableChecks`、模板计划成功响应带完整 `availableChecks` 与 `checksUsed`（3 个）、`/run` 对客户端回传的坏计划返回 400 且列可用名字、**注册表与适配器 switch 一致性**（清单里的名字都必须真的实现，否则"校验通过、执行期报未知"这种自相矛盾会悄悄回来）。
- 新增 `internal/agent/plan_elapsed_test.go` 2 条：跑过 15ms 的 shell 步记到 ≥8ms 且不超过整份计划墙钟、审计行确实带 `elapsed_ms=`；超时场景里第一个真跑过的检查步有耗时，被跳过的步骤耗时为 0 且 `layer=plan_timeout`。

### Notes
- 引用：[OWASP LLM05:2025 Improper Output Handling](https://genai.owasp.org/llmrisk/llm05:2025-improper-output-handling/)、[Microsoft：Insecure Output Handling 控制建议](https://learn.microsoft.com/en-us/security/zero-trust/catalog-ai-attack-techniques/insecure-output-handling)（"Treat AI outputs as untrusted"、"insert a verification step"）。
- 新增检查器时记得同步 `agentKnownChecks`——一致性测试会守，但清单本身仍是手写的单一真源。

## [v5.5.24] - 2026-12-02

### Fixed
- **一份计划可以长期占住请求**：单步 shell 有自己的 10 秒上限，但计划最多 16 步，串起来最坏 160 秒；检查器不受单步预算约束（整日审计链重算这类可以很慢）。`/api/agent/plan/run` 是同步处理，期间连接与执行槽都被一份计划占着——典型的 CWE-400/770（资源消耗没有上限），OWASP Top 10:2025 的 Resilient 类也直接点"别在请求线程里做无超时的阻塞调用"。
- `Runner` 增加计划级墙钟 `MaxDuration`，零值取 `PlanTimeout = 60s`。预算检查放在**每一步执行之前**：到点后剩余步骤整体标"未执行"（`layer=plan_timeout`），整份计划判不通过，而不是"只拦开始、拦不住一直跑"。
- 报告新增 `timed_out` 字段，并在审计里落 `AGENT_PLAN_TIMEOUT`（带预算与已完成步数）。`denied` 只统计策略拒绝：超时是资源预算，混进拒绝数会让人误以为策略在拦东西。
- 计划生成接口响应新增 `timeoutSeconds`，让人在跑之前就知道这份计划最多占多久。

### Tests
- 新增 `internal/agent/plan_timeout_test.go` 3 条：超时后剩余步骤不再执行且检查器只被调用一次（`ran==1`）、超时不计入 `denied`、已落地 shell 步后超时要判 `partial` 且 `completed_shell` 有记录；另有一条守住默认 60 秒不误伤正常计划。

### Notes
- 超时不会自动回滚已完成的 shell 步：与既有"部分完成"语义一致，只列出落地步骤并提示人工补偿（写操作未必幂等）。
- 引用：[CWE-400](https://cwe.mitre.org/data/definitions/400.html) / [CWE-770](https://cwe.mitre.org/data/definitions/770)、[OWASP Top 10:2025 X01 Next Steps](https://owasp.org/Top10/2025/X01_2025-Next_Steps/)。

## [v5.5.23] - 2026-12-02

### Fixed
- **多步 shell 计划在结构上跑不完**：能力令牌绑定的是 用户+角色+命令+意图，一个令牌只可能对上一条 shell 命令；而 `/api/agent/plan/run` 只收一个 `cap_token`，并把它透传给计划里的每一步。于是两步以上含 shell 的计划，第二步必然被 `capVerify` 判"令牌与本次调用不匹配"，报错还落在执行阶段，看起来像闸门故障。按 NIST SP 800-207 的口径（每个操作都要单独授权，而不是一次授权覆盖整段会话），计划级复用令牌本身就是错的。
- 现在：`Runner` 增加 `Tokens map[step_id]token`，执行时逐步取令牌；未单列的步骤回落到请求里的 `cap_token`（单步计划与旧调用方行为不变）。
- 缺令牌 fail-closed：闸门已过但该步没有令牌时，这一步直接判失败（`layer=cap_token`、计入 `denied`、落审计 `AGENT_PLAN_STEP_NOTOKEN`），不再把空令牌递给执行器让错误信息变含糊；空白串不算令牌。
- 写错键不许静默忽略：`cap_tokens` 的键必须指向计划里真实存在的 shell 步，否则 400 并点名出错键；条目数也按 `MaxSteps` 封顶。
- 计划生成接口新增 `tokensRequired`（需令牌的 shell 步 ID 清单），两步以上再给 `tokensHint`，让人在申请令牌前就知道要申请几个。

### Tests
- 新增 `internal/agent/step_tokens_test.go` 3 条：按 step_id 路由（两步各拿自己的令牌）、未单列回落默认令牌、缺令牌时不调用执行器且 `layer=cap_token`/`denied=1`。
- 新增根包 2 条：`cap_tokens` 指向非 shell 步回 400 且点名该键；两步 shell 计划的响应带齐 `tokensRequired=[s1,s2]` 与 `cap_tokens` 提示。

### Notes
- 令牌签发侧未动：仍然一命令一令牌、单次使用、按角色信任级签发；本次只改"计划执行时怎么把令牌送到正确的步骤"。
- 引用：NIST SP 800-207《Zero Trust Architecture》——访问按每个操作授权、最小权限；NIST CSWP 20 明确"理想零信任里每个唯一操作在执行前都要认证与授权"。

## [v5.5.22] - 2026-12-02

### Performance
- **一次 `/api/admin/audit/verify` 会把锚点文件从头扫三遍**：`auditV2Verify` 里的 `auditV3CheckAnchor` → `auditV3AnchorLast` 一遍，`handleAuditVerify` 再 `auditV3AnchorLast` 一遍，`auditV3MissingDays` → `auditAnchorDaysOf` 第三遍。锚点每写一条审计追一行，于是验签成本随审计量线性涨，而且第一遍还持着 `auditAnchorMu`，扫描期间审计写入被挡。5MB / 5 万条夹具上三遍合计 231ms。
- 新增 `auditanchorindex.go`：把三处需求合并成一份索引（每日最大 seq + 每日最后一条锚点），并利用"锚点文件只追加"做**增量读**——文件没变就 0 字节，追加了就只读新增尾部。同夹具：冷启动 80ms（只扫一遍），热读 14µs。
- 边界：只消费以 `\n` 结尾的完整行，末尾半行不计入已消费偏移、下次续读（进程写一半被杀也不会把下一行拼错）；单行超过 2MB 判垃圾行丢弃；文件变小（回滚/替换）整份重扫；返回给调用方的是副本，避免锁外读到被下一次增量改动的 map。

### Tests
- 新增 `audit_anchor_index_test.go` 4 条：多日交错写入的"每日最大 seq / 每日末条"与 `auditV3MissingDays` 一致；5 万条夹具下首次整扫、未变 0 字节、追加 2 条只读新增、三个读取入口合计 ≤8KB；半行不被消费、补完后正确解析；文件被换成更短版本时旧日数据必须清掉。

### Notes
- 语义未变：仍是"锚点文件里该日最后出现的一条 + 该日最大 seq"，`auditV3CheckAnchor` 的截断/重算判定逻辑一字未动。
- 锚点文件本身仍无界增长（写多少没动，压缩仍留作候选）。
## [v5.5.21] - 2026-12-02

### Performance
- **审计写入的锚点末行读取是 O(n²)**：每条审计都会向 `state/audit-anchor.jsonl` 追一条锚点，而 `auditAnchorLastLocked` 用的是 `bufio.Scanner` 从文件头扫到尾，只为拿最后一条（算 `prev` mac）。于是第 n 条审计写入要扫 n 行，累计 O(n²)。5.1MB / 5 万条锚点时单次读取已 101ms，百万条级别会到几十秒，并且它是在 `auditAnchorMu` 里做的——审计写入会被直接拖慢。
- 改为**尾部窗口读**：先读末 8KB 找最后一条可解析锚点（窗口首段若被切断则丢弃），窗口不够就 ×4 扩到 1MB，仍失败才退回全量扫（保留旧实现作兜底，只求正确）。同文件实测：`101ms → 70µs`，读 8192 字节而不是 5.1MB。

### Tests
- 新增 `audit_anchor_tail_test.go` 4 条：末行解析 / 写入一半崩掉的残行必须丢弃 / 窗口首段被截断不算锚点 / 空 mac 不算锚点；5 万条 5MB 夹具下 `auditAnchorLastLocked` 实际读入 ≤64KB 且返回第 5 万条；超 8KB 的长行下窗口能自动扩；文件缺失 / 空文件 / 无尾换行单行都按预期。

### Notes
- 语义未变：仍然"最后一条 `mac` 非空的合法行"就是末锚点，`prev` 链、校验端 `auditV3AnchorLast`、`auditAnchorDaysOf` 全部未动。
- 锚点文件本身仍随审计条数无界增长（本次只修"读法"，不修"写多少"）——压缩/日终合并记为下一轮候选，因为它会改截断检出粒度，需要先定语义。
## [v5.5.20] - 2026-12-02

### Fixed
- **上一轮引入的本地探测没有超时、也没有缓存**：v5.5.19 让"本地 ollama/lmstudio 就绪"改成真探测，但复用的是 `models.go` 里的 `http.Get`——没有 `Timeout`，也没有结果复用。于是每个 `/api/admin/v38/model-catalog`、`/model-recommend`、`/agent/plan` 请求都会对 localhost 发一次**可无限等待**的请求；本机某端口被防火墙 DROP（而非 RST）时，管理面就跟着卡住。一次 catalog 构建里每个本地 provider 还会各探一次。
- 现在：探测走独立 `http.Client{Timeout: 600ms}`，结果按 provider 缓存 30 秒（失败也缓存，避免反复重试），并前置 `probeableLocal` 白名单——只有 ollama / lmstudio 这类有固定本地端口的协议才发请求，其余本地协议（vllm/llamacpp/localai/tgi/xinference/mlc-llm）在结构上就不发请求、直接判未就绪。

### Tests
- 新增 `modellib_probe_test.go` 4 条：慢服务（120ms）在 20ms 超时下判不可达且等待被截断到 100ms 内、200 判可达、503 判不可达；TTL 内只探一次、过期后重探（用可替换时钟与探测函数，不依赖真实网络）；不可探测协议零请求；连续两次 `modelCatalog()` 探测次数不增长（第二次吃缓存）。
- 真机：同一实例连续三次 `model-catalog?persona=developer&limit=3` → `8.3ms / 1.5ms / 1.6ms`（首次探两个本地端口，后两次命中 30s 缓存）。

### Docs
- `docs/MODEL_LIBRARY.md` 诚实边界补明探测参数（600ms 超时 / 30s 缓存 / 白名单）与"为什么不能无超时探 localhost"。
## [v5.5.19] - 2026-12-01

### Added
- **内置模型库（`modellib.go`）**：在 provider 注册表（接入事实）与 `capabilities.go`（能力标签）之上补第三层"侧重"。每张 `ModelCard` 带 strengths（`code`/`writing`/`reasoning`/`vision`/`cheap`/`fast`/`privacy`/`stable`/`chinese`）、上下文近似值、一句话定位，并标注 `capSource`（registry / override / inferred / trait / local-default）。
- **职业×模型组合**：10 组「主力 + 复核 + 兜底」，带 `why` 与 `useWhen`。学生 `student.frugal`/`student.offline`、创作者 `writer.draft`/`writer.longform`、开发者 `dev.code`/`dev.agent`、研究者 `research.deep`/`research.long`、通用 `general.default`/`general.vision`。组合引用的模型 ID 有测试保证都在库里，主力与兜底不得是同一个。
- **编排档 orchestrationProfile**：职业 → 计划深度 / 步数软上限 / 验证强度 / 模型改道次数 / 工具预算 / 成本偏向（学生 quick+6 步+优先便宜，开发者 deep+16 步+strict）。
- 新接口 `GET /api/admin/v38/model-catalog?persona=&limit=`（全库 + 职业视角打分，summary 带 local/cloud/ready）与 `GET /api/admin/v38/model-recommend?persona=&task=&limit=`（推荐 + 组合 + 编排档 + 提示）。

### Changed
- **职业系统真正接进智能体编排**：`/api/agent/plan` 的 `use_model=true` 不再固定 `routeChat("")`，而是取该职业组合里第一个就绪的主力模型（`provider/model` 显式路由），不就绪才回落 auto；审计写 `persona/model/combo/backend`。响应新增 `orchestration`（编排档 + 首个组合 + 主力/兜底 + `overSoftLimit`）。`maxSteps` 是软上限：超了只提示不截断，避免悄悄丢步骤。
- `scanModelMatrix` 的上下文长度改用 `catalogContextLen`：`gpt-4o` 不再被名字启发式猜成 8k，而是 128k。
- 本地模型"就绪"不再只看配置：ollama / lmstudio 真实探测，其余本地协议（vllm/llamacpp/localai…）端点可配置、无法免请求判定，一律标未就绪——宁可标未就绪也不假装可用。

### Docs
- 新增 `docs/MODEL_LIBRARY.md`：三层结构、10 组组合表、编排档表、接口说明、诚实边界与下一轮候选。

### Tests
- 新增 `modellib_test.go` 9 条：库自洽（ID 唯一/能力非空/上下文 ≥4096/tier 合法，且含 3 个核心模型）、侧重表命中（gpt-4o 128k、deepseek 131k、未收录回退 8k）、组合引用完整性（每个 ID 在库、主力≠兜底、理由非空）、推荐随职业变化（学生 quick+便宜且出现本地/便宜、开发者 deep/strict/16 且第一名带 code、创作者第一名带 writing）、未知职业回退 general 且步数随档位单调、`routeArgOf` 前缀处理、catalog/recommend 两个接口、计划响应带 orchestration。
- 真机：62 张模型卡（local 5 / cloud 57，0 个就绪——本实例未配密钥，`notes` 如实提示"先配密钥或启动本地服务"）；`recommend?persona=student` 返回 quick/6 步/costBias=2 + 两组组合；`POST /api/agent/plan` 返回 `orchestration.combo = general.default`。

### Research
- OpenAI 模型文档（上下文与定位）：https://platform.openai.com/docs/models
- Anthropic 模型概览（Claude Sonnet/Haiku 定位）：https://docs.anthropic.com/en/docs/about-claude/models
## [v5.5.18] - 2026-12-01

### Security
- **JSON 数组是完整免检区**：`wafScanJSONFields` 旧实现只走 `map[string]interface{}`，`[]interface{}` 整棵跳过，顶层数组连 `json.Unmarshal` 进 `map` 都失败直接返回空——`{"filters":[{"q":"' OR 1=1--"}]}` 与 `[{"q":"<script>..."}]` 一路放行。数组是 JSON 里最常见的形状（filters、items、rows、tags），等于给每个走 `fields` 档的端点留了后门。
- 改为走整棵 JSON 树：对象、数组、数组套数组都递归到底，字段路径写作 `filters[0].q`（数组下标进审计与日志，便于定位）；可疑键的子树整体标记可疑，`{"q":["hello","1 union select 1"]}` 这种"可疑键 + 数组值"也扫。
- **form 数组型字段名同样漏**：`q[]=' OR 1=1--` 的键名是 `q[]`，与 `wafSuspiciousKey` 里的 `q` 不相等，旧实现直接 `continue`。新增 `wafSuspiciousFieldName`，先削掉尾部 `[]` 再比，`q[]`/`q[][]` 都归到 `q`。
- **超限从静默放行改 fail-closed**：可疑字段数超过 64、JSON 嵌套超过 32 层，旧实现是 `return ""`（等于放行），现在是 `字段超量: 超过 64 个可疑字段` / `JSON 嵌套过深`。这两种形状正常人不会发，静默放行等于把"塞满 65 个 q 字段"当成绕过手段。
- 与前面几轮同一主线：v5.5.9~11 修 URL/字段值的窗口截断，v5.5.12 接头，v5.5.17 拒方法覆盖头，这轮补的是"容器形状"——值扫得再全，装在不被遍历的容器里也白扫。

### Docs
- `docs/SECURITY_BASELINE.md` 输入校验一节补明 JSON 数组递归、form 数组字段名、超量/超深 fail-closed。

### Tests
- 新增 `waf_json_array_test.go` 5 条：对象套数组 / 顶层数组 / 数组套数组 / 可疑键的数组值必须命中（含字段路径）；`q[]` form 必须命中；三组良性数组零误伤；可疑字段数恰好 64 放过、65 拒绝（JSON 与 form 各一条）；嵌套 40 层拒绝、上限内放过。
- 真机：`POST /api/search/x` 带 `{"filters":[{"q":"' OR 1=1--"}]}` → `403 blocked by WAF: 字段 filters.[0].q: SQL 注入`；顶层数组 XSS → `字段 [0].q: XSS`；`q[]=` form SQLi → `字段 q[]: SQL 注入`；良性 `{"items":[{"name":"apple","q":"iphone 15"}]}` 放行到路由（404）。

### Research
- WAFFLED（arXiv 2503.10846）：针对 application/json 等复杂 content-type 的解析差异可产出数百个 WAF 绕过，作者把"嵌套结构"列为独立绕过面 https://arxiv.org/html/2503.10846v3
- Coraza GHSA-5gj4-9gm7-2fx2（2026-10）：JSON body processor 把嵌套属性拍平成 `ARGS_POST` 变量时不做点号转义，攻击者用 `{"account":{"role":"1' OR '1'='1"},"account.role":"safe"}` 让后者覆盖前者，整份 OWASP CRS 被绕过——说明"WAF 侧没把 JSON 结构完整走一遍"是已被实战利用的缺陷 https://advisories.gitlab.io/golang/github.com/corazawaf/coraza/v3/GHSA-5gj4-9gm7-2fx2/

## [v5.5.17] - 2026-12-01

### Security
- **方法覆盖头一直没进拒绝清单**：v5.5.14 拒了路径覆盖头（`X-Original-URL`/`X-Rewrite-URL`/`X-Original-Host`/`X-HTTP-Host-Override`），但同族的 `X-HTTP-Method-Override` 一直放行。它比路径覆盖更隐蔽：URL 没变、方法变了——下游只要认这种头（REST 隧道、Apache+PHP、CakePHP 这类都认），一个 `POST /api/admin/xxx` 实际会按 `DELETE` 执行，按方法分档的鉴权、限流、审计全部错位，而访问日志里仍写着 POST。
- 新增 `wafMethodOverrideHeaders`：`X-HTTP-Method`、`X-HTTP-Method-Override`、`X-Method-Override`、`X-Forwarded-Method`，出现即拒（**空值也拒**），拒绝原因写作 `方法覆盖头: <名称>`，接在路径覆盖头判断之后、内容扫描之前。
- 与 v5.5.16 的 `security.extraWafHeaders` 对齐：配置里写这些名字也会被忽略——它们归"出现即拒"处理，不能被降级成内容扫描。
- 正常请求零误伤：GET/POST/PUT/DELETE 配浏览器 UA、Referer、Origin、X-Forwarded-For 均放行。

### Docs
- `docs/SECURITY_BASELINE.md` 输入校验一节补明"改写语义的头出现即拒"两类清单。

### Tests
- 新增 `waf_method_override_test.go` 3 条：四种方法覆盖头（含空值）逐个必须拒、同族多头发第一个即可、四种正常方法与浏览器头零误伤。
- 真机复验：`POST /api/stats` 带 `X-HTTP-Method-Override: DELETE` → `{"error":"blocked by WAF: 方法覆盖头: X-HTTP-Method-Override"}`；同路径正常 POST / GET 均 200。

### Research
- OWASP WSTG `WSTG-CONF-06 Test HTTP Methods`：明确提示"前端只允许 GET/POST、后端却接受 PUT/DELETE"这类方法错位是常见绕过面 https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods
- RFC 7231 §4.1 规定方法语义由请求行决定，头字段不得改变方法语义；`X-HTTP-Method-Override` 属约定而非标准，网关不应替下游"翻译"它 https://www.rfc-editor.org/rfc/rfc7231#section-4.1


## [v5.5.16] - 2026-12-01

### Security
- **反代自造的头一直是"免检区"**：v5.5.14 的请求头扫描清单写死在代码里（Referer / Origin / Forwarded / X-Forwarded-*）。真实部署里反代常额外加 `X-Real-IP`、`X-Client-Info` 这类私有头，网关默认不扫；运维要审它，只能改代码或者绕过 WAF 直接信任——两条路都不该走。
- 新增 `security.extraWafHeaders`：给清单**追加**要扫的头，走同一套 `wafMatchURL` 规则与同一份预算（单值 16KB、合计 64KB，超了 fail-closed）。
- **只加不减**：默认清单在代码里，配置没有删除入口；路径覆盖头（`X-Original-URL` 等）在配置里写了也会被忽略——它们由"出现即拒"接管，不能降级成内容扫描。
- 头名按 RFC 7230 token 字符集校验后规范化去重，上限 32 个。注意 Go 的 `textproto.CanonicalMIMEHeaderKey` 遇非法字节是"原样返回"而非返回空串，所以单独写了校验函数，否则 `"  "` 这类名字会混进清单。

### Docs
- `docs/configuration.md` 补 `security.extraWafHeaders` 一行（默认空、只增不减、上限与校验规则）。

### Tests
- 新增 `waf_extra_header_test.go` 4 条：默认清单不可被挤掉、小写/带空白/非法名/路径覆盖头被过滤且去重、增补头里的 SQLi 必命中、未配置时未知头不扫（不误伤）。
- 真机复验：`config.json` 写入 `["x-client-info","X-Real-IP","bad header","X-Original-URL"]` 重启后，带 `X-Client-Info: 1' UNION SELECT password FROM users` 的请求 → `{"error":"blocked by WAF: 请求头 X-Client-Info: SQL 注入"}`；同头良性值 `mobile/ios` 正常放行（404 路由未命中，非拦截）。

### Research
- RFC 7230 §3.2.6 规定头名只能是 token 字符，且字段名大小写不敏感——这正是"规范化 + 字符集校验"的依据 https://www.rfc-editor.org/rfc/rfc7230#section-3.2.6
- OWASP WSTG《Test HTTP Methods / Bypassing Authorization Schema》把"反代追加头"列为信任边界混淆点，前端不应默认信任这些头 https://owasp.org/www-project-web-security-testing-guide/


## [v5.5.15] - 2026-12-01

### Security
- **v5.5.14 只修了 CLI，网关自己的接口还在漏**：`GET /api/admin/audit/verify?date=...` 拿到被删掉一整天的库，仍然返回 `intact:true`——它只验被查那一天的单链，压根没看锚点里记过的其他日期。安全事件里最有含金量的动作恰恰是"把那天删掉"。
- 响应新增 `missingDays`（锚点记录过、`audit/` 里没有的日期，升序，每项带 `anchorSeq`）；被查日期本身缺失时新增 `missing:true`、`intact:false`、`problem` 写明锚点条数。术语与 CLI 的 `anchor-missing-day` 同源，接口与离线工具不再各说各话。
- 判定收紧为 `intact = broken==0 && total>0 && !missing`。跨日缺失只进 `missingDays`、不污染被查日的 `intact`；无锚点文件的老库 `missingDays` 恒为 `[]`，不误伤。
- 空集出 `[]` 而不是 `null`（此前 `availableDates` 在空目录时是 `null`），前端不用再判空。

### Docs
- `docs/AUDIT_CHAIN_SPEC.md` 升 **v1.3**：新增接口字段表（`missingDays`/`missing`/`intact` 判定），补 4 条已验证事实。

### Tests
- 新增 `audit_missingday_test.go` 2 条：锚点按日取最大 seq（含坏行跳过）、缺失日升序且带锚点 seq、目录齐全零误报、无锚点文件不误报。
- 真机复验：34 条真实审计 + 真锚点 → `intact:true, missingDays:[]`；把当天文件移出 `audit/` → `intact:false, missing:true, missingDays:[{date:"2026-12-01",anchorSeq:35}]`，`problem` 写明"锚点记录该日至少写了 35 条"。

### Research
- NIST SP 800-92（日志管理指南）要求验证结果必须可被复核，且"验证工具与被验证系统由同一被入侵方声明"不构成证据——这正是内置接口要和独立 CLI 结论对齐的理由 https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-92.pdf
- RFC 5848 的检查点签名（每 N 条签一次并送出本机）与这里的"每日锚点 + 条数"是同一思路的轻量版 https://www.rfc-editor.org/rfc/rfc5848


## [v5.5.14] - 2026-12-01

### Security
- **整日审计文件被删掉，此前没有任何一方能发现**：审计链是分日的，每天从 genesis 重新起链，删掉一整天不会让任何一天断链——这是 `docs/AUDIT_CHAIN_SPEC.md` 第 1 节明确写下的"规范不覆盖"项。锚点文件（`state/audit-anchor.jsonl`）从 v5.5.6 起就记录了每天的 `day/seq/root`，但验签器一直没拿它查"这一天本来存在"。
- 验签 CLI 在 `-dir` + `-anchor` 模式下新增整日比对：锚点里有某天、目录里没有 `audit-<那天>.jsonl` → 报 `anchor-missing-day`（附锚点已知条数），退出码 1。
- 误伤边界：只在目录模式启用（单文件模式不看别的日期）；目录里齐全就什么都不报——防把正常导出判成缺失。

### Docs
- `docs/AUDIT_CHAIN_SPEC.md` 升 **v1.2**：把"整日删除"从"不覆盖"改成"有锚点即可检出"，锚点判定表加一行，补两条已验证事实；仍如实写明"换成另一条合法链 / 时间回拨"依旧无解。

### Tests
- `cmd/tsg-audit-verify/main_test.go` 新增 2 条：锚点两天、目录只留一天 → 必报 `anchor-missing-day` 且带上锚点 seq=5；目录齐全 → 零缺失（防误伤）。累计 13 条。
- 真机复验：40 条真实 HMAC 审计 + 真锚点 → `INTACT`；把当天文件改名成另一天的副本后 `-dir` 扫描 → `TAMPERED 2026-12-01 entries=0 [anchor-missing-day] 锚点记录该日至少写了 42 条审计`。

### Research
- NIST SP 800-92《Guide to Computer Security Log Management》：日志基础设施的存储环节必须做完整性检查，且要防"故意删除/篡改以掩盖痕迹"——删掉整段日志正是它点名的高频手法 https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-92.pdf
- RFC 5848《Signed Syslog Messages》：把日志检查点签名后送出产生设备，才能在设备被控后仍证明"这段日志存在过"，即本规范第 7 节末尾仍未完成的那一步 https://www.rfc-editor.org/rfc/rfc5848


## [v5.5.13] - 2026-12-01

### Fixed
- **独立验签器把好日志判成篡改（v5.5.6 遗留回归）**：`cmd/tsg-audit-verify` 的条目结构停在 v5.5.6 之前，少了 `alg` 字段，规范形少了 `,"alg":"hmac-sha256"`，于是网关自验 `intact=true` 的同一条链，CLI 逐行报"非规范形 + hash 不匹配"。`tests/attacks/suite.sh` 的独立验签用例因此 `PASS=44 FAIL=1`，而标准门禁里这步是 SKIP，潜伏了 7 个版本。
- CLI 补齐 `alg` 字段并按算法分派：缺省走 SHA-256 旧链（历史归档照旧可验），`hmac-sha256` 走 HMAC-SHA256。
- 新增 `-key <state/audit-hmac.key>`：没有密钥时报**退出码 2「无法判定」**，绝不再伪装成"被篡改"——把验不了当成篡改，是指控性错误。
- 新增 `-anchor <state/audit-anchor.jsonl>`：把日志末条与链外锚点对齐，补上纯哈希链看不见的两件事——**尾部截断**（锚点 seq > 日志条数）、**整链重算**（root 与末条 hash 不符）；锚点行本身的 `mac`/`prev` 也校验。
- 规范形比对改为"整行重新序列化后逐字节比较"，不再靠字符串拼接 hash 字段。
- `tests/attacks/suite.sh` 调用验签 CLI 时传 `-key` 与 `-anchor`，恢复"独立验签器结论必须与网关自验一致"这条断言。

### Docs
- `docs/AUDIT_CHAIN_SPEC.md` 升到 **v1.1**：补第 12 字段 `alg`、"按 alg 分派两种哈希"、锚点文件格式与四种判定、`-key`/`-anchor` 用法、退出码 2 的语义。
- 单文件离线页 `tools/audit-verify/audit-verify.html` 同步 `alg`：遇到 HMAC 条目只做结构校验并标「需密钥」，不替哈希下结论（避免第二个验签器也说谎）。

### Tests
- 新增 `cmd/tsg-audit-verify/main_test.go`（11 条）：HMAC 链给密钥必须 INTACT（钉住"缺 alg → 误报"这个根因）、旧链仍可验、缺密钥只标 NeedKey 不判篡改、拿错密钥必报 hash、改 detail/塞额外字段必检出、锚点一致 ok、尾部截断 anchor-tail、锚点 mac 被改 anchor-mac、锚点落后 pending、锚点 MAC 公式与网关逐字节一致。
- 真机复验：`TSG_APP_DIR` 起实例写入 40 条 HMAC 审计 → CLI `INTACT` 与网关自验一致；`head -n -2` 截尾后 CLI 报 `anchor-tail（锚点 seq=41，日志 40）`。

### Research
- RFC 2104《HMAC: Keyed-Hashing for Message Authentication》：为什么"纯 SHA-256 链"无法抵抗有写权限者重算，密钥必须与日志分离存放 https://www.rfc-editor.org/rfc/rfc2104
- CWE-345 / CWE-354（Insufficient Verification of Data Authenticity / Improper Validation of Integrity Check Value）：验签器只校验结构不校验内容、或校验失败即宣布篡改，都是完整性校验类缺陷的典型形态 https://cwe.mitre.org/data/definitions/345.html


## [v5.5.12] - 2026-12-01

### Security
- **请求头的内容一直没人扫**：v4.7.5 起只查了头里的 CRLF/NUL（防二次渲染被利用），头值本身没进规则。但 `Referer` / `Origin` / `X-Forwarded-*` 都是攻击者可控、又会被下游记录/拼串/做来源判断的值；`X-Original-URL` / `X-Rewrite-URL` 更是直接改写"后端处理哪个路径"，是绕过前置访问控制的经典手法。
- 新增 `wafScanHeaders`，wafCheck 里作为 4.56 步接入（在 CRLF 检查之后、走私检查之前）：
  - **路径覆盖头**（`X-Original-URL` / `X-Rewrite-URL` / `X-Original-Host` / `X-HTTP-Host-Override`）出现即拒，含空值——本网关下游不依赖这些头，正常客户端不会发；
  - **受关注头**（`Referer` / `Origin` / `Forwarded` / `X-Forwarded-Host|Server|Prefix|For`）走与 URL 侧同一套窗口化规则（复用 `wafMatchURL`，天然带多轮解码/全角/零宽归一）；
  - 预算有界：单值 >16KB 直接拒（不截断后扫描），合计 >64KB 拒；空值头跳过。
- 误伤面评估：浏览器 Referer、CORS Origin、反代写入的 IP 列表都不含攻击结构，实测放行。

### Tests
- `waf_header_test.go`：四类路径覆盖头逐一必拒（含空值）；Referer SQLi / X-Forwarded-Host XSS / X-Forwarded-Prefix 路径穿越 / Forwarded SQLi 必须命中且回带头名；5 组正常头零误判；20KB Referer 回 `请求头超长`、五个 15KB 头拼过 64KB 回 `请求头超量`；端到端再经 `wafCheck` 复验接线。

### Research
- OWASP WSTG《Testing for Bypassing Authorization Schema》"Special Request Header Handling"：`X-Original-URL` / `X-Rewrite-URL` 改写目标路径以绕过前置访问控制：https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/05-Authorization_Testing/02-Testing_for_Bypassing_Authorization_Schema.html
- PortSwigger《Access control》：同一手法 + `Referer` 被用作访问控制依据时的伪造风险：https://portswigger.net/web-security/access-control

## [v5.5.11] - 2026-12-01

### Security
- **字段值侧的同类盲区**：`wafMatchFieldValue` 里还留着 `v = v[:8192]`，只扫可疑键值的前 8KB。攻击者写 `{"q":"<8KB 填充> UNION SELECT ..."}`，payload 落在被丢掉的那半截，字段级扫描（balanced 下 `/api/search` 等端点）整条漏掉。URL 侧 v5.5.10 已修，值侧这次补齐。
- 改法：`wafMatchFieldValue` 拆成 `wafFieldWindows`（8KB 窗口、相邻 1KB 重叠、无缝推进到末字节）+ `wafMatchFieldWindow`（每窗内跑 URL 规则、命令注入、模板注入、base64/rot13 夹带）。重叠是为了让跨 8KB 边界的攻击串完整落在某个窗口里；扫描量仍受 body 255KB 上限约束，不做无界放大。
- 顺带修掉一个副作用：旧实现只在值 ≤4096 字节时才做 base64/rot13 探测，长值尾部等于完全不看；现在按窗口判定，长值末尾的 base64 夹带也能抓。
- 保持既有设计边界不变：非可疑键不扫、body >256KB 不解析、`wafFieldMaxCount=64` 上限照旧。

### Tests
- `waf_field_window_test.go`：9KB/30KB/60KB 填充 + 尾部 SQLi/XSS/命令注入必须命中；payload 恰好跨 8KB 边界必须命中；窗口覆盖属性测试（1/8192/8193/16383/24576 字节逐一校验无空洞）；54KB 良性长文不误判；尾部 base64 夹带命中 `编码绕过(base64)/SQL 注入`。另钉根因断言：截断到 8KB 后必须看不到尾部 payload。

### Research
- Quarkslab《In WAF we (should not) trust》列出主流 WAF body 检查上限（Cloudflare 128KB、AWS WAF 8–64KB、Akamai 8–32KB 等）并给出"前置填充把 payload 推出检查边界"的具体手法：https://blog.quarkslab.com/in-waf-we-should-not-trust.html
- SamWaf 真实 CVE-2026-129869：body ≥2048 字节即跳过检查，属"部分检查 fail-open"同一类缺陷：https://security-tracker.debian.org/tracker/CVE-2026-129869

## [v5.5.10] - 2026-11-30

### Security
- **堵掉 v5.5.9 自己开出的盲区**：`normalizeScanURL` 把待扫串硬截到 8KB，攻击者只要在 payload 前垫 8KB 填充，payload 就落进被丢掉的那半截，URL 规则一条都不命中——这是"归一化带来的新洞"，比不归一化更危险。
- 改法两道：① `wafMatchURL` 改成窗口化扫描（≤8KB 单窗；≤16KB 头 8KB + 尾 8KB，两段正好拼满不留缝）；② 请求级新增 `wafCheckURL`：path+query 解码后合计超 16KB 直接 `URL 超长` **fail-closed**，不做"截断后扫描"。
- 归一化函数本身仍保留 8KB 截断（窗口入参本来就 ≤8KB），语义不变、成本可控。

### Tests
- `TestWafURLLongTailCoverage`：9KB 填充 + 尾部 `UNION SELECT`、15KB 头尾各半、尾部双层编码穿越，三组必须命中；12KB 良性串不得误判。另钉一条根因断言：`normalizeScanURL` 必须丢掉 8KB 之外的尾部（证明窗口化的必要性）。
- `TestWafCheckURLLengthGate`：20KB 查询串回 `URL 超长`；预算内攻击回 `SQL 注入`；预算内正常请求放行；紧贴 16KB 上限的攻击仍要命中。

## [v5.5.9] - 2026-11-30

### Security
- **URL 层归一化**：WAF 的 body 层早就有多轮解码（`perturbDecode`），URL 层却只解一轮——同一个 payload 从 query 走就漏。现在 `normalizeScanURL` 对 path/query 做有界归一化：最多 3 轮百分号解码 + 全角折叠 + 零宽/双向控制字符剔除，长度钉 8KB、解码膨胀超 4 倍即停。实测 `q=1%2520UNION%2520SELECT`、全角 `ＵＮＩＯＮ　ＳＥＬＥＣＴ`、`UNION\u200b SELECT` 全部命中，正常查询（`hello%20world`、`SELECT 语法怎么写`）不误伤。
- 依据：AdvSQLi（arXiv:2401.02615）与 ModSec-AdvLearn（arXiv:2308.04964）都指出能绕过 WAF 的是"功能等价的变体"，归一化必须做在规则之前。
- 本轮文献清单（32 篇，含结论与落地映射）：`docs/SECURITY_LITERATURE_2026_11_30.md`。

### Tests
- `TestWafURLNormalizationBypass`：双层/三层编码空格、全角关键字、零宽插入 4 组绕过样本必须命中；4 组正常输入必须放行。
- `TestNormalizeScanURLBounded`：嵌套 `%25` 炸弹不得几何膨胀。

### Research
- 30+ 篇按主题读完，值得动手的结论就一条是"现在就能改"的（URL 归一化），其余落点要么已在仓里（Host 校验/SSRF IP 钉扎/MCP pinning/影子打分），要么是下一轮（能力标签随数据走、审计前向安全 + 外锚）。清单与映射见 `docs/SECURITY_LITERATURE_2026_11_30.md`。

## [v5.5.8] - 2026-11-30

### Security
- **动态防护有分数了**：此前影子规则命中一条就写一条 `SHADOW_HIT`，扫描器打一遍和正常用户误触一次长得一样。现在每条命中按权重加分（注入类 12/10，扫描器 3，其它 5），分数按 10 分钟半衰期指数衰减，累计到 40 走 challenge、80 才封禁——单次误报会被时间冲掉，持续扫描才会堆上去。
- **规则熔断**：单条影子规则 1 分钟内命中超过 300 次，判定"规则本身可疑"（多半是误杀），自动停用 15 分钟并写 `ANOMALY_RULE_TRIPPED`，期间同规则只记不判。避免一个新正则把整段正常流量打成攻击者。
- **默认只观察**：`DynadefConfig.AnomalyBlock` 缺省 false。动态防护本身默认开启，若直接上拦截等于把线上流量交给新规则做实验；要拦必须在配置显式打开，打开后 challenge → ban 才真的生效。
- **管理面**：`GET /api/admin/security/anomaly` 返回分数最高的 IP、命中次数、主要规则、熔断中的规则与当前阈值。
- **内存有上限**：客户端表钉在 4096，满了按"分数最低 + 最久未更新"淘汰，不能被刷 IP 打爆。

### Tests
- `TestAnomalyScoring`（单次不升级、第 4 次 challenge、累计 84 ban、别的 IP 不受牵连）、`TestAnomalyDecay`（30 分钟后跌破四分之一并停止升级）、`TestAnomalyRuleBreaker`（超上限熔断、冷却期只记不判、15 分钟后恢复）、`TestAnomalySnapshot`（排序与熔断标注）。

### Research
- 打分模型对齐 OWASP CRS 的 anomaly scoring：单条规则只贡献分数，阈值决定处置，而不是"命中即杀"；CRS 自身定位就是"通用检测 + 尽量少误报 + 纵深防御的一层"。https://coreruleset.org/docs/
- 之所以默认不拦，是同一份文档里的取向：新规则先观察再升级，比一次改死更符合"少误报"。

## [v5.5.7] - 2026-11-30

### Security
- **隔离区处置落审计**：`/api/admin/security/resolve` 与 `/api/admin/security/quarantine/restore` 此前只改内存、不写审计——追责链在这里是断的。现在成功写 `SEC360_THREAT_RESOLVE` / `SEC360_QUARANTINE_RESTORE`（带操作者、威胁 id、标题），失败写 `*_MISS`。
- **未知 id 不再假装成功**：旧实现无论 id 存不存在都回 `{"ok":true}`，前端会把"没找到"当成"已处置"。现在回 404 + 审计，调用方拿得到真实结论。

### Tests
- 新增 `TestSec360ActionSemantics`：未知 id → 404；已知 id → 200 且 `Resolved` 真置位、隔离项真从表里移除。

## [v5.5.6] - 2026-11-30

### Security
- **审计链 HMAC 化**：旧链是纯 SHA-256，谁都能重算——2026-11-30 审计实测"抹掉一条记录再整链重算"仍返回 `intact:true`。新条目改 `HMAC-SHA256(prevHash || 规范化JSON)`，密钥落在 `state/audit-hmac.key`（0600），不在 `audit/` 目录内：拿到只读日志的人再也无法离线伪造。
- **链外锚点**：每写一条审计就往 `state/audit-anchor.jsonl` 追加只含 `day/seq/root` 的检查点（自身 HMAC 串联）。验证时比对"日志末条 seq"与"锚点末日 seq"，尾巴被删立刻报 `尾部被截断（少 N 条）`；整链重算则与锚点 root 不符。
- **seq 连续性校验**：HMAC 段内 `seq` 必须逐条 +1，中间删一条直接定位断点。
- **向后兼容**：5.5.6 之前无 `alg` 字段的旧条目仍按 SHA-256 验证，不误报；无锚点的旧文件在接口里返回 `anchored:false` 并附注"尾部截断不可检出"。
- 残余风险已在代码注释与文档写明：密钥与锚点同机同用户，同权限攻击者可三份一起改；真正的不可抵赖要把根哈希送出本机（下一轮候选）。

### Tests
- `TestAuditChainKeyedAndAnchored`：新链自校验 / 删尾部 3 条 → 报截断 / 改单条 → 报 hash 不匹配。
- `TestAuditChainSeqGap`：中间删一条 → 断点可定位。
- `TestAuditChainLegacyCompat`：旧无密钥链仍验得过、不被误判为篡改。

## [v5.5.5] - 2026-11-30

### Security
- **Host 白名单（DNS 重绑定收口）**：新增 `hostguardMiddleware`，只接受 `127.0.0.1:<port>` / `localhost:<port>` / `[::1]:<port>` / `tauri.localhost`，其余一律 421 + `HOST_GUARD_DENY` 审计。此前 `ServeMux` 完全不看 Host，攻击者把 `evil.example:18889` 解析到 127.0.0.1 就能让浏览器把本机服务当成"同源"——首次启动窗口里可直接改写管理密钥（审计实测 200）。
- **onboarding 写接口补跨源闸门**：`/api/onboarding/{apikey,demo,complete}` 要求 Origin 为空或受信；apikey 额外强制 `application/json`（`text/plain` 属 CORS 简单请求、不触发预检，此前可无预检直打本机端口）。
- 完整审计记录与复现步骤见 `docs/AUDIT_2026_11_30.md`。

### Tests
- 新增 `TestHostGuardAllowlist`（端口错配、CRLF、裸 IPv6 等 14 组）、`TestHostGuardBlocksRebinding`（evil Host → 421，回环 Host → 200）、`TestOnboardingWriteHygiene`（攻击者 Origin → 拒；text/plain → 415 语义）。
- 修复后实跑复测：evil Host → 421，evil Origin → 403，text/plain → 415，合法本机 JSON → 200。

### Research
- **动态防护可行**：OWASP CRS 的定位是通用检测 + 尽量少误报，靠 anomaly scoring（单条加分、阈值才拦）而不是"命中即杀"。仓库已有影子流水线，缺的是分数聚合与分档；落地顺序影子 → challenge → 阈值封禁 + 规则熔断。https://coreruleset.org/docs/
- **内核化引擎：不做进程内**。eBPF verifier 保证的是"不崩内核"（有界循环/内存边界/复杂度），官方明确说它是安全工具而非行为检查工具，且加载需特权；Go 侧要引 `cilium/ebpf` 这类第三方库，与 go.sum 为空冲突。Windows 无原生 eBPF；ETW 本身是 kernel-level tracing 且支持不重启开关，用户态 consumer 即可。https://ebpf.io/what-is-eBPF/ https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing

## [v5.5.4] - 2026-11-30

### Security
- **票据主动吊销**：此前票据只有"到期"一种死法，想立刻收回一张发错的委托票，最坏要等满 TTL（≤5 分钟）。现在 `POST /api/collab/revoke`（admin）可以当场作废，下一次 `Submit` 直接 `token_revoked` 并写审计。
- **父票连坐子票**：子票只带父票摘要（`Parent`），不带父票 jti，所以吊销表同时记 jti 与摘要——吊销一张父票，它派生出去的所有子票在同一刻一起失效，不需要遍历子树，也不需要新增"子票索引"。
- **吊销表不进垃圾入口**：只接受网关公钥验签通过的票据。否则任何拿到写权限的人都能量产垃圾 jti 去撞无辜票据（吊销表本身会成为一条新的攻击面）。

### Added
- `collab.Bus.Revoke(d)`、`Bus.RevokedCount()`；`internal/collab` 新增 `revoked` 表（24 小时窗口，复用既有 `sweep`）。
- HTTP 端点 `POST /api/collab/revoke`，写操作 admin，成功/失败都落 `COLLAB_REVOKE*` 审计；文档补"票据吊销"一节。

### Tests
- 新增 `TestCollabTicketRevocation`：非网关签发的票、空票不得进吊销表；未吊销时子票可用；吊销父票后子票以 `token_revoked` 被拒；重复吊销幂等；新签的票被吊销后换 nonce 也不能用（吊销不是"一次性 jti"的替代品）。
- `bash scripts/check.sh` 全 PASS；spec 四项指标不增。

### Research
- RFC 7009 §2.2：吊销端点对"无效/已吊销/不存在"的 token 一律回 200，"invalid tokens do not cause an error response"，因为攻击者不该借此枚举有效 token。https://datatracker.ietf.org/doc/html/rfc7009
- 同一规范里的级联语义（吊销 refresh token 连带其 access token 失效）与我们"吊销父票连坐子票"是同一个思路：收回授权要沿派生链往下走。https://datatracker.ietf.org/doc/html/rfc7009#section-2.1

## [v5.5.3] - 2026-11-30

### Security
- **每会话下载配额**：此前浏览器会话唯一会写盘的地方（`downloads/`）完全不设上限，被提示注入的 agent 既能把它当"稳定的外带通道"，也能把主机磁盘写满（CWE-770 典型形态：为某个 actor 分配资源却不设上限）。现在 `Navigate` 前核算文件数与总字节，超限直接拒绝继续导航。
- **过期即清**：会话 TTL 到期被回收时清空下载目录，`profile/` 保留供取证；避免"会话早过期、临时文件长期占盘"这类 CVE 常见根因（如 Fastify multipart 的未回收临时文件）。

### Added
- `Policy.MaxDownloadFiles`（默认 200）、`Policy.MaxDownloadBytes`（默认 64 MiB）；`Broker.DownloadUsage(sessionID)` 供审计面查用量。
- `state/collab-policy.json` 新增 `maxDownloadFiles` / `maxDownloadMB`。

### Hardening
- 核算只数**普通文件**、不跟随符号链接（避免借 symlink 把统计指向任意路径），且文件数或字节数一到上限即停止累加——否则"几百万小文件"会让核算本身成为 DoS 点。

### Tests
- 新增 `TestBrowserDownloadQuota`：空目录放行；3 个文件超 2 文件配额被拒；8KB 文件超 4KB 配额被拒；指向 `/etc/hostname` 的符号链接不计入配额；过期回收后下载目录清空、profile 保留。
- `bash scripts/check.sh` 全 PASS；spec 四项指标不增。

### Research
- CWE-770：缓解要求"按用户限制资源、由管理员定义上限"，并在需求阶段就明确"资源到上限时系统该做什么"。https://cwe.mitre.org/data/definitions/770
- CWE-400：要求"对协议设定明确的规模上限"、"所有资源分配失败都要让系统落在安全姿态"。https://cwe.mitre.org/data/definitions/400.html

## [v5.5.2] - 2026-11-30

### Security
- **解析层默认拒绝**：v5.5.1 只钉住了"经过 Navigate 校验的 host"，页面被 `302` 到一个没校验过的新域名时浏览器仍会自己解析、自己连——重定向链不过网关，这是上一轮自己写进"已知边界"的缺口。现在 `Policy.LockResolve` 打开后，`Session.Args()` 在具体 `MAP host ip` 之后追加 `MAP * ~NOTFOUND`，Chromium 对所有未钉住的 host 直接 `ERR_NAME_NOT_RESOLVED`。收口从 HTTP 层降到 DNS 层，302 换域名一样打不开。
- 规则顺序有意为之：Chromium `HostMappingRules` 按加入顺序取第一条命中，具体 MAP 先、catch-all 最后，钉住的照常走钉住。

### Changed
- `state/collab-policy.json` 新增 `lockResolve`，**缺省即 true**（安全侧默认），显式 `false` 才退回"只钉白名单、其余走系统解析"。

### Fixed
- 配置自相矛盾在启动期就报错，而不是等页面全打不开才发现：解析锁 + 通配白名单（`*.example.com` 无法枚举钉住）直接拒绝；解析锁 + 空白名单（等于全站拒绝）也拒绝。

### Tests
- 新增 `TestBrowserResolverLockedByDefaultDeny`：锁打开后 catch-all 存在且排在具体 MAP 之后；未导航过的白名单域名不被钉住（命中 catch-all）；锁关闭时不注入 catch-all（不破坏老部署的静态资源域名）；两种非法配置在 `NewBroker` 阶段被拒。
- `bash scripts/check.sh` 全 PASS；spec 四项指标不增。

### Research
- Chromium `net/dns/mapped_host_resolver.h`：规则第三段可为 `~NOTFOUND`，"all matched hostnames will fail to be resolved with ERR_NAME_NOT_RESOLVED"。https://chromium.googlesource.com/chromium/src.git/+/f6f197c3b90dc9ce56f21d084d381f549ec4bf88/net/dns/mapped_host_resolver.h
- Chromium SOCKS 设计文档：`--host-resolver-rules="MAP * ~NOTFOUND"` 是"catch-all to prevent Chrome from sending any DNS requests over the network"，`EXCLUDE` 用于放行代理自身。https://www.chromium.org/developers/design-documents/network-stack/socks-proxy/

## [v5.5.1] - 2026-11-30

### Fixed
- 浏览器导航只校验域名字符串，不校验 DNS 解析结果：白名单域名可以被解析到 `127.0.0.1`/RFC1918/云元数据端点，等于白名单自动放行内网。现在解析后逐个 IP 复判（私网/回环/链路本地/组播/未指定/IPv4-mapped 全拒），解析失败按拒绝处理（fail closed）。

### Added
- **IP 钉住**：校验通过的地址通过 Chromium `--host-resolver-rules=MAP host ip` 钉给浏览器，堵住"校验完到连接之间再换一次 DNS 答案"（DNS rebinding / TOCTOU）。
- `state/collab-policy.json` 新增 `pins`（静态 host→IP），供空气隔离/已知站点固定解析，未命中再回落系统解析器。
- `agentbrowser.SystemResolver` 暴露系统解析器，便于上层组合。

### Tests
- 新增 1 组单测：白名单域名解析到回环/`::ffff:10.0.0.9` 均被拒且原因含解析结果、解析失败按拒绝、`169.254.169.254` 元数据端点被拒、成功路径 `Pins` 与启动参数含 `--host-resolver-rules=MAP example.com 93.184.216.34`。
- 协作 HTTP 端到端测试改用 `pins` 固定解析，不再依赖测试机 DNS。
- `bash scripts/check.sh` 全 PASS；spec 四项指标不增。

### Research
- OWASP SSRF Prevention Cheat Sheet：域名校验要做两层——格式校验 + 白名单；仅做 DNS 解析不防 rebinding，需要"解析并校验每个 IP，然后只连校验过的地址"。https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet
- OWASP SSRF Prevention in Node.js：明确列"只查主机名、信任第一次 DNS 结果、忽略重定向、IPv6-mapped IPv4"为常见绕过，处置是逐个解析结果分类并拒绝私网/回环/链路本地/元数据/组播。https://owasp.org/www-community/pages/controls/SSRF_Prevention_in_Nodejs.html

## [v5.5.0] - 2026-11-30

### Added
- **智能体协作面（默认关闭）**：新增 `internal/collab`——网关签发短票据（Delegation），智能体凭票互相委托；票据只能单调衰减（目标/技能/深度/TTL 只能收缩），`MaxDepth=0` 不得再转。
- **身份登记**：`agentID ↔ ed25519 公钥 + 有效期`（enroll）；能力卡除自签名外必须匹配登记公钥，挡住"谁都能自称某人"。
- **协作总线**：技能发现、任务验收（验签/主体/目标/技能/深度/防环/nonce 与 JTI 一次性/截止时间）、哈希链审计；**拒绝也记**，`VerifyChain()` 可离线重算并报断点序号。
- **每智能体一台浏览器**：新增 `internal/agentbrowser`——每会话独立 profile（0700）与下载目录、启动参数钉 `--user-data-dir`；导航前过协议/域名白名单/私网/凭据 URL 策略；会话与页面配额、TTL 回收。
- HTTP 面：`/api/collab/{agents,enroll,register,token,delegate,audit,browser/*}`，默认 404，写操作要求 admin，`state/collab-policy.json` 控制开关与白名单。
- 文档：`docs/AGENT_COLLAB.md`（四层结构、威胁模型、A2A/Playwright 开源结合方式、路线图）、`docs/adr/0010-agent-collaboration-bus.md`。

### Changed
- 版本 5.4.4 → 5.5.0（MINOR：新增能力面，不改既有契约）。

### Tests
- `internal/collab`：票据衰减（扩目标/扩技能/延长 TTL 全被拒）、叶子票不可再转、冒名注册被身份锚挡、nonce 与 JTI 重放、越权目标、无票据、审计篡改检出（seq=1）、非法 agent 标识。
- `internal/agentbrowser`：不同 agent 不同 profile、0700 权限、路径遍历名拒绝、白名单/裸域/文件协议/凭据 URL/私网拒绝、页面与 TTL 配额。
- `collab_http_test.go`：默认 404、错误 API Key 401、登记→注册→签票→委托→审计 intact→浏览器导航放行的端到端链路。
- `bash scripts/check.sh` 全 PASS；spec 四项指标不增。

### Research
- A2A：Agent Card + 任务生命周期 + 标准鉴权（HTTPS、401/403、凭据放头不放体）；Agent Card 可 JWS+JCS 签名。https://a2a-protocol.org/v0.2.6/specification/ ；https://agent2agent.info/docs/faq/
- A2A 安全论文：Agent Card 含敏感信息需访问控制，能力卡质量参差影响发现与安全姿态。https://arxiv.org/pdf/2504.16902v1
- Playwright：browser context ≈ 全新 profile，cookie/storage 完全隔离，是"不同用户"隔离的标准单位。https://playwright.dev/python/ ；https://playwright.nodejs.cn/dotnet/docs/browser-contexts
- 开源实践：OpenClaw 每 agent 独立 Chromium profile + CDP + 默认拒私网 ssrfPolicy；Obscura 以"每 agent 零状态会话"为产品定义。https://cryptoclawdocs.termix.ai/tools/browser ；https://www.obscura.sh/

## [v5.4.4] - 2026-11-30

### Added
- `envscan -redact [-salt S]` 与 `posture -envscan -env-redact`：变量名脱敏为 `类别#8位哈希`（如 `token#df55d111`），类别保留 `token/secret/password/credential/*_key`，跨轮对账靠"同盐同哈希"。
- `EnvScan` 新增 `redacted` 标记，报告读者能一眼看出这份证据是否脱敏过；命中结论里同步注明"变量名已脱敏"。

### Why
- v5.4.3 把扫描并进签名报告后，报告里直接写着平台内部变量名（业务/租户前缀的 token 名）。报告要贴进交付文档、bug 单、验收材料，变量名本身也是情报：它暴露了内部命名与凭据投放位置。

### Tests
- 新增 2 条单测：同盐哈希稳定、换盐必变、脱敏后不含原始名、类别归一（`ACCESS_TOKEN` → `token#`，`STRIPE_ACCESS_KEY` → `access_key#`）；序列化后与结论文本里都不出现原始变量名；重复名去重。
- `bash scripts/check.sh` 全 PASS；spec 四项指标不增。

### Research
- CWE-532 "Insertion of Sensitive Information into Log File"：写入日志/证据的敏感信息会给攻击者提供"更少被保护的一条获取路径"，缓解措施明确要求"认真评估写入日志信息的敏感度，不要把密钥写进日志"。（https://cwe.mitre.org/data/definitions/532.html）
- 仓库内证据：v5.4.3 端到端跑出的签名报告，`ENV_SECRET_EXPOSED` 结论里含 6 个平台内部变量名，`env_scan.matches` 里含全部原始名——这正是需要脱敏的输入。

### Docs
- `docs/HOST_GUARD.md` 补脱敏用法、类别归一表和"为什么不去读值算熵/不统计扩散"的取舍。

## [v5.4.3] - 2026-11-30

### Added
- `posture` 新增 `-envscan`（配 `-env-uid`）：把 agent 进程环境变量密钥形状扫描的结果并入**同一份**已签名报告，新增 `env_scan` 字段与 `ENV_SECRET_EXPOSED` 结论。之前 envscan 只能单独跑，谁去跑、跑了没人看、也进不了审计证据链。

### Changed
- 命中时自动移除 `BASELINE_OK`（"未发现高风险项"），避免同一份报告既说高风险又说一切正常、自相矛盾。
- 变量名列表超过 8 个截断并注明总数，报告不会因为几十个变量名膨胀；仍只有名字，没有值。
- 一个进程都没扫到时**不写入** `env_scan`，不把"没扫到"包装成"干净基线"。

### Tests
- 新增 3 条单测：命中并入报告并清掉 BASELINE_OK、干净扫描只留证据不产生结论、扫描为空的拒绝写入、变量名超过 8 个的截断与总数标注。
- `bash scripts/check.sh` 全 PASS；spec 指标（ERR-WRAP/FMT-PRINT/CTX-BG/TEST-VM）不增。

### Research
- `proc(5)`：`hidepid` 默认 0，"everybody may access all /proc/pid directories"，同一台机上别的进程 `environ` 默认可读——这正是本机实测 27 进程命中 18 的现实基础，也说明"默认配置下密钥进 env 就是可被读取的"。（https://man7.org/linux/man-pages/man5/proc.5.html）
- `proc_pid_environ(5)`：该文件访问受 `PTRACE_MODE_READ_FSCREDS` 检查约束，跨 UID/跨权限边界时读不到——这解释了为什么非 root 扫描必须用 `notes` 标注覆盖范围，而不是报告"全部干净"。（https://man7.org/linux/man-pages/man5/proc_pid_environ.5.html）

### Docs
- `docs/HOST_GUARD.md` 补"把扫描并进 posture"的用法与设计取舍。

## [v5.4.2] - 2026-11-30

### Added
- hostguard 新增 `envscan` 子命令：按 UID（可选 `-path`）遍历 `/proc`，列出 agent 进程里"长得像密钥"的环境变量名；有命中即退出码 1，可直接接 CI/启动自检。
- 只输出变量名、PID 与二进制路径，变量值永不读取入日志、永不落盘；值为空的预留变量不算泄漏。
- 匹配口径覆盖 `TOKEN/SECRET/PASSWORD/CREDENTIAL/*_API_KEY/*_ACCESS_KEY/*_PRIVATE_KEY/*_KEY`，并对 `*_PUBLIC_KEY`、`KEYBOARD_LAYOUT` 做了白名单/边界处理，减少误报。

### Tests
- 新增 5 条单测：匹配矩阵（含空值、公钥、KEYBOARD 之类误报样本）、"返回值里绝不出现密钥值"、自身 UID 扫描能读到进程、`procRealUID` 与 `os.Getuid()` 一致。
- 真机实测（Linux 云主机）：扫描 27 个进程、命中 18 个，说明"密钥进环境变量"在本机就是现实问题，不是纸面风险。
- `bash scripts/check.sh` 全 PASS；spec 指标不增。

### Docs
- `docs/HOST_GUARD.md` 补 envscan 用法、匹配口径与"读不到不等于干净"的边界说明。

## [v5.4.1] - 2026-11-29

### Fixed
- hostguard（Windows）：`rule_count` 实测恒为 0。根因是规则数单独走一次 `Get-NetFirewallRule -PolicyStore ActiveStore`，ActiveStore 是 RSOP，规则一多枚举超过 12s 采集超时被 kill，空结果被写成 0，等于把"采不到"伪装成"没有规则"。
- 采集改为注册表 `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules` 的 value 数，毫秒级；读不到时保留 0 但不再当作有效计数（`rule_count` 与来源分离）。

### Changed
- Windows 防火墙采集合并为一次 PowerShell 调用，同时返回 profile 与规则数，少了整整一次进程启动；新增 `rule_source` 字段标注规则数口径（`registry`）。
- 注册表口径只含本机策略规则，GPO 与 AppIso 规则不计入，已在字段名与文档里写明。

### Tests
- 新增 3 条单测：多 profile 数字枚举归一、单 profile 被 `ConvertTo-Json` 折叠成对象、空输出/`ERR:` 拒绝。
- `bash scripts/check.sh` 全 PASS；spec 指标不增。

### Research
- 微软文档：`-PolicyStore ActiveStore` 返回的是本机所有策略源的并集（RSOP），并说明 AppIso 规则只存在于注册表、`Get-NetFirewallRule` 取不到：https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallrule?view=windowsserver2022-ps
- 规则数量膨胀时枚举防火墙规则会出现分钟级耗时（CrowdSec bouncer 案例）：https://rdr-it.com/lenteur-windows-avec-le-bouncer-crowdsec/

## [v5.4.0] - 2026-11-29

### Changed
- `main.go` 从 977 行拆成 37 行入口 + 14 个同包装配文件；`main()` 只保留子命令分发、stdio 分支与 `runGateway()`。
- 管理台一级导航收敛为 7 项，安全四页合并为单页四标签；新增连接/策略/网络 Hub，未实现功能标“规划中”，不再伪装可用。
- 主题改为浅色/深色/跟随系统三态，默认跟随系统；品牌色收敛为一个蓝强调色，移除大面积渐变与辉光。
- `internal/mesh` 新增单机 DRF 调度内核与测试。
- 新增 Rust 独立 sidecar `mesh/tsg-meshd`：DRF 调度 + QUIC 成员 ping/pong（`quinn + rustls`，7 项单测，含 SWIM 风格 Alive/Suspect/Dead 状态机与配置式种子周期探测）；Go 新增 `/api/mesh/status|schedule`，sidecar 不可用时回退 Go 并返回 `engine=go`。gossip/反熵与跨机任务下发仍待实现。
- 版本源、版本锁定测试、README 徽章统一到 `5.4.0`。

### Docs
- 六份历史架构方案归档到 `docs/archive/architecture/`，文件头标注已被 v5.4 取代。
- `VERSIONING.md` 与 `docs/spec/01-architecture.md` 更新为 v5.4 口径。

### Added
- v5.3 全仓审计与制度化重构：`docs/spec/` 六份规范、`docs/spec/_facts.md` 机器事实表、`docs/audit/2026-11-29-full-repo-audit.md` 审计报告；`scripts/spec-facts.sh` / `spec-check.py` / baseline 接入 `check.sh`。
- v5.3 子进程环境收口：`platform.MinimalEnv` 成为 MCP / sidecar / 系统命令的唯一环境入口，生产代码 `os.Environ()` 归零；MCP stdio 显式接管 stdin/stdout，日志句柄随 Stop 关闭，删除 `127.0.0.1:0` 无效探测。
- v5.3 运行态文件出库：`config.json`、`state/tier1-cache.json` 不再被 git 跟踪，新增脱敏 `config.example.json`。

### Fixed
- marketplace 错误体统一为 `application/json`；语义引擎调用透传请求上下文，客户端断开后可取消。
- v5.2 工具出站参数 DLP：在守门人之前扫描 fetch/search/MCP/连接器/自定义 HTTP 工具参数，真实密钥值或高危秘密形状直接拒绝（`DLP_EXFIL_BLOCK`）。
- v5.2 防护决策账本：256 条内存环形缓冲 + `GET /api/admin/security/decisions`，提供拒绝/待确认/DLP 命中的运行时视图。
- 管理台新增「防护决策」页；安全中心「一键扫描」改为 POST 启动 + 状态轮询，并拆分威胁列表响应以适配小响应环境。

### Planned
- 仓库结构整理（VERSIONING.md / CHANGELOG.md / RELEASE_TEMPLATE.md / 文档归档）
- 顶层 `.go` 文件归位分析（`internal/<domain>/` 模式评估）

---

## [v5.0.0-rc.1] - 2026-11-28

> ## 这是什么

### Release Notes
- 详见 [TarsSecureGuard v5.0.0-rc.1（A–E 批次预发布）](https://github.com/HP-jh/TarsSecureGuard/releases/tag/v5.0.0-rc.1)

## [4.3.0] "Latest Stable" - 2026-11-08

> **版本号重置**：自本版起对外版本统一收敛为 `4.3.0`，并以「最新稳定版」名义发布。
> 历史 4.x 号段（曾经到 v4.46.0）不再对外沿用，避免同一仓库出现多套并行版本号。

### Changed
- 版本号统一：`main.go` 默认版本、`crownext/security` 评分引擎报告版本、14 个版本锁定测试全部收敛到 `4.3.0`
- 7 种语言 README 版本徽章统一为 `4.3.0`（此前主 README 为 4.7.7，其余 6 种语言停留在 3.7.0）
- README 构建示例中的 `-X main.version=3.0.0` 更正为 `4.3.0`
- `VERSIONING.md` 增补「版本号重置」章节，说明新号段规则

### Fixed
- 代码 / 文档 / Release 三处版本长期不一致（徽章 4.7.7、代码 4.36.1、Release 4.46.0）
- `.github/ISSUE_TEMPLATE/bug_report.md` 中过期的版本填写示例

### Build
- 7 平台交叉编译产物：linux / darwin / windows × amd64 / arm64，外加 android-arm64，附 `SHA256SUMS.txt`

---
## [4.31.0] "PII Shield" - 2026-10-18

### Added
- **敏感数据自动脱敏**（PII 实时检测+替换，安全 P0）：
  - 扩展 6 类 PII 检测：信用卡、SSN、邮箱、中国大陆手机号、中国大陆身份证号、IPv4 地址
  - 响应流出自动脱敏：中间件层 `piiResponseWriter` 拦截所有 JSON 响应，自动替换其中 PII
  - 3 档脱敏强度可配置：
    - `full`（完全遮蔽 → `****`）
    - `partial`（部分遮蔽 → 手机号 `138****8000`、邮箱 `a****@domain.com`、身份证号 `110***********1234`、IP `192.168.****.1`）
    - `hash`（哈希替换 → SHA-256 前 8 位十六进制）
  - 配置项：`security.piimaskEnabled`（开关，默认 true）、`security.piimaskLevel`（强度，默认 full）
  - 请求入站脱敏保留：聊天消息在路由到后端前仍经过 `maskPIIInMessages`
  - 脱敏范围：JSON 响应体全覆盖（覆盖 chat / admin / API 所有端点）

### Security
- PII 外泄纵深防御：入站（消息脱敏）+ 出站（响应脱敏）双层拦截
- 配置非法值自动回退 full 档，拒绝静默降级
- Content-Length 同步修正，避免客户端因 body 长度变化而截断

### Tests
- `pii_test.go`：7 项测试覆盖 6 类 PII × 3 档强度 + 混合文本 + JSON 响应体 + 配置回退

---
## [4.27.0] "Onboarding" - 2026-10-18

### Added
- **首次启动引导**（小白化 P0）：全新安装后自动弹出 3 步引导页
  1. 设置网关密钥（自定义 API Key，写入 config.json 并同步到 cloud providers）
  2. 一键 Demo（自动开启 chatApi / cloudModels / builtinTools / webSearch / stats + WAF normal 档）
  3. 完成页（确认进入主控制台）
- 后端 4 个 onboarding API（免鉴权，首次启动专用）：
  - `GET /api/onboarding/status` — 返回 firstRun / completed / version
  - `POST /api/onboarding/apikey` — 保存自定义密钥
  - `POST /api/onboarding/demo` — 一键开启 Demo 模块
  - `POST /api/onboarding/complete` — 标记引导完成
- `handleFrontend` 注入 `data-first-run` 标记，前端据此自动渲染引导覆盖层
- `isPublicRoute` 放行 `/api/onboarding/*`，新用户无需密钥即可配置

### Security
- 引导流程密钥最小 6 位校验，拒绝空密钥
- Demo 模式默认启用 WAF + normal 安全档，不降级防护

### UI
- 暗色主题引导页（与主 UI 风格一致）：步骤指示器 + 输入框 + 动画过渡
- 引导页自动存储密钥到 localStorage，完成后无缝进入主控制台

---
## [4.10.0] "Absorb" - 2026-10-15

### Added
- **Tripwire Prompt-Injection Detection Engine** (P0)：吸纳 promptward Rust 核心，Go-native 翻译实现
  - 40+ 注入短语模式 + 17 条结构性正则
  - Unicode 走私检测（零宽字符、双向文本、同形异义字折叠）
  - 5 种编码解码重扫（Base64 / Hex / URL / ROT13 / Variation-Selector）
  - Secret/PII 外泄检测（AWS/GitHub/OpenAI 密钥、JWT、信用卡 Luhn 校验）
  - Markdown URL 伪装与外泄检测
  - Kingdom 分类：Phylum=security, Class=prompt-injection
  - 评估基准：Deepset recall >8.7%, Safe-Guard precision >99.5%, NotInject FP <0.9%
- **mTLS Zero-Trust Layer** (P1)：OpenZiti 思路借鉴，Go 原生 crypto/tls 重实现
  - TLS 1.3 强制 + ECDSA P-384/P-256
  - 自举 ephemeral CA（无外部 PKI 也可启动）
  - 服务端客户端证书验证 + 会话票证 0-RTT 风格恢复
  - 配置项：server_cert_path / client_ca_path / session_tickets
- **LangProbe 三级回退链** (v4.10.0+)：GoCore(1) > OtherLang(2) > GoFallback(3)
  - CapabilityReport.Adapters 扩展：每模块支持多条 adapter + priority 排序
  - prompt-injection 模块默认绑定 GoCore
- **第三方合规**：NOTICE + THIRD_PARTY_LICENSES（MIT + Apache-2.0 保留）

### Security
- 新增 prompt injection 拦截层（WAF 补充语义级检测）
- mTLS 传输加密默认启用（网关层）

### UI
- 新增 /api/tripwire/scan 管理面板接口
- 新增 /api/tripwire/status 状态查询
- Doctor 面板增加 Tripwire 检查项

### Docs
- B26 调研报告吸纳路线图落地（v4.10.0 Absorb → v4.10.1 Surpass → v4.10.2 Fortify）


## [4.9.0] - 2026-10-14

### Added
- **Kingdom Animal Taxonomy Architecture**：动物分类学模块组织（界→门→纲→目→科→属→种，≥5 层）
- **Protectiva（防护层）**：WAF、外网防护、MCP 扫描、传输加密、动态防御、实时监控
- **Functionalis（功能层）**：聊天/模型/工具/连接器协调引擎
- **Frontend（前端层）**：UI 框架与仪表盘统一入口
- **Backend（后端层）**：API 网关与存储抽象
- **LangBridge**：多语言探测与桥接（Go/Python/PowerShell/Node.js/eBPF）

---

## [4.8.0] - 2026-10-14

### Added
- **LangProbe 多语言深度集成框架**

---

## [4.7.8] - 2026-10-14

### Fixed
- 从 v4.7.7 的补丁修复（详见 commit 对比）

---

## [4.7.6] - 2026-10-13

### Performance
- WAF UA 扫描优化：30 个扫描器 UA 关键词合并为单条正则，启动时编译一次
- `sync.Map` 缓存：同一 UA 第二次直接查表，避免重复正则开销；miss 也缓存空串

---

## [4.7.5] - 2026-10-13

### Security
- 全请求头 CRLF/NULL 注入检测：扫描 `r.Header` 所有键值对，任一 value 含 `\r`、`\n`、`\x00` 即拦截
- 拦截信息含字段名，响应/审计可见具体 header-name，便于安全团队定位

---

## [4.7.4] - 2026-10-13

### Improved
- 401 错误本地化 + hint 引导：响应里增加 `hint` 字段，告诉用户怎么填密钥、密钥从哪来（zh/en 自动匹配）
- `main.go` 401 走 i18n：原本硬编码的「unauthorized」改为按 `Accept-Language` 返回中英文 + 引导 hint

---

## [4.7.3] - 2026-10-12

### Added
- 多语言兜底：内置 zh/en 消息映射，`Accept-Language` 解析
- 系统日志跨平台抽象层（Unix syslog / Windows EventLog）
- 防自关保护：非管理员运行时拦截关闭信号
- 安全软件兼容：检测 360/火绒/Defender，自动添加信任
- 前端：i18n、语言切换、AV 兼容面板、网关关闭按钮

---

## [4.7.2] - 2026-10-12

### Security
- HTTP server 显式设置 `ReadHeaderTimeout=10s`，与现有 `ReadTimeout`/`WriteTimeout` 形成三层超时
- 防 Slowloris 慢连接攻击：header 读取阶段即触发超时，释放 server 资源

---

## [4.7.1] - 2026-10-12

### Security
- WAF Host 头注入检测：拒绝含 CRLF（`\r\n`）或 NULL 字节（`\x00`）的 Host 头
- HTTP 请求走私检测：检测同时存在 `Content-Length` 与 `Transfer-Encoding` 头的请求（CL+TE 向量）

---

## [4.7.0] - 2026-10-12

### Added
- GitHub Pages 官方三站（介绍站 / 下载站 / 性能监控站）
- README 新增 6 语言版本（EN / RU / AR / FR / JA / KO）
- 红蓝对抗渗透测试报告 7 语言版
- 安装器加固：统一资产命名、SHA256 校验、桌面快捷方式（Linux .desktop / macOS .command / Windows .lnk）
- 基准死锁修复：`crownext/bench/harness.go` 改为手动计时 + `runtime.MemStats`

---

## [4.6.3] - 2026-10-11

## [4.6.2] - 2026-10-11

## [4.6.1] - 2026-10-11

## [4.6.0] - 2026-10-11

### Added
- 客户端下载器主线：多平台构建 + Release 资产自动发布（`release.yml`）

---

## [4.5.3] - 2026-10-10

---

## [4.5.0] - 2026-10-10

### Added
- 完整性能评价体系：基准 harness + 回归基线 + 趋势看板（吞吐/延迟/资源占用/各模块热点/退化曲线）

---

## [4.4.0] - 2026-10-09

### Security
- 火绒/360 风格最坏情况加密兜底：分层加密 + 启动验证哨兵 + 透明加密 + 防内存转储方案 A+B

---

## [4.3.0] - 2026-10-09

### Added
- 安全性能评价系统：动态防护 + 静态防护，5 文件 33 测试 -race 全绿

---

## [4.2.0] - 2026-10-09

### Added
- Android MVP：纯 Go 交叉编译 arm64 + Kotlin 壳子 App（启动/停止/状态/持久化/日志导出）

---

## [4.1.0] - 2026-10-09

### Added
- 系统兼容补齐方案：每个 release 补齐跨平台二进制（linux/darwin/windows × amd64/arm64）

---

## [4.0.0] - 2026-10-08

### Changed
- **Kingdom 架构重写**：Crown Envelope / Pipeline / Bus + 12 节点 + 26 职业 + Token 策略
- 王冠架构：模块间通过 Crown Bus 通信，节点化组织代码

---

## [3.9.0] - 2026-10-07

---

## [3.8.0] - 2026-10-07

### Added
- 内置职业系统：学生 / 文字创作者 / 开发者 / 研究者 / 通用，5 种角色一键切换
- 职业自动配置：自动应用模块开关、推荐 MCP 工具、写入共享记忆与共享信息
- 调用链优化：按职业自动调整 temperature / max_tokens / 重试策略 / 超时
- 模型库自动匹配：扫描已配置模型生成功能矩阵，按职业需求排序

---

## [3.7.0] - 2026-10-06

### Added
- Extender 模块：7 目标探测 + 接入片段生成
- 密钥占位 / 显式内嵌 + 审计
- RooCode 停摆警示 + ZooCode 引导

---

## [3.6.0] - 2026-10-05

### Added
- 统一安装器：`install.sh`（Linux/macOS）+ `install.ps1`（Windows），自动识别架构
- 官方引流站：`site/index.html` 单页官网，SEO 基线，GitHub Pages 即用

---

## [3.5.0] - 2026-10-05

### Added
- 裁剪档案：内置 5 档（minimal/standard/full/privacy/lowspec），BFS 传递闭包补全依赖
- 自适应建议引擎：结合硬件档位、使用习惯与 Token 成本生成模块开关建议
- 新手 / 高阶界面模式：`ui.mode` beginner 仅保留核心 6 页

---

## [3.4.0] - 2026-10-04

### Added
- 连接器生态：内置 8 个模板（github_repo / webhook_notify / weather 等），参数展开 + SSRF 五红线
- Token 测量器：进程内环形缓冲 + 按天/按模型聚合，23 个云端 provider 内置定价
- 工具链路降耗：tools schema 出站瘦身，节省 tokens 进测量器

---

## [3.3.0] - 2026-10-04

### Added
- custom 协议适配器：任意后端接入，模板化声明，多模态全链路
- 模型能力库与能力感知路由：vision/tools/longContext/json/reasoning 标签，自动改道
- API 申请直达：24 个云端 provider 补 `applyUrl`

---

## [3.2.4] - 2026-10-04

### Added
- 治理层前端可视化：治理总览 / 共享记忆 / 共享信息 / 审计链 v2 四页面全部接真实 API

### Fixed
- 版本徽章漂移：侧边栏静态 "v3.2.1" 修正为 v3.2.4
- 共享信息页输入框与列表容器 ID 冲突（`si-content` → `si-body`）

---

## [3.2.3] - 2026-10-04

### Performance
- WAF 合并正则 + ASCII 触发字节预筛：纯中文正文 strict 扫描 474µs → 0.99µs（-99.8%）
- PII 脱敏四模式单遍化：97µs → 81µs（-15%）
- 响应缓存 16 分片锁：并发 get/put 206ns → 186ns（-10% @ 2 核）

---

## [3.2.2] - 2026-10-04

### Added
- 共享记忆：三层命名空间（user/tenant/global），就近覆盖解析链
- 共享信息：结构化知识条目（fact/preference/note/link），加权检索
- 上下文拓展 MCP：`tars_context_build` 确定性上下文包
- OAuth / OIDC 接入：Authorization Code + PKCE（S256），手写标准库 JWT 验签
- 守门人：动作级防线，内置规则 + 自定义收紧-only，两阶段确认
- 审计升级 v2：hash-chain（SHA256），`/api/admin/audit/verify` 全链重算

### Performance
- 日志常开句柄管线：单行落盘 4004ns → 832ns（-79%）
- 连接池覆盖补全：doctor / web fetch 接入共享 Transport
- tier1 正则包级预编译

---

## [3.2.1] - 2026-10-04

### Added
- 桌面客户端（Tauri 2）：原生窗口零浏览器依赖，Sidecar 外嵌 Go 网关
- `--no-browser` 启动标记，`TSG_APP_DIR` 环境变量覆盖数据目录
- 三平台安装包：Windows NSIS / macOS universal dmg / Linux deb + AppImage

---

## [3.2.0] - 2026-10-04

### Added
- provider-registry：24 云端 + 8 本地运行时内置注册
- 共享连接池：复用率 98.5%（800 并发出站）
- 熔断器：closed/open/half-open 三态，连续 5 次失败熔断 30s
- 两级缓存：协议适配缓存 + 租户隔离响应缓存
- 协议适配器：openai-compat / anthropic / gemini / ollama 原生

### Performance
- 出站顺序 P99 177µs → 107µs（-40%）
- 并发 16×50 P99 2536µs → 1855µs（-27%）

---

## [3.0.5] - 2026-09-29

### Added
- Prometheus `/metrics`：15 指标族（QPS/延迟/WAF/路由/资源/模块/配额/uptime）
- 分布式 trace_id 全链路：16-hex 随机，响应头回显，出站转发
- `tsg doctor` 自诊断 CLI：7 大类 18 项检查，退出码 0/1/2
- Grafana dashboard 模板：23 面板四行布局

---

## [3.0.4] - 2026-09-29

### Security
- 零信任白名单基线：默认密钥显式化、IP 白名单值域校验、文件根绝对路径、变更审计
- 多租户 RBAC：7 角色（admin/user/readonly/team_lead/auditor/global_admin/global_auditor），7×9 端点类矩阵
- 三层日配额：租户/用户/组，级联收紧 cascadeClampTenants
- 审计按组视图：行级强制过滤，跨租户查询记 `AUDIT_CROSS_TENANT_ACCESS`

---

## [3.0.1] - 2026-09-29

### Added
- Tier 1 系统原生命令探测：`tier1.go` + 平台执行器，exec.Command 数组式 argv，3 秒超时
- sidecarHub 外置模块宿主：manifest + SHA-256 钉扎 + 低权限代理 + 生命周期监管

### Security
- Tier 1 七条红线：强制审计、缓存 HMAC 防篡改、白名单精确匹配、熔断降级、权限不足即降级不自动提权

---

## [3.0.0] - 2026-09-28

### Added
- 资源守护器：GOMEMLIMIT 软上限，L0-L3 分级响应状态机
- 语义检测分级分流：静态规则 + 灰区送本地小模型，fail-close
- 三维令牌桶限流 + 本地 IP 信誉评分
- 两阶段智能路由：静态规则 + ε-greedy bandit
- MCP stdio：JSON-RPC 2.0 over stdio，6 个工具

---

## [2.1.0] - 2026-09-28

### Fixed
- Linux/macOS 硬件评估磁盘分恒为 0：平台感知 `exeDrive()`
- GPU 检测单路径阻塞：每平台主探测 + 回退探测 + 超时
- Linux 动态链接 glibc：`CGO_ENABLED=0` 全平台纯静态

### Performance
- 构建精简：`-ldflags "-s -w"` + `-trimpath`，体积下降 29.3%~31.2%

---

## [2.0.0] - 2026-09-27

### Added
- 模块化重构：17 个可选模块进注册表，security-core 强制加载不可关闭
- 防火墙三档策略：passive / dynamic-ban / os-link
- 直连层切换点：`direct.transport: native | grpc-sidecar`
- customTools：自定义 HTTP 转发工具，SSRF 五红线
- 硬件水平检测：四维评分 + S/A/B/C/D 评级 + 模型档位推荐

---

## [1.0.3] - 2026-09-27

### Security
- API Key 明文存储 → 环境变量覆盖 + 脱敏
- 单管理员 → RBAC 多用户（admin/user/readonly）
- 审计日志：结构化 JSONL，`/api/admin/audit-logs` 查询
- WAF PromptInjection 防御 + PII 检测/脱敏

### Fixed
- Linux build tags 缺失：设备/进程平台拆分文件

