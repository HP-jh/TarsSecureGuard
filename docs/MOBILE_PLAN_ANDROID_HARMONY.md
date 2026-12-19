# TarsSecureGuard 移动端（Android / HarmonyOS）调研与优化方案

> 版本：2026-12-19 · 目标基线：TSG v5.5.99（v5.6.0 增量见 `docs/HARMONYOS_ADVANTAGE_OPTIMIZATION.md`）
> 原则：两端各自从 0 编写原生客户端，不共用一套壳；首期只做「可信伴随节点 + 网关控制台」，不把模型推理塞进手机；先嵌入现有设备组网与跨客户端协作面，再逐步开放设备能力。

## 0. 结论先行

1. **Android 选型**：Kotlin + Jetpack Compose（Material 3）+ 协程/Flow + `ViewModel` 单向数据流，单 Activity、分层 `data / domain / ui`。网络先用平台 `HttpURLConnection` + `org.json`（零额外网络依赖，降低供应链面），本地存凭证用 Android Keystore 加密的 `SharedPreferences`/DataStore。`minSdk 26`、`targetSdk 36`、`compileSdk 36`（避开 Android 17/SDK 37 才要求的 `ACCESS_LOCAL_NETWORK` 运行时权限；未来升到 37 时再按官方路径迁移）。
2. **HarmonyOS 选型**：**ArkTS（Stage 模型，API 12+）为主**。华为《鸿蒙编程语言白皮书》明确 ArkTS 面向动态 UI、TS/JS 生态、快速构建；仓颉强在高吞吐、启动时延和强安全，但 5.0 首发支持、6.0 公开试点、7.0 商用、8.0 才称完备开发。手机端 UI 与 DistributedServiceKit/NetworkKit 适配用 ArkTS 风险最低；协议与状态机独立成纯 ArkTS 模块，后续可把计算/设备核心换成仓颉库而不动 UI（白皮书支持 ArkTS + 仓颉混合、互相调用）。
3. **组网定位**：手机/平板是网关信任域内的轻量 **companion node（伴随节点）**，鸿蒙电脑（PC/2in1）则是 **桌面控制台 + 可信节点**（详见 5.5 节）：
   - 通过独立令牌 `tsgcol_*` 调 `/api/collab/client/heartbeat|inbox|claim|result` 接入跨客户端协作；
   - 通过网关 `/api/mesh/discover` / `/api/mesh/card` / `/api/mesh/trust` 查看并加入设备组网；局域网监听 UDP `18891` 的 `TSG-DISCOVER/1` 信标完成网关发现，再以 HTTP 管理面完成信任登记（不伪造网关身份卡，短期不本地生成 Ed25519+ML-DSA 双签卡）。
   - 向网关注册技能名（如 `android.notify`、`android.echo`、`harmony.notify`、`harmony.echo`、`pc.openCanvas` 等）供智能体编排，只上线真正实现的能力，不虚报。鸿蒙电脑不是“放大的手机”，也不是第二个网关：它承担三栏控制台、画布/知识库入口、键鼠与多窗口生产力、局域网节点中继与鸿蒙分布式设备发现（P1），管理面动作仍走网关鉴权，不绕过网关安全姿态。
4. **首期必须有的能力（按价值排序）**：网关配对与状态、设备/技能在线、收件箱与任务领取/回执、流式对话（后续接 `/api/chat` 或可用接口）、离线发件箱与断线重连、Keystore/Asset 安全存储、通知/分享入口、语音听写入口（系统语音→文本，音频不落网关）、局域网发现、前后台生命周期、日志与审计 ID 展示。鸿蒙电脑额外需要：自由窗口（默认非全屏、可缩放/分屏、尺寸记忆）、响应式三栏布局、鼠标悬停/右键菜单、键盘快捷键/焦点遍历、拖拽导入文本与文件、可选后台长时任务与分布式设备发现。
5. **明确不做**：不做手机端模型推理；不绕过网关 WAF/鉴权；不把 API Key 写进日志或构建产物；不要求两端 UI 一致；不在未真机/未编译时宣称通过；不在鸿蒙电脑上复刻一套独立网关/模型库。

## 1. 调研依据（2026-12-19）

| 来源 | 关键事实 | 对本方案的约束 |
|---|---|---|
| 华为《鸿蒙编程语言白皮书》：https://developer.huawei.com/consumer/cn/doc/guidebook/programming-language3-0000002593094802 、https://developer.huawei.com/consumer/cn/doc/guidebook/programming-language2-0000002623694207 | ArkTS 主打易用、生态丰富、适合动态更新 UI/TS 互通/快速构建；仓颉静态类型、高性能、强安全、跨平台、带 Agent DSL/MCP；仓颉 5.0 首发、6.0 公开试点、7.0 商用、8.0 完备；DevEco Studio 已支持纯仓颉及仓颉+ArkTS 混合应用；TaskPool 适合多数并发场景 | HarmonyOS 首期用 ArkTS 做客户端与组网 UI，版本目标 API 12+；预留独立协议/核心模块边界，仓颉作为后续可替换核心 |
| 华为 Distributed Service Kit 开发指南：https://device.harmonyos.com/cn/docs/security/harmonyos-guides/devicemanager-guidelines 、https://device.harmonyos.com/cn/docs/security/harmonyos-guides/abilityconnectmanager-guidelines | `@kit.DistributedServiceKit` 的 `distributedDeviceManager.createDeviceManager/startDiscovering/on('discoverSuccess')` 可发现同局域网/蓝牙设备，发现状态默认持续 2 分钟、最多 99 台；跨设备连接用 `createAbilityConnectionSession` 等 | 原生发现能力可用来发现鸿蒙设备/网关沙箱，但跨平台（Windows 网关）仍需 HTTP + UDP 发现兜底；分布式软总线 API 多为系统能力/需权限，普通应用不能假定等价替代局域网 UDP |
| OpenHarmony 分布式软总线仓库：https://gitee.com/openharmony/communication_dsoftbus | DSoftBus 统一抽象 BLE/Wi-Fi/NAN/星闪等介质，负责发布/发现/链路/加密 | 系统级组网底座存在，但 TSG 网关当前是 Windows/Go 实现，实际协议以 TSG 自有 `TSG-DISCOVER/1` + HTTP 为准 |
| Android 官方架构建议：https://developer.android.com/topic/architecture/recommendations | 推荐分层架构、仓库、UI 层、Jetpack Compose、协程/Flow、ViewModel + 单向数据流 | Android 工程按 `data / domain / ui` 分层；状态用 `StateFlow` 收敛，不把网络调用写在 Composable 里 |
| Android 官方 NSD 文档：https://developer.android.com/develop/connectivity/wifi/use-nsd?hl=zh-cn | `NsdManager` 提供 DNS-SD 服务发现与注册 | Android 发现以 UDP 18891 监听 TSG 信标为主，NSD 作为可选补充（网关侧未广播 `_tsg._tcp` 前不假装可用） |
| Android 本地网络权限：https://developer.android.com/privacy-and-security/local-network-permission?hl=zh-CN | 仅 target SDK 37+ 需要 `ACCESS_LOCAL_NETWORK` 且运行时申请；target ≤36 时由 `INTERNET` 隐式覆盖，且**不要**向低目标版本清单添加该权限 | Android 首版 `targetSdk 36`，仅声明 `INTERNET`；文档写清升至 37 时的改造点 |
| 同类 AI 网关手机端（OpenClaw Android/Claw Command/Portable AI）：https://docs.openclaw.ai/zh-CN/platforms/android 、https://www.codepasture.com/claw-command 、https://www.portableai.cn/ | 手机端普遍是 companion node：配对、令牌安全存储、流式聊天、网关/节点/会话/定时任务查看、语音输入与 TTS、前台服务保活、mDNS 发现、离线队列、连接状态横幅、分享到网关；Android 额外支持通知/短信/相机/位置等设备能力 | 首期功能清单对齐这些刚需，并接入 TSG 已有 `/api/collab/client/*` 与 `/api/mesh/*`，而不是重复造网关 |

## 2. 真实用户需求拆解

| 用户场景 | 手机端真正需要 | 不需要 |
|---|---|---|
| 在手机上看网关是否活着、谁在线 | 保存网关地址与令牌；连接状态/延迟/版本/健康摘要；失败原因可读 | 在手机上保存网关私钥 |
| 让智能体把任务交给手机执行 | 登记客户端与技能；心跳保活；inbox 轮询；claim 原子领取；result 回执与错误原因 | 本地跑大模型 |
| 把手机作为组网节点被发现 | 监听 UDP 18891 `TSG-DISCOVER/1`，展示附近网关/节点；通过管理面或网关接口登记信任 | 自签一张假网关能力卡绕过 `/api/mesh/trust` |
| 在外面也能收任务/看结果 | 前台服务/后台任务保活；网络恢复自动重连；离线队列；通知栏关键事件 | 常驻高耗电高频轮询；无提示常驻麦克风 |
| 快捷输入与记录 | 系统语音转文字后送网关；分享文本/文件到 TSG；通知/剪贴板按需授权 | 把原始音频上传到网关（用户明确要求音频不经过网关） |
| 安全可控 | 令牌仅存系统安全存储；可一键注销并通知网关吊销；不显示完整令牌；日志脱敏 | 明文存 token、把 token 拼到 URL、忽略 TLS 错误 |

## 3. 端到端架构

```
┌────────────────────── Android (Kotlin/Compose) ──────────────────────┐
│ UI: Gateways / Home / Inbox / Chat / Settings                        │
│ State: ViewModel + StateFlow (UDF)                                   │
│ Domain: PairingUseCase, HeartbeatLoop, TaskRunner, Discovery         │
│ Data: ApiClient(HttpURLConnection) · SecureStore(Keystore AES-GCM)   │
│       OutboxStore(SharedPreferences) · UdpDiscovery(18891)           │
└───────────────┬───────────────────────────────┬──────────────────────┘
                │ HTTPS/HTTP + X-TSG-Collab-Token│ UDP 18891 listen(TSC-DISCOVER/1)
┌───────────────▼───────────────────────────────▼──────────────────────┐
│                  TarsSecureGuard Gateway (v5.5.99)                    │
│ /api/health /api/collab/clients /api/collab/client/* /api/collab/tasks│
│ /api/mesh/card /api/mesh/discover /api/mesh/trust /api/mesh/members   │
│ auditLog + WAF + 权限策略 + 模型库 + 画布编排 + 知识库                 │
└───────────────────────────────────────────────────────────────────────┘
┌────────────────────── HarmonyOS (ArkTS Stage, API 12+) ───────────────┐
│ pages/Index.ets + components/ + viewmodel/NodeStore.ets                │
│ entry/src/main/ets/core: TsgHttp / CollabNode / UdpBeacon / SecurePrefs│
│ DistributedServiceKit 可选：发现鸿蒙设备 → 引导用户到 TSG 配对页        │
└───────────────────────────────────────────────────────────────────────┘
```

### 3.1 与现有网关接口的协议映射

| 用途 | 网关接口 | 移动端行为 |
|---|---|---|
| 连接探测 | `GET /api/health`（或现有健康接口） | 首次配对先请求健康与版本；失败展示可操作错误（地址/端口/证书/被 WAF 拦/令牌错） |
| 客户端接入 | `POST /api/collab/client/heartbeat` | 每 15s（前台）/30s（后台）心跳；带 `name`、`skills`、`metadata`；服务端 404 表示协作面未开启 |
| 拉任务 | `GET /api/collab/client/inbox` | 心跳成功后拉取摘要；分页/上限按返回；离线不丢已收到摘要 |
| 领取 | `POST /api/collab/client/claim` `{taskId}` | 只有声明实现的 skill 才领取；未知 skill 不 claim，避免误吞任务 |
| 回执 | `POST /api/collab/client/result` | 回传 `status=completed|failed`、`result`/`error`；失败带短错误信息，不泄露令牌 |
| 组网发现 | UDP 18891 广播 `TSG-DISCOVER/1`；`GET /api/mesh/discover` | 手机只监听与展示，不冒充网关广播；信任由用户在网关管理面确认，或通过已登录管理 API 完成 |
| 管理面（可选） | `GET /api/mesh/discover`、`POST /api/mesh/discover/scan`、`POST /api/mesh/trust` | 仅管理员登录态使用；普通手机 token 不具备管理面权限 |

> 注：`X-TSG-Collab-Token`（`tsgcol_*`）与网关管理登录 token 分离；手机端不应尝试用客户端 token 调管理面。

### 3.2 安全模型

- 凭证：Android 用 Android Keystore AES-GCM 加密后写 SharedPreferences，或直接存 Keystore 别名映射；HarmonyOS 用 `@kit.ArkData` Preferences/Asset Store（若 API 可用优先 Asset Store，否则首期加密偏好 + 设备级安全说明）。
- 传输：默认只允许 `http://127.0.0.1` / 局域网私网地址的 HTTP 与 HTTPS；生产建议 HTTPS；不实现“忽略证书错误”。
- 最小权限：只用 `INTERNET` + `ACCESS_NETWORK_STATE`（Android），不申请短信/位置/通讯录；通知权限按 Android 13+ 运行时请求；后续做设备技能时逐项申请并解释。
- 日志：URL/头/正文脱敏，token 只显示前 6 后 4 或掩码；错误上报不含 token。
- 离线队列：只存任务摘要/结果，不存大文件；恢复网络先重放 `result` 再拉 inbox；幂等键用 `taskId`。
- 吊销：设置页「退出并吊销」调用管理端吊销说明或本地清除后停止心跳；服务端返回 401 立即停循环并提示重新配对。

## 4. Android 实施方案

### 4.1 工程结构（从 0 新建，独立仓库目录 `mobile/android`）

```
mobile/android/
  settings.gradle.kts / build.gradle.kts / gradle.properties
  app/build.gradle.kts
  app/src/main/AndroidManifest.xml
  app/src/main/java/io/tarssecureguard/companion/
    MainActivity.kt
    ui/theme/Theme.kt
    ui/AppScreen.kt / HomeScreen.kt / InboxScreen.kt / SettingsScreen.kt
    ui/AppViewModel.kt
    data/GatewayConfig.kt / SecureStore.kt / TsgApi.kt / Outbox.kt
    node/CollabNode.kt / UdpBeacon.kt / HeartbeatService.kt
  app/src/test/java/.../ProtocolTest.kt
```

### 4.2 必须实现（P0，本轮交付源码）

1. 单 Activity + Compose 五屏：配对/连接、概览、收件箱、任务详情、设置（技能开关、轮询间隔、退出）。
2. `TsgApi`：标准库 HTTP 封装，支持 `X-TSG-Collab-Token`、超时、JSON 解析、错误分类；协议编解码函数可单测。
3. `SecureStore`：Keystore AES-GCM 包装；测试环境下用接口注入内存实现。
4. `CollabNode`：前台服务/协程循环完成 heartbeat → inbox → claim → 执行本地技能（首期 `android.echo`、`android.notify`）→ result；指数退避重连；严格校验 401/404/网络错误分支。
5. `UdpBeacon`：绑定 UDP 18891，解析 `TSG-DISCOVER/1` 文本/JSON 信标，过滤自己与非法包，展示附近网关地址；失败不崩溃，提示手动输入 IP。
6. 离线状态与手动重试；`android.permission.POST_NOTIFICATIONS` 运行时请求。
7. 单元测试：协议解析、令牌头注入、错误映射、状态机（JVM 可跑，无需真机）。

### 4.3 后续阶段（P1/P2）

- P1：流式对话（按网关实际支持的 SSE/WS 接口）、文件分享到网关、通知监听（显式开关+权限说明）、系统语音识别入口、NSD 补充发现、前台服务通知保活优化、二维码配对。
- P2：真正生成 Ed25519 设备卡并接入 `TSG-DISCOVER/1` 广播（需要确认 Android JCA Ed25519 可用性或引入最小密码库）、后量子双签、设备技能市场、Wear OS/小组件。

### 4.4 验收标准

- `./gradlew testDebugUnitTest` 通过（若本机/云端有 Android SDK/JDK）；无 SDK 时至少通过 Kotlin 语法审阅 + 协议单测（若可装工具链则补跑）。
- APK 安装后能：填网关地址+token→心跳成功→inbox 展示→领取 echo 任务→回执 completed；杀进程重开能恢复配置；错误 token 显示 401 提示且不无限重试；UDP 18891 收到网关信标时列表出现网关。
- 内存：常驻前台服务无高频轮询泄漏；首页 Compose 无后台 rAF 类循环；1 小时心跳日志可审计。

## 5. HarmonyOS 实施方案

### 5.1 语言决策（回应「仓颉或更适配语言」）

**主工程选择 ArkTS（Stage 模型，兼容 API 12+，按 HarmonyOS 7/API 26 工具链适配）**，理由：
- 手机端主体是 UI + HTTP + 生命周期 + 系统权限 + 局域网/分布式服务，ArkTS 的 ArkUI、NetworkKit、DistributedServiceKit 文档与样例最完整，华为官方建议动态 UI/快速构建优先 ArkTS。
- 仓颉强在高吞吐数据处理、启动时延敏感与强安全核心；它已进入商用路径，但本机没有 DevEco/仓颉插件环境，直接写纯仓颉 UI 无法在本轮给出可信的编译/真机验证，违背“稳定正确优先”。
- 保留仓颉落点：将 `CollabNode` 的协议纯逻辑拆为不依赖 UI 的 `core/`，未来可用仓颉静态库/dynamic library 替换协议/调度核心，ArkTS UI 不变（官方支持仓颉与 ArkTS 混合及互操作）。

### 5.2 工程结构（`mobile/harmonyos`）

```
mobile/harmonyos/
  AppScope/app.json5
  entry/src/main/module.json5                # deviceTypes: phone/tablet/2in1；自由窗口配置
  entry/src/main/ets/entryability/EntryAbility.ets
  entry/src/main/ets/pages/Index.ets         # 响应式：窄屏 Tabs / 宽屏三栏桌面控制台
  entry/src/main/ets/components/…            # 概览/任务/设置/右侧节点栏（按宽度组合）
  entry/src/main/ets/core/TsgProtocol.ets    # 纯协议类型/格式化/错误映射（可单测）
  entry/src/main/ets/core/TsgHttp.ets        # @kit.NetworkKit http 封装
  entry/src/main/ets/core/SecurePrefs.ets    # @kit.ArkData preferences + 掩码
  entry/src/main/ets/core/CollabNode.ets     # 心跳/收件箱/claim/result 状态机
  entry/src/main/ets/core/BeaconListener.ets # UDP/TCP socket 监听 18891
  entry/src/main/resources/base/...          # string/color/icon
  oh-package.json5 / build-profile.json5
```

### 5.3 首期功能

1. 单 Ability + 自适应页面：窄屏 Tabs（概览 / 任务 / 设置），宽屏（鸿蒙电脑）左导航轨 + 三栏控制台；概览（URL/健康/客户端 ID/在线状态/角色）、任务（inbox + 详情 + 回执状态）、设置（技能开关、轮询间隔、清除凭证）；窗口缩放、键鼠快捷键与右键菜单见 5.5 节。
2. HTTP 客户端基于 `@kit.NetworkKit`；明确权限 `ohos.permission.INTERNET`；`module.json5` 只声明最小权限。
3. `CollabNode` 状态机与 Android 同协议：heartbeat 15s、inbox、claim、本地技能 `harmony.echo` / `harmony.notify`（若通知权限可用）、result，退避与错误映射一致。
4. `BeaconListener` 用 `@kit.NetworkKit` socket 或系统 UDP 能力监听 18891（若 API 限制导致本轮无法验证，降级为手动填写网关地址并在代码中标注 TODO，不虚报发现可用）。
5. DistributedServiceKit 作为 P1：调用 `distributedDeviceManager.createDeviceManager/startDiscovering` 发现附近鸿蒙设备，用于引导页提示；不替代 TSG HTTP 协议。
6. 单元测试：若 DevEco 工具链可用，用 `@ohos/hypium` 覆盖协议/错误映射；无工具链则提供纯函数测试清单与手工验收步骤。

### 5.4 验收标准

- 有 DevEco Studio + API 12 SDK 时：`hvigorw assembleHap` 通过；真机/模拟器能配对、心跳、领取 echo 任务并回执；退到后台再回来状态恢复；错误 token 不无限重试。
- 无工具链时：源码结构与官方 Stage 工程规范一致，所有网络调用集中封装，绝不宣称已编译通过；后续可在任意 DevEco 环境一键构建。

### 5.5 鸿蒙电脑（HarmonyOS PC / 2in1）专项：它真正需要什么

> 用户提醒：鸿蒙不只有手机，还有电脑。调研后修正：**HarmonyOS 工程不能按“放大的手机”设计**，而要把手机与鸿蒙电脑当成两种真实形态，共用 ArkTS/ArkUI 代码但采用不同布局、窗口、交互与后台策略。华为电脑应用开发文档（2026-12-18 更新）明确：鸿蒙电脑应用与手机同属 ArkTS + ArkUI 工程，但必须显式适配 `2in1`、自由窗口、大屏响应式布局与键鼠交互；仅声明手机/平板的应用在电脑上会以“兼容运行”固定窗口展示（高度 2/3，不可最大化），体验和效率都受限。

#### 5.5.1 调研事实（2026-12-19）

| 事实 | 依据 | 对 TSG 设计的约束 |
|---|---|---|
| 鸿蒙电脑（PC/2in1）窗口默认是**自由窗口**：有标题栏/三键，可拖动、缩放、分屏、层叠；也可沉浸式标题栏、窗口尺寸记忆、配置最小/最大尺寸 | 华为《电脑应用开发》最佳实践、自由窗口适配、窗口模式最佳实践：https://developer.huawei.com/consumer/cn/doc/best-practices/bpta-pc-guide 、https://developer.huawei.com/consumer/cn/doc/best-practices/bpta-multi-window-practice 、https://device.harmonyos.com/cn/docs/apiref/harmonyos-guides/application-adaptation-freeform-window | 默认以自由窗口启动而非全屏；配置 `minWindowWidth/minWindowHeight` 防止缩到不可用；窄窗/宽窗都要可用；不要写死全屏像素布局；标题栏/三键区留安全边距或有避让 |
| 声明 `2in1` 是上电脑的最小配置；大屏需用响应式布局（`GridRow/GridCol` + sm/md/lg 断点）与窗口尺寸变化监听，不能把手机单列列表直接拉宽 | 华为开发者问答《怎么开发鸿蒙电脑应用?》https://developer.huawei.com/consumer/cn/forum/topic/0203231163976830804 ；《HarmonyOS开发中的2in1设备》https://developer.huawei.com/consumer/cn/blog/topic/03195237326931096 | `deviceTypes` 至少 `["phone","tablet","2in1"]`；宽屏三栏（导航轨 + 主内容 + 状态/详情侧栏），中屏两栏，窄窗单列 + 底部页签；`onAreaChange`/窗口尺寸回调驱动布局切换 |
| 键鼠是 PC/2in1 的必备输入：鼠标左键可复用 `onClick`，悬停用 `onHover`，右键/长按菜单用 `bindContextMenu`，键盘焦点/快捷键用 `onKeyEvent`/页面快捷键；触控板滚动与滚轮轴事件需正常 | 华为《支持鼠标输入事件》《按键事件》《菜单控制(Menu)》：https://developer.huawei.com/consumer/cn/doc/harmonyos-guides/arkts-interaction-development-guide-mouse/ 、https://developer.huawei.com/consumer/cn/doc/HarmonyOS-Guides/arkts-interaction-development-guide-keyboard/ 、https://device.harmonyos.com/cn/docs/apiref/harmonyos-guides/arkts-popup-and-menu-components-menu | 所有主要操作同时支持触控与键鼠；增加 Ctrl/Alt 快捷键（刷新心跳、聚焦任务、打开设置等，避免与系统冲突）；列表/日志/任务项提供右键菜单（复制 taskId、复制结果、重新同步）；可见焦点态与 hover 态；不依赖 hover 才能完成关键操作（触屏也要可用） |
| 鸿蒙电脑是生产力设备：多窗口、外接显示器、键鼠、折叠大屏（如 MateBook Fold S，出厂 HarmonyOS 7，支持合盖后台任务持续运行）、专业应用与系统级 AI/分布式协同 | 华为官网《华为鸿蒙电脑像大手机、大平板》https://consumer.huawei.com/cn/support/content/zh-cn16049351/ ；新华网 MateBook Fold S 发布（2026-11）http://www.news.cn/tech/20261124/860946beaaaa4b15acbc7d51b39a905e/c.html ；华为版本概览（HarmonyOS 7 / API 26.0.1，2026-12-17）https://developer.huawei.com/consumer/cn/doc/harmonyos-releases/overview-2601 | 电脑端定位为“桌面控制台 + 节点”：三栏看板、任务/日志同屏、支持拖拽粘贴 JSON、复制审计 ID、分屏常驻；不要在电脑端做无意义的高频动效或本地模型推理；折叠屏/窗口形态变化时保持表单与滚动位置连续 |
| 后台运行受规范约束：退后台需申请合适任务（长时任务用于设备连接等用户可感知场景；否则进程可能被挂起），不能假设永远常驻 | 华为 Background Tasks Kit 概览/长时任务：https://developer.huawei.com/consumer/cn/doc/harmonyos-guides/background-task-overview 、https://developer.huawei.com/consumer/cn/doc/HarmonyOS-Guides/continuous-task | 前台 15s 心跳；后台默认降频/依靠网关注入队列，不偷跑；提供显式“后台保持节点在线（设备连接长时任务）”开关，需 `ohos.permission.KEEP_BACKGROUND_RUNNING` 与通知说明，系统不允许时明确降级为前台重连；合盖不断网不作为所有机型承诺 |
| 鸿蒙分布式能力可做设备发现/接续/跨设备拖拽，但依赖系统软总线与同账号/信任环境，API 不是普通局域网 UDP 的等价替代 | DistributedServiceKit 设备管理指南：https://device.harmonyos.com/cn/docs/security/harmonyos-guides/devicemanager-guidelines ；应用接续概述：https://developer.huawei.com/consumer/cn/doc/harmonyos-guides/app-continuation-overview-V5 | PC 端仍以 TSG HTTP + UDP 18891 `TSG-DISCOVER/1` 为主协议；DistributedServiceKit 作为 P1 可选增强（发现附近可信鸿蒙设备/接续提示），两者不互相冒充；跨设备拖拽文本/JSON 到任务框作为 P1 |
| 开发工具：DevEco Studio 26.0.1 Release（Win/macOS，2026-11-30）；DevEco Studio 鸿蒙电脑版 Beta2（26.0.1.223，2026-12-17）；PC 模拟器为 x86 形态 | 华为版本概览 https://developer.huawei.com/consumer/cn/doc/harmonyos-releases/overview-2601 | 工程按 API 12+ 兼容、HarmonyOS Stage 模型组织；有工具链时用手机/PC 两种模拟器或真机验证；本机/当前云端无 DevEco/ohpm/hvigor 时必须如实标注“未编译” |

#### 5.5.2 鸿蒙电脑端真正需要的功能（按优先级）

| 优先级 | 能力 | 说明 | 本轮 M0 是否落地 |
|---|---|---|---|
| P0 | 自由窗口与自适应布局 | `2in1` 声明；默认自由窗口；宽窗三栏/窄窗单列；最小窗口尺寸限制；窗口缩放不截断按钮/不丢表单 | 布局与配置落地（`onAreaChange` 宽度断点 + module.json5 窗口配置） |
| P0 | 桌面控制台视图 | 概览（状态/网关/技能/待处理数）、任务列表与结果详情同屏、运行日志；窄屏自动折叠为页签 | 落地：宽屏左导航轨 + 内容区 + 右侧状态栏；窄屏底部页签 |
| P0 | 键鼠交互 | 鼠标悬停/点击；右键菜单复制 taskId/结果/刷新；快捷键（如 Ctrl+R 同步、Ctrl+1/2/3 切页）；清晰焦点 | 落地：`onHover` 状态、`bindContextMenu` 用于任务项、`onKeyEvent` 处理快捷键；触屏仍可完成同样操作 |
| P0 | 伴随节点协议闭环 | heartbeat → inbox → claim → result；`harmony.echo` 回显、`harmony.notify` 系统通知；离线 result 暂存重试；401/404 明确提示 | 落地（与手机共用 `core/` 协议状态机，但 UI/生命周期各自代码） |
| P0 | 安全存储与最小权限 | 凭证不显示全量；Preferences 加密/掩码；最小权限 `INTERNET`、通知/长时任务按需；不绕过网关管理鉴权 | 落地安全存储与掩码；权限只声明实际使用项 |
| P1 | 多窗口/多实例 | 子窗或独立窗口查看任务详情/日志；外接显示器分屏；窗口位置尺寸记忆（`setWindowRectAutoSave` 等按 API 版本做能力检测） | 不伪装完成，列为 P1 |
| P1 | 桌面输入效率 | 拖拽文本/JSON/文件到任务/知识库；系统文件选择器；剪贴板复制结果；命令面板 | 列为 P1 |
| P1 | 鸿蒙分布式增强 | DistributedServiceKit 发现附近可信鸿蒙设备并引导在网关信任；应用接续（`continuable`）；跨设备拖拽 | 列为 P1，接口未验证前不写入技能声明 |
| P1 | 后台保活 | 用户显式开启“设备连接”类长时任务并显示通知；后台降频；异常退避与恢复 | 列为 P1；M0 仅前台心跳/手动同步，避免虚假保活 |
| P2 | 折叠电脑/姿态 | 折叠态/展开态切换时布局与编辑状态连续；折痕区域避让；合盖后台任务按机型验证 | 列为 P2/P1 设备验证项 |
| 明确不做 | 第二个网关/本地模型推理/绕过 WAF/伪造设备签名卡 | 电脑端只是控制台与可信节点；管理操作仍走网关登录与安全策略 | — |

#### 5.5.3 工程实现约定（`mobile/harmonyos`）

- 单工程 `entry` 模块，`deviceTypes: ["phone","tablet","2in1"]`，`supportWindowMode: ["fullscreen","split","floating"]`，静态配置最小窗口宽高与启动窗口大小；角色由 `deviceInfo.deviceType === '2in1'` 判定并在 UI 标示“鸿蒙电脑控制台”/“鸿蒙手机伴随节点”。
- UI 采用状态驱动响应式：根容器 `onAreaChange` 读取宽度，`>= 840vp` 三栏（左侧导航轨 + 内容 + 右侧节点/技能栏），`600–839vp` 两栏，`< 600vp` 单列 + 底部 Tabs；任意宽度下“保存并连接/立即同步/停止节点”可触达。
- 键鼠：`onHover` 提供 hover 视觉；`bindContextMenu` 提供右键菜单；`onKeyEvent` 绑定在可获焦的根容器上，处理 `Ctrl+R`（同步）、`Ctrl+1/2/3`（切页，窄屏）/焦点切换；避免覆盖输入框内的文字编辑按键；Tab 顺序符合视觉顺序。
- 后台：M0 不做后台长时任务，不宣称“合盖保活”；P1 接入 Background Tasks Kit 长时任务时，必须显式用户开关 + 通知 + 失败降级说明。
- 分布式：M0 只用 UDP 18891 监听 `TSG-DISCOVER/1`（与网关实际协议一致）并展示附近节点；DistributedServiceKit/应用接续/跨设备拖拽作为 P1，在真机验证前不出现在技能声明里。
- 编译验证：鸿蒙电脑版 DevEco Studio 仍处 Beta；本轮没有 DevEco/ohpm/hvigor 工具链，因此仓库提供完整可导入的 Stage 工程源码与协议文档，但**不宣称已编译通过或真机通过**；有工具链后验收项为 `hvigorw assembleHap`、手机模拟器/PC（x86）模拟器或真机完成配对→心跳→领取 echo→回执，以及窗口缩放/快捷键/右键菜单冒烟。

## 6. 与「以后每次单独写两端代码」的工程约定

- 目录 `mobile/android` 与 `mobile/harmonyos` 各自有独立构建、测试、版本号、发布说明；不得用 WebView/Flutter/RN 共用 UI 壳。
- 共享的只有**文字版协议文档**（本文件 + 网关路由文档）；类型与代码各自独立实现，避免跨端组件耦合。
- 网关端新增/变更接口时，必须同时更新 `docs/API_ROUTES.md` 与本文件的协议映射表，并给两端测试用例加一条。
- 每个版本发布前分别跑各自构建/测试；任何一端未验证，在变更记录里如实标明「未编译/未真机」。

## 7. 分阶段路线图

| 阶段 | 交付 | 退出条件 |
|---|---|---|
| M0（本轮） | 调研报告 + Android 原生工程 + HarmonyOS 原生工程 + 可单测的协议/状态机/安全存储代码 | 工程结构完整；协议与错误映射单测通过；本机可构建项全部构建通过，不能构建的写明原因 |
| M1 | 两端流式对话、通知/分享入口、语音听写入口、离线队列可视化 | 网关接口契约验证通过；真机/模拟器冒烟记录 |
| M2 | UDP 18891 双向/设备卡签名、分布式软总线发现、仓颉协议核心试验 | 真机发现网关成功；签名卡可被 `/api/mesh/trust` 验证（不绕过） |
| M3 | 设备技能（相机/位置/通知/短信等按需）、二维码配对、远程接入 | 权限最小化审查通过；安全与隐私说明更新 |

## 8. 风险与诚实边界

- 本机目前没有验证过 Android SDK/Gradle 与 DevEco/仓颉工具链；本轮交付不能伪称已编译或真机通过。将先检查环境，能装的用云端/本机已有工具链验证，不能的逐项标注。
- 网关默认 WAF 会拦默认 UA 或缺少 `X-API-Key` 的请求；移动端请求必须带明确 `X-API-Key`（若网关启用）与浏览器式/应用 UA，并在协议文档中注明。
- 网关 `/api/collab/*` 默认关闭（`state/collab-policy.json` 不存在或 `enabled=false` 返回 404）；移动端必须把 404 翻译为「网关未开启协作面」，不能死循环重试。
- `TSG-DISCOVER/1` 信标含签名能力卡（可能约 8KB）且启用后量子时带 ML-DSA 证明；手机首期只监听解析展示，不参与签名广播，避免不完整实现污染组网信任。

## 9. 参考链接

- 华为《鸿蒙编程语言演进策略》：https://developer.huawei.com/consumer/cn/doc/guidebook/programming-language3-0000002593094802
- 华为《鸿蒙编程语言适用场景》：https://developer.huawei.com/consumer/cn/doc/guidebook/programming-language2-0000002623694207
- 华为《电脑应用开发》最佳实践（2026-12-18）：https://developer.huawei.com/consumer/cn/doc/best-practices/bpta-pc-guide
- 华为《窗口模式》最佳实践：https://developer.huawei.com/consumer/cn/doc/best-practices/bpta-multi-window-practice
- 华为《应用适配自由窗口》：https://device.harmonyos.com/cn/docs/apiref/harmonyos-guides/application-adaptation-freeform-window
- 华为开发者问答《怎么开发鸿蒙电脑应用?》：https://developer.huawei.com/consumer/cn/forum/topic/0203231163976830804
- 华为《HarmonyOS开发中的2in1设备》：https://developer.huawei.com/consumer/cn/blog/topic/03195237326931096
- 华为《支持鼠标输入事件》：https://developer.huawei.com/consumer/cn/doc/harmonyos-guides/arkts-interaction-development-guide-mouse/
- 华为《键盘事件/按键事件》：https://developer.huawei.com/consumer/cn/doc/HarmonyOS-Guides/arkts-interaction-development-guide-keyboard/
- 华为《菜单控制(Menu)》：https://device.harmonyos.com/cn/docs/apiref/harmonyos-guides/arkts-popup-and-menu-components-menu
- 华为 Background Tasks Kit：https://developer.huawei.com/consumer/cn/doc/harmonyos-guides/background-task-overview
- 华为《长时任务(ArkTS)》：https://developer.huawei.com/consumer/cn/doc/HarmonyOS-Guides/continuous-task
- 华为《应用接续概述》：https://developer.huawei.com/consumer/cn/doc/harmonyos-guides/app-continuation-overview-V5
- 华为版本概览（HarmonyOS 7 / API 26.0.1，2026-12-17）：https://developer.huawei.com/consumer/cn/doc/harmonyos-releases/overview-2601
- 华为官网《华为鸿蒙电脑像大手机、大平板》：https://consumer.huawei.com/cn/support/content/zh-cn16049351/
- 新华网《华为小折电脑正式发布》（2026-11-24）：http://www.news.cn/tech/20261124/860946beaaaa4b15acbc7d51b39a905e/c.html
- HarmonyOS 分布式设备管理开发指南：https://device.harmonyos.com/cn/docs/security/harmonyos-guides/devicemanager-guidelines
- HarmonyOS 跨设备连接 UIAbility 开发指南：https://device.harmonyos.com/cn/docs/security/harmonyos-guides/abilityconnectmanager-guidelines
- OpenHarmony 分布式软总线：https://gitee.com/openharmony/communication_dsoftbus
- Android 架构建议：https://developer.android.com/topic/architecture/recommendations
- Android NSD：https://developer.android.com/develop/connectivity/wifi/use-nsd?hl=zh-cn
- Android 本地网络权限：https://developer.android.com/privacy-and-security/local-network-permission?hl=zh-CN
- OpenClaw Android：https://docs.openclaw.ai/zh-CN/platforms/android
- Claw Command：https://www.codepasture.com/claw-command
- Portable AI：https://www.portableai.cn/