# 鸿蒙原生分布式组网能力调研与 TSG 接入设计

> 日期：2026-12-19 · 适用：TSG v5.5.99 基线 + v5.6.0 增量（见 `docs/HARMONYOS_ADVANTAGE_OPTIMIZATION.md`）
> 触发：用户要求调研鸿蒙原生组件中可直接利用的分布式组网/软总线能力，并继续开发接入。

## 0. 结论先行

1. **鸿蒙 App 侧不能直接调用 DSoftBus C 接口（`CreateSessionServer/OpenSession/SendBytes`）**；三方 ArkTS 应用应通过 **Distributed Service Kit** 的 `distributedDeviceManager`（设备发现/可信设备列表）与 `abilityConnectionManager`（API 18+，基于分布式软总线的应用协同会话）使用系统组网能力。
2. **能力定位是“原生加速/控制面”，不是替代 TSG 网关事实源**：跨客户端任务派发、签名能力卡、跨 Android/Windows/Linux/HarmonyOS 的互通仍以 TSG 网关 `/api/collab/client/*` 与 UDP 18891 `TSG-DISCOVER/1` 为准；鸿蒙原生分布式只在同账号/可信组网的鸿蒙设备之间提供设备列表、点对点文本控制通道与未来的状态/文件协同。
3. **安全边界**：`tsgcol_` 客户端令牌、网关配置、私钥绝不进入 `abilityConnectionManager`、分布式 KV 或数据对象；原生会话只传非敏感摘要（节点名、状态、任务 ID、协议版本），且 `SoftBusChannel.sendText` 会主动拒绝包含 `tsgcol_` 的消息。
4. **本轮接入范围（M0/M1）**：
   - 新增 `core/OhosDistributed.ets`：申请 `ohos.permission.DISTRIBUTED_DATASYNC`（user_grant）、读取 `getAvailableDeviceListSync()` 可信设备、能力探测 `canIUse('SystemCapability.DistributedSched.AppCollaboration')`、封装 `SoftBusChannel`（API 18+ `createAbilityConnectionSession → connect → sendMessage → disconnect`，三方应用仅文本）。
   - 概览页新增「鸿蒙分布式组网（软总线）」卡片：用户显式点击后授权并刷新系统可信设备，显示真实 `deviceName/networkId`；空列表时给出组网条件提示，不伪造设备。
   - `module.json5` 增加 `DISTRIBUTED_DATASYNC`（user_grant，附 reason）、`GET_NETWORK_INFO`、`SET_NETWORK_INFO`（`abilityConnectionManager` 所需）。
   - 受无 DevEco/真机限制，以上 ArkTS/API 调用尚未编译与真机验证；`SoftBusChannel` 暂不接入默认任务链路，待真机门禁通过后再启用。

## 1. 鸿蒙原生可用的分布式能力清单（已核对官方文档）

| 能力 / Kit | 关键 API | 版本/权限 | 能力与限制 | TSG 用途与阶段 |
|---|---|---|---|---|
| 分布式设备管理 `distributedDeviceManager`（Distributed Service Kit） | `createDeviceManager(bundleName)`、`startDiscovering`、`bindTarget`、`getAvailableDeviceListSync()`、`on('deviceStateChange' / 'discoverSuccess')` | Phone/Tablet/2in1 API 12+；必须 `ohos.permission.DISTRIBUTED_DATASYNC`（user_grant，需弹窗用户授权） | 发现同局域网/蓝牙周边设备、绑定可信关系、查询在线上线可信设备；发现与事件回调存在窗口期与漏回调风险，需定时刷新兜底 | **已接入 M0**：用户授权后读取可信组网设备列表并展示，作为“附近鸿蒙设备”入口；不代替 TSG UDP 发现与网关签名卡 |
| 应用跨设备连接管理 `abilityConnectionManager`（Distributed Service Kit） | `createAbilityConnectionSession(serviceName, ctx, peerInfo, connectOptions)`、`connect(sessionId)`、`acceptConnect(sessionId, token)`、`sendMessage(sessionId, text)`、`disconnect(sessionId)` | API 18+（Phone/PC/2in1/Tablet 18+）；权限 `INTERNET` + `GET_NETWORK_INFO` + `SET_NETWORK_INFO` + `DISTRIBUTED_DATASYNC`；系统能力 `DistributedSched.AppCollaboration` | 依赖分布式组件管理框架与软总线，连接后按 `sessionId` 点对点通信；**三方应用仅支持文本消息**（字节流/图片/流为系统应用）；双端需同华为账号或同 AppID；双端 Wi-Fi/蓝牙开启并组网；未申请长时任务时锁屏/后台 5 秒以上会被结束协同生命周期 | **已封装 M0，UI 暂未默认启用**：`SoftBusChannel` 可建会话并发送 ≤2048 字符、无令牌的控制文本；正式启用需 `ohos.permission.KEEP_BACKGROUND_RUNNING` + Background Tasks Kit 长时任务（P1）与真机验证 |
| 分布式键值数据库 `@kit.ArkData` `distributedKVStore` | `createKVManager`、`getKVStore`（`SINGLE_VERSION` / `DEVICE_COLLABORATION`）、`put/get/sync`、`on('dataChange')` | `ohos.permission.DISTRIBUTED_DATASYNC`；单条 Key ≤ 896B（设备协同）/1KB（单版本）、Value < 4MB；最多 16 个库、8 个订阅回调；冲突策略不可自定义；安全标签 S1–S4 受设备安全等级 SL1–SL5 约束 | 适合持久化、离线可恢复的多设备元数据；设备协同库按设备维度隔离（仅可写本机数据），单版本库同 Key 后写覆盖 | **P1 候选**：同步非敏感“节点名片/工作流模板/知识库目录索引”；绝不存放令牌或私钥 |
| 分布式数据对象 `distributedDataObject`（ArkData） | `distributedDataObject.create(context, {sessionId, source})`、`setSessionId`、`on('change')` | `DISTRIBUTED_DATASYNC`；单对象 ≤150KB（跨端迁移）/≤500KB（多端协同）；单应用 ≤16 实例、最多 3 设备协同；仅支持修改根属性；1KB 变更约 50ms | 官方当前约束：只用于**跨端迁移**和**通过跨设备 Call 调用实现的多端协同**场景，且同 sessionId | **P2**：在已有跨设备 Call 的实时画布/语音草稿协同中使用；不作为普通后台同步通道 |
| 分布式关系型数据库 / 分布式文件 | `relationalStore` 分布式表同步；跨设备文件访问/分布式文件能力 | `DISTRIBUTED_DATASYNC`；按官方约束 | 适合结构化、大数据量；比 KV 更重 | **P2**：知识库附件/大型工作流跨端同步；首期仍走网关 API |
| 应用接续 `continuationManager`（Ability Kit） | `UIAbility.onContinue()`、`onCreate()/onNewWant()` 恢复 `want.parameters` | 同账号/可信组网；系统能力 `DistributedSched.Continuation` | 把当前编辑态从一台鸿蒙设备无缝切到另一台；只应携带非敏感 UI 状态 | **P1**：画布工作流/KB 编辑进度接续（不携带 token，接续后重新用本地凭证） |
| 跨设备剪贴板 `pasteboard` | 系统剪贴板 `setData/getData`；系统自动实现跨设备剪贴板 | 系统能力 + 用户设置（跨设备剪贴板开关） | 复制任务 ID/文本后可到另一台鸿蒙设备直接粘贴；无需自建通道 | **P1 体验增强**：复制任务 ID/节点摘要已经使用 `pasteboard`，在系统开启跨设备剪贴板时自动受益 |
| 跨设备拖拽（统一拖拽） | ArkUI `draggable(true)`、`onDragStart`、`onDrop` 等 | 平板/2in1 键鼠共享场景 | 两台平板/2in1 间拖拽文件、文本；系统自动完成键鼠穿越与传递 | **P2**：从知识库/任务列表拖拽到另一台鸿蒙 PC 的画布节点 |
| 跨设备互通（Service Collaboration Kit） | `createCollaborationServiceMenuItems`、`CollaborationServiceStateDialog` | PC/2in1 可调用 Phone/Tablet 的相机、扫描、图库；API 23+ 扩展 | 调手机相机/扫码/图库 | **P2**：PC 端用手机扫描网关配对二维码；手机端仅作为能力提供方 |
| 星闪 `NearLink Kit`（`@ohos.nearlink.*`） | `manager.isNearLinkSupported`、`scan`、`advertising`、`ssap`、`dataTransfer`（`createPort/connect/writeData/on('readData')`） | 起始 API 26.0.0（HarmonyOS 7）；权限 `ohos.permission.ACCESS_NEARLINK`；Phone/PC/2in1/Tablet/TV 26+ | 提供发现、配对、SSAP、数据传输；官方明确**数据传输通道不保证链路加密**，需先 `startPairing` 并通过 `getAcbState` 确认 `ENCRYPTED` | **P3 未来传输**：待 compileSdk 26 + 真机验证后做 `NearLinkTransport` 适配器；M0 不静态引入 API 26 模块，避免破坏 API 12 兼容构建 |
| 分布式软总线 C 接口（DSoftBus native） | `CreateSessionServer/OpenSession/SendBytes/SendFile` | 系统/native 层 | 三方 ArkTS 应用不直接开放；由 `abilityConnectionManager` 等系统 Kit 封装 | 不直接依赖，避免越权与系统版本耦合 |

## 2. 接入分层设计

```
┌──────────────────── ArkTS UI（Index.ets）────────────────────┐
│ 「鸿蒙分布式组网（软总线）」卡片：授权 → 刷新可信设备列表         │
└───────────────┬───────────────────────────┬──────────────────┘
                │                           │
                ▼                           ▼
   OhosDistributed.listTrustedPeers()   SoftBusChannel（可选控制面）
   distributedDeviceManager              abilityConnectionManager（API 18+）
   getAvailableDeviceListSync()          createSession → connect → sendMessage（文本≤2048）
                │                           │ 只传非敏感摘要；拒绝 tsgcol_
                ▼                           ▼
      系统可信组网（同华为账号/Wi-Fi/蓝牙）  分布式软总线 p2p 通道
                
┌──────────────────── TSG 数据面（唯一事实源）────────────────────┐
│ UDP 18891 TSG-DISCOVER/1（ArkTS UdpBeacon / Go 核心 scan）      │
│ HTTP /api/collab/client/heartbeat → inbox → claim → result      │
│ 网关签名能力卡 + /api/mesh/trust（系统组网结果≠网关 mesh 信任）   │
└─────────────────────────────────────────────────────────────────┘
```

要点：
- 系统可信设备列表只是“发现辅助”；把某台鸿蒙设备加入 TSG 设备组网仍需在网关管理面或通过 TSG `Card` 验签完成，避免把系统级信任误当网关级信任。
- 后台持续协同需要 Background Tasks Kit 长时任务（`ohos.permission.KEEP_BACKGROUND_RUNNING`）与用户可感知通知；M0 只在页面前台使用。
- 所有原生调用包在 `try/catch` 中，失败以中文原因回显；无权限/无系统能力时明确提示，不返回假数据。

## 3. 本轮实际改动

- `mobile/harmonyos/entry/src/main/ets/core/OhosDistributed.ets`：新增原生分布式适配层（权限申请、可信设备列表、能力探测、`SoftBusChannel`）。
- `mobile/harmonyos/entry/src/main/ets/pages/Index.ets`：概览页加入「鸿蒙分布式组网（软总线）」卡片；设置页补充原生分布式边界说明。
- `mobile/harmonyos/entry/src/main/module.json5`：声明 `DISTRIBUTED_DATASYNC`（带 `reason` 与 `usedScene`）、`GET_NETWORK_INFO`、`SET_NETWORK_INFO`。
- `mobile/harmonyos/entry/src/main/resources/base/element/string.json`：新增 `distributed_permission` 理由文案。

## 4. 待真机/后续门禁（未宣称完成）

1. 在 DevEco / HarmonyOS SDK 环境编译 ArkTS：确认 `@kit.DistributedServiceKit` 的 `abilityConnectionManager` 导出、`Permissions` 类型、`canIUse` 与 `DeviceBasicInfo` 字段签名；有问题时按编译报错收敛到 `getAvailableDeviceListSync` 最小路径。
2. 双端鸿蒙真机（同华为账号、开 Wi-Fi/蓝牙、组网成功）验证：授权弹窗、可信设备列表、`SoftBusChannel.open/sendText` 对端 `acceptConnect`、断连清理。
3. P1：长时任务保活 + 对端 `acceptConnect` 接收回调封装（`on('connect')` 返回 token 后 `acceptConnect`）；分布式 KV 同步非敏感节点名片；应用接续与跨设备拖拽接入画布/KB。
4. P3：HarmonyOS 7 / API 26 设备上评估 NearLink `ssap/dataTransfer`，配对并确认 `ENCRYPTED` 后再作为 TSG 的补充传输。

## 5. 参考链接

- 分布式设备管理开发指南：https://device.harmonyos.com/cn/docs/security/harmonyos-guides/devicemanager-guidelines
- 跨设备连接 UIAbility 开发指南（`abilityConnectionManager` 能力/约束/数据传输仅文本）：https://developer.huawei.com/consumer/cn/doc/harmonyos-guides/abilityconnectmanager-guidelines/
- `@ohos.distributedsched.abilityConnectionManager` API：https://developer.huawei.com/consumer/cn/doc/doccenter-references/api/js-apis-distributed-abilityconnectionmanager
- 键值型数据库跨设备数据同步（约束限制）：https://device.harmonyos.com/cn/docs/apiref/harmonyos-guides/data-sync-of-kv-store
- `@ohos.data.distributedKVStore` API：https://developer.huawei.com/consumer/cn/doc/harmonyOS-references/js-apis-distributedkvstore/
- 分布式数据对象跨设备数据同步（约束限制）：https://developer.huawei.com/consumer/cn/doc/harmonyos-guides/data-sync-of-distributed-data-object-V14
- 基于设备分类和数据分级的访问控制：https://device.harmonyos.com/cn/docs/apiref/harmonyos-guides/access-control-by-device-and-data-level
- 全场景多端协同最佳实践（拖拽/剪贴板/接续/跨设备互通）：https://developer.huawei.com/consumer/cn/doc/best-practices/bpta-hopping
- 跨设备剪贴板：https://developer.huawei.com/consumer/cn/doc/harmonyos-guides/distributed-pasteboard-V5
- 社交通讯全场景协同（onContinue/pasteboard/跨设备互通）：https://developer.huawei.com/consumer/cn/doc/doccenter-advanced-features/bpta-continue?docScope=all
- NearLink Kit 简介：https://developer.huawei.com/consumer/cn/doc/harmonyos-guides/connectivity-kit-intro
- 使用星闪传输数据：https://device.harmonyos.com/cn/docs/apiref/harmonyos-guides/nearlink-start-data-transfer
- `@ohos.nearlink.manager`：https://developer.huawei.com/consumer/cn/doc/doccenter-references/api/js-apis-nearlink-manager?docScope=all
- 跨设备连接 UIAbility 指南（发现窗口/漏回调分析）：https://developer.huawei.com/consumer/cn/blog/topic/03232820660783530

## 6. v5.6.0 实现增量（2026-12-19）

- **软总线收发双向**：新增 `core/SoftBusHub.ets`，`EntryAbility.onCollaborate` 负责创建接收会话、注册 `connect/disconnect/receiveMessage` 监听并调用 `acceptConnect`；发送端复用 `SoftBusChannel`，UI 可对可信设备“建立会话/发送 ≤2048 字符控制文本/断开”。
- **长时任务**：新增 `core/BackgroundKeeper.ets` 与 `KEEP_BACKGROUND_RUNNING` 权限、`backgroundModes: ["dataTransfer"]`；仅在用户手动点击开启时申请，先请求通知授权，停止节点/清除配置/Ability 销毁时释放。
- **应用接续**：`continuable: true` + `onContinue`/`onWindowStageRestore`/`onNewWant`，只迁移页签与任务 ID；接续设备仍使用本机本地凭证。
- **Asset Store**：`core/AssetTokenStore.ets` 保存 `tsgcol_` 令牌，`SecurePrefs` 自动迁移旧 Preferences 明文令牌并清空配置中的 token。
- **分布式 KV**：`core/DistributedCardStore.ets` 只同步白名单节点名片（`nodeId/name/role/skills/protocol/updatedAt/source`），不含令牌、网关地址与任务正文。
- **边界**：仍无 DevEco/真机编译验证；`SoftBusHub` 消息校验拒绝 `tsgcol_` 与私钥片段，日志只记录遮蔽后的摘要。
