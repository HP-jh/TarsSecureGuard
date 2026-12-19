# 鸿蒙优势深化优化记录（v5.6.0）

> 日期：2026-12-19 · 基线：TSG v5.5.99 → 目标：v5.6.0
> 触发：用户要求「利用鸿蒙的优势，进一步提升优化」。
> 边界：本轮仍无 DevEco/hvigor/真机，所有 ArkTS/C++ 代码为源码级交付并做了静态校验；Go 核心在云端完成测试、vet 与 OpenHarmony AArch64 交叉编译。

## 0. 结论先行

1. **先修掉两个真实的 Go 核心协议 bug**：v5.5.99 的 `tsg-ohos-core` 心跳把 `metadata` 发成 JSON 对象，而网关按字符串解码会直接返回 400；回执状态发的是 `succeeded`，而网关只接受 `completed`/`failed`。v5.6.0 均已修复，并用“严格模拟网关”的契约测试锁死。
2. **用鸿蒙的优势补足三块原生能力**：
   - 分布式软总线：从“只能列设备、发文本”升级为**收发双向**（`EntryAbility.onCollaborate` → `acceptConnect` → `connect/disconnect/receiveMessage` 统一进入 `SoftBusHub`），并把关闭/失败路径的 `destroyAbilityConnectionSession` 清理补齐。
   - 后台长时任务：用户手动开启后申请 `dataTransfer` 连续任务，切后台/锁屏期间保持心跳与协同控制面；停止节点或 Ability 销毁时自动释放。
   - 系统级安全与数据：客户端令牌优先存入 **Asset Store Kit**，旧 Preferences 明文令牌自动迁移并清空；**distributedKVStore** 只同步白名单“节点名片”（不含令牌、网关地址、任务正文）。
3. **应用接续补齐**：`continuable: true` + `onContinue` + `onWindowStageRestore`/`onNewWant`，只迁移当前页签与选中任务 ID，不携带令牌或配置。
4. **Go 核心增强且保持可替换边界**：新增常驻 `run` 子命令（连接复用、1s→30s 带 ±20% 抖动指数退避、401/404 立即停止）；N-API 桥新增 `runAsync`（工作线程 + Promise）并修复非线性管道容易出现的写阻塞/死锁；仍不把 Go 核心接入默认链路，G3 真机门禁通过后再替换。
5. **不能宣称的部分**：Android/HarmonyOS 仍未实际编译、无 APK/HAP、无真机验证；`tsg-ohos-core` 的 `.permission` 节仍未注入；Asset Store / 分布式 KV / 长时任务 / 软总线 API 的签名来自官方文档，但需在 DevEco 打包与真机上最终过门禁。

## 1. 本轮改动清单

| 方向 | 文件 | 改动 | 验证 |
|---|---|---|---|
| Go 核心协议修复 | `mobile/ohos-core-go/internal/node/node.go`、`internal/proto/proto.go` | `metadata` 改为字符串 `openharmony-core/<版本> <os>/<arch> openharmony-go`；回执状态统一为 `completed`；`NormalizeResultStatus` 兼容旧离线队列 `succeeded/success/error` 并拒绝未知状态；`TickOutput` 暴露 `statusCode` 供退避判断 | `go vet ./...`、`go test -count=1 ./...` 全过 |
| 常驻循环 | `mobile/ohos-core-go/internal/node/runner.go`、`cmd/tsg-ohos-core/main.go` | 新增 `run` 子命令与 `node.Run`：复用同一个 `http.Client`、成功按配置间隔、失败指数退避（默认 1s–30s±20%）、401/404 停止、支持 `--outbox`/`--max-cycles`/`--interval-ms`，输出 NDJSON 事件 | 新增 `TestRunner*`、`TestBackoffDelay`、`TestRunCommandMaxCycles` |
| 协议契约测试 | `internal/node/node_test.go`、`cmd/.../main_test.go` | 伪网关严格模拟真实网关：`metadata` 非字符串即 400、回执状态仅允许 `completed/failed`；新增旧离线队列状态迁移测试 | 全部通过 |
| 交叉编译 | `mobile/ohos-core-go/build-ohos.sh` | 无改动（沿用先主机 vet/test 再交叉编译）；产物输出到 `/home/user/tsg-toolchains/out/tsg-ohos-core-v5.6.0` | AArch64 静态 ELF，5,767,330 字节，SHA-256 `514d22439134087d04251916637e7ecbfade88d8d73b9cb4ed61458735a5ba1f` |
| N-API 异步化 | `mobile/harmonyos/entry/src/main/cpp/napi_init.cpp` | 新增 `runAsync(args, stdin)` 返回 Promise（`napi_create_async_work` 工作线程执行，complete 回调 resolve/reject）；`RunCore` 改为非阻塞管道 + `poll` 双向读写，避免子进程先输出再读 stdin 时的写满死锁；参数限 32 个/64KB、stdin 1MB、输出 1MB、60s 超时；补充 `SIGPIPE` 忽略 | 用官方 OHOS NAPI 头文件（仅中和 `__availability__` 属性）`g++ -std=c++17 -fsyntax-only -Wall -Wextra` 通过 |
| Go 桥接 | `core/GoCoreBridge.ets` | 新增 `availableAsync()`、`runAsync()`、`versionAsync()` 与统一结果解析；旧 `.so` 无 `runAsync` 时回退同步 `run`；仍为实验性，不接入默认链路 | 静态括号/导入检查通过 |
| 软总线双向化 | `core/SoftBusHub.ets`、`core/OhosDistributed.ets`、`EntryAbility.ets` | 新增 `SoftBusHub`：接收 `EntryAbility.onCollaborate` 拉起的会话、`acceptConnect`、统一监听 `connect/disconnect/receiveMessage`；发送端复用 `SoftBusChannel`；UI 可对可信设备“建立会话/发送控制文本/断开”；消息 ≤2048 字符，拒绝并屏蔽 `tsgcol_` 与私钥片段；断开/失败清理会话与监听 | 静态检查通过；API 对照官方指南 |
| 后台长时任务 | `core/BackgroundKeeper.ets`、`module.json5`、`Index.ets` | 新增 `KEEP_BACKGROUND_RUNNING` 权限、`backgroundModes: ["dataTransfer"]`；用户手动点击“开启后台守护”才申请（先请求通知授权，再 `startBackgroundRunning`）；停止节点/清除配置/Ability 销毁时 `stopBackgroundRunning`；失败带错误码回显 | 静态检查通过；API 对照官方 `continuous-task` 文档 |
| 应用接续 | `EntryAbility.ets`、`module.json5`、`Index.ets` | `continuable: true`；`onContinue` 写入页签与选中任务 ID；新增 `onWindowStageRestore` 与 `onNewWant` 恢复状态；只传 `tsg_tab`/`tsg_task_id`/`tsg_protocol`，不传令牌 | 静态检查通过 |
| Asset Store 令牌 | `core/AssetTokenStore.ets`、`core/SecurePrefs.ets`、`Index.ets` | 令牌优先写入 Asset Store（`ALIAS=tsg_collab_token_v1`、`DEVICE_FIRST_UNLOCKED`）；旧 Preferences 令牌自动迁移并从配置 JSON 中清空；不支持或写入失败回退 Preferences，并在设置页显示真实存储状态 | 静态检查通过；API 对照 `asset.addSync/updateSync/querySync/removeSync` |
| 分布式节点名片 | `core/DistributedCardStore.ets`、`Index.ets` | `distributedKVStore` `SingleKVStore` + `encrypt` + `S1` + `PUSH_PULL`；只允许 `nodeId/name/role/skills/protocol/updatedAt/source` 白名单字段，写入前强制清洗；UI 新增节点名片卡片 | 静态检查通过；API 对照 `distributedKVStore` 文档 |
| UI 与版本 | `Index.ets`、`AppScope/app.json5`、`oh-package.json5`、`TsgHttp.ets`、`CollabNode.ets`、Android 对应版本文件、根 `runtime_globals.go` 与版本测试 | 版本统一至 `5.6.0`（Android/HarmonyOS versionCode `5600`）；新增后台守护、软总线会话、节点名片、令牌存储状态展示 | 根仓库门禁与 `spec-check` 复验（见第 3 节） |

## 2. 设计要点与安全边界

- **软总线不承载事实数据**：任务派发/领取/回执、签名卡信任仍只走网关 `/api/collab/client/*` 与 `/api/mesh/trust`；原生控制面只承载非敏感控制文本（≤2048 字符），不含 `tsgcol_` 令牌、私钥、网关地址或任务正文。
- **长时任务用户可见且可退出**：不在冷启动/后台静默申请；通知栏可见；`stopNode`、`clearNode`、`onDestroy` 均释放；无通知权限时明确提示而不是绕过。
- **令牌分层**：Asset Store 存令牌，Preferences 只存非敏感配置；迁移失败不丢令牌（回退 Preferences 并明示）；`Ability` 日志/界面只显示掩码。
- **分布式 KV 白名单**：读取与写入都经过 `sanitizeCard`/`parseCard`，即使读到恶意 JSON 也丢弃额外字段；不使用 `DEVICE_COLLABORATION`（避免按设备维度隔离后 UI 读不全），统一 `SINGLE_VERSION`。
- **应用接续最小状态**：只迁移页签与任务 ID；接续到新设备后仍使用该设备本地凭证（Asset Store 不跨设备同步），不会把令牌带到其它设备。
- **Go 核心仍不替换默认 ArkTS 核心**：G3 真机门禁（HAP 打包、bin 解压路径、`.permission` 注入、软总线/网关真实联调）通过前，默认链路不变；新增 `runAsync` 和 `run` 只是为后续接入做准备。
- **兼容 API 版本**：软总线 `abilityConnectionManager` 仍为 API 18+ 能力，运行前用 `canIUse('SystemCapability.DistributedSched.AppCollaboration')` 守卫；Asset Store / KV 有 `canIUse` 或系统异常兜底；应用接续字段与后台模式需在 API 12+ 打包配置中生效（DevEco 验证项）。

## 3. 已执行与待执行验证

已执行：
- `mobile/ohos-core-go`：`gofmt -l` 空、`go vet ./...`、`go test -count=1 ./...` 全过（含严格网关契约、常驻循环退避、401/404 停止、上下文取消、旧队列迁移）。
- `build-ohos.sh`：交叉编译成功，产物为 `ELF 64-bit LSB executable, ARM aarch64, statically linked`，5,767,330 字节，SHA-256 `514d22439134087d04251916637e7ecbfade88d8d73b9cb4ed61458735a5ba1f`。
- `napi_init.cpp`：官方 OHOS NAPI 头文件语法检查通过（`-Wall -Wextra` 无警告）。
- HarmonyOS `*.json5` 解析通过；全部 `*.ets` 相对导入可解析、括号配对通过。
- 根仓库 `bash scripts/check.sh --attacks` 与 `spec-check`（结果见提交记录/CHANGELOG v5.6.0；若门禁失败会如实记录并修复）。

待真机/DevEco 门禁：
1. 安装 JDK + Android SDK + Gradle 编译 Android；安装 DevEco Studio/hvigor/ohpm 构建 HarmonyOS HAP 并验证 API 12/18 类型检查。
2. 鸿蒙 PC 上验证 `executableBinaryPaths` 解压路径、`tsg-ohos-core` 启动与 `.permission` 注入；联调 `runAsync` 与 `version`。
3. 双鸿蒙设备验证软总线收发两端（设备 A `connect` 拉起设备 B `onCollaborate` → `acceptConnect` → 双向文本）、后台长时任务通知/锁屏保活、分布式 KV 同步、Asset Store 令牌读写迁移、应用接续。
4. 上述真机通过后才评估是否切换默认 Go 核心；不通过则保留 ArkTS 默认链路并记录失败点。