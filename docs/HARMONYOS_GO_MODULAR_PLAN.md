# TarsSecureGuard 鸿蒙 PC 模块化拼接方案（Go / ArkTS / 仓颉）与开工顺序

> 日期：2026-12-19 · 适用：TSG v5.5.99 基线 + v5.6.0 增量（`docs/HARMONYOS_ADVANTAGE_OPTIMIZATION.md`）· 对应主报告：`docs/MOBILE_PLAN_ANDROID_HARMONY.md`
> 触发：用户提出鸿蒙电脑上优先采用 Go（可编译为 OpenHarmony 可运行工具链），未来适配仓颉的模块再替换，要求模块化拼接、能替换的通用文件直接替换，并先调研 + 给出整体开工顺序，同时离线风险下尽快完成云端备份与工具链留存。

## 0. 结论先行

1. **Go 能用于鸿蒙电脑，但走的是「OpenHarmony SIG 社区 Go 工具链」，不是 Go 官方上游目标。** OpenHarmony SIG 的 `ohos_golang_go` 仓库已发布 `go1.26.7.ohosv1r1`，提供 `linux-amd64` 版工具链（66.8MB），其 `go tool dist list` 明确列出 `openharmony/arm64`。2026-12-19 已在云端实测下载并交叉编译出 `ELF 64-bit LSB executable, ARM aarch64, statically linked` 的纯 Go 探针（3.4MB，CGO_ENABLED=0），**编译链路通过**。
2. **编译通过 ≠ 设备已通过。** 目前没有鸿蒙电脑真机/模拟器，也没有 DevEco/hvigor 环境，不能宣称「已上真机运行」。社区文档显示已有项目（钉钉 DWS Workspace CLI）用同款工具链产出 `openharmony/arm64` 静态包并在 HarmonyOS PC（AArch64、HongMeng Kernel）验证过 CLI 启动；这证明路线可行，但 TSG 仍需在真机走验收门禁。
3. **推荐模块化拼接**：
   - **ArkTS/ArkUI**：保留为 UI、窗口/键鼠/生命周期、权限、通知、Preferences 的外壳层；手机/平板/鸿蒙电脑共用响应式页面，但各自独立维护代码。
   - **Go（核心，可替换部分）**：优先把「协议类型、URL 校验、HTTP 客户端、heartbeat→inbox→claim→result 状态机、UDP 18891 发现」做成纯 Go 标准库模块 `mobile/ohos-core-go`，产出 `tsg-ohos-core` 静态 ELF（`GOOS=openharmony GOARCH=arm64 CGO_ENABLED=0`）。在鸿蒙电脑上通过 HAP 内置 bin（API 24+）或本地安装二进制运行；通过极薄的 N-API C++ `fork/execv` 桥接给 ArkTS。若真机验收通过，ArkTS 的 `TsgProtocol.ets / TsgHttp.ets / CollabNode.ets / BeaconListener.ets` 改为薄桥接封装；若不通过，保留 ArkTS 实现并如实标记 Go 核心为实验性。
   - **仓颉（未来可替换的局部）**：后续把高吞吐/强安全的局部模块（例如能力卡双签验签、知识库索引/压缩、调度算法）拆成独立模块 + C ABI，由 ArkTS 或 Go 调用；不在首期强行用仓颉写 UI，避免无工具链时不可验证。
   - **网关端复用**：Go 核心模块只依赖标准库，接口语义与网关 `/api/collab/client/*`、UDP `TSG-DISCOVER/1` 严格对齐；后续可把与网关共用的纯协议/验签逻辑抽到内部共享 Go 包，但不引入第三方 Go 依赖、不启用 CGO。
4. **验证门禁（先定后做）**：
   - G1 编译门禁：云端 `go tool dist list` 含 `openharmony/arm64`；`GOOS=openharmony GOARCH=arm64 CGO_ENABLED=0 go build` 产出 AArch64 静态 ELF；`go test ./...` 通过。
   - G2 打包门禁：HAP 配置 `executableBinaryPaths`、`extractNativeLibs: true`、`nativeLib.collectAllLibs: true`（API 24+ / PC/2in1）；`libs/arm64-v8a/tsg-ohos-core` 进入 HAP。
   - G3 真机门禁：鸿蒙电脑上 `tsg-ohos-core version` 能启动；对真实网关完成 heartbeat → inbox → claim → result；UDP 18891 能收到信标；ArkTS 桥接可读结果。**G3 全过才替换通用 ArkTS 核心文件**；否则保留 ArkTS 实现并记录失败点，不伪造成功。

## 1. 调研依据（2026-12-19）

| 事实 | 来源 | 对 TSG 的结论 |
|---|---|---|
| OpenHarmony SIG `ohos_golang_go` 发布 `go1.26.7.ohosv1r1`，工具链 `linux-amd64`，支持 `openharmony/arm64` | AtomGit 仓库/发布 API：https://atomgit.com/openharmony-sig/ohos_golang_go/releases/tag/go1.26.7.ohosv1r1 ；资源直链 `https://atomgit.com/openharmony-sig/ohos_golang_go/releases/download/go1.26.7.ohosv1r1/go1.26.7.ohosv1r1.linux-amd64.tar.gz` | 可下载、可保留到云端；纯 Go 交叉编译已实测通过 |
| OHPCD（OpenHarmony PC Developer）目录收录 Go 鸿蒙 PC 适配版、commandline-tools 等运行时/工具；`go` 1.24.5 ohos-aarch64、`commandline-tools` 26.0.0.201 ohos-aarch64（1.01GB） | https://ohpcd.atomgit.com/ 、https://ohpcd.atomgit.com/api/runtimes/catalog | 设备侧运行时与命令行工具链有社区分发渠道；可作为真机上的本地编译/验证备份 |
| 钉钉 DWS 项目用 go1.26.7 OpenHarmony 工具链产出静态 ELF，并在 HarmonyOS PC（AArch64, HongMeng Kernel）验证 CLI 启动、`--help`、鉴权命令 | https://raw.githubusercontent.com/DingTalk-Real-AI/dingtalk-workspace-cli/main/docs/openharmony.md | 纯 Go 静态产物在鸿蒙 PC 可运行有第三方先例；仍需自行真机验收 |
| HarmonyOS 7 PC 侧载开放（设置 > 隐私和安全 > 高级 > 允许来自非应用市场的应用）；本地安装仅支持 PC/2in1，需 module.json5 `deviceTypes: ["2in1"]`、build-profile `installerMode: true` | 华为云社区（2026-12-14）：https://huaweicloud.atomgit.com/articles/2190 ；官方本地安装流程：https://developer.huawei.com/consumer/cn/doc/doccenter-getting-started/local-app-install | 真机安装 HAP 有官方/社区路径；本轮无真机，不执行安装 |
| 从 API 24 起，HAP 支持集成、加载并独立运行 **bin 文件（ELF 可执行程序，仅 PC/2in1）**：`entry/libs/{abi}/EXAMPLE`、`module.json5` 的 `executableBinaryPaths`、`extractNativeLibs: true`、`build-profile.json5` 的 `nativeLib.collectAllLibs: true`，Native 侧 `fork/execv/waitpid` 拉起；bin 可声明 `.permission` 节继承父进程权限（`ohos.permission.INHERIT_PARENT_PERMISSION`） | 华为《应用程序包集成 bin 文件（PC/2in1）》（2026-11-10）：https://device.harmonyos.com/cn/docs/apiref/harmonyos-guides/hap-bin | Go 产物作为 `tsg-ohos-core` 嵌入 HAP 的官方路径成立；需要 C++ N-API 桥与 API 24+ 设备 |
| 鸿蒙 PC 上编译工具可从 OpenHarmony 数字化协作平台日构建获取 ohos-sdk-full；Linux 侧用 `binary-sign-tool sign -selfSign 1` 签名后 `hdc file send` 到鸿蒙电脑；`binary-sign-tool` 也在 OpenHarmony SDK `toolchains/lib` | 华为官网《华为鸿蒙电脑终端中没有编译工具》：https://consumer.huawei.com/cn/support/content/zh-cn16078461/ ；OpenHarmony binary-sign-tool 文档 | 设备侧本地编译/签名可行但有门槛；云端保留工具链可离线后继续 |
| 鸿蒙电脑应用开发需 `2in1`、自由窗口、键鼠、响应式布局；`supportWindowMode`、最小窗口尺寸、`setWindowRectAutoSave`；DistributedServiceKit/应用接续可做鸿蒙生态内协同 | 华为主报告已引用：https://developer.huawei.com/consumer/cn/doc/best-practices/bpta-pc-guide 等 | UI 外壳保留 ArkTS；Go 只负责协议/状态机核心，不接管窗口与 UI |
| 华为《鸿蒙编程语言白皮书 V2.0》把 Go、Rust、Python、Java 列为社区积极支持语言，主要语言仍是 ArkTS / 仓颉 / C/C++ | https://alliance-communityfile-drcn.dbankcdn.com/FileServer/getFile/cmtyPub/011/111/111/0000000000011111111.20261209094133.86975021212917763586164324242251:50001231000000:2800:40968F4BF5CDD610E9264086E15FAD0DCFD09222059A12E5AF69A06B7F8D0C02.pdf?needInitFileName=true | Go 作为核心模块可行但不是官方主推；必须保留可替换边界与验证门禁，避免把项目绑死在社区工具链 |

### 1.1 已完成的云端实测与备份（2026-12-19 10:22–10:25 UTC+8）

- 源码备份已上传云端 `/home/user/tsg-backup/tsg-v5.5.98-src-20261219-1025.zip`（5.5MB），SHA-256 `72478F92E1D6307A8D2D1DEF540795F1C63BF916C308D44466D7D987DAA122AC`，下载后校验 **OK**。
- Go 1.26.7 OpenHarmony 工具链已下载到 `/home/user/tsg-toolchains/ohos-go-1.26.7/ohos_golang_go/`（压缩包 64MB，SHA-256 `72018074c0d706aa5082f699b7071f3ff99f12ec6d4f3b0ba29bbf50e63121c2`）；`go version` = `go version go1.26.7 linux/amd64`；`go tool dist list` 包含 `openharmony/arm64`。
- 交叉编译探针已通过：`GOOS=openharmony GOARCH=arm64 CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -ldflags='-s -w'` → `tsg-ohos-probe` 为 AArch64 静态 ELF（3.4MB）。
- `commandline-tools-26.0.0.201-ohos-aarch64.tar.xz`（1,014,203,360 字节 ≈ 1.01GB，设备侧命令行套件）已下载完成到云端 `/home/user/tsg-toolchains/`；实测 SHA-256 = `676b9cd0e386bd3681c9854493ce658204e391412e07676d06da5a292feda0a5`，与预期一致（校验通过）。
- 钉钉 DWS 的 OpenHarmony 文档已验证可拉取：其发布包使用同款工具链编译为静态自签名 ELF，并说明 OpenHarmony 目标支持 `GOTOOLCHAIN=local -trimpath`。
- 本轮新写的 Go 核心模块、HarmonyOS/Android 源码与文档会在收尾前重新打包上传云端备份（`tsg-v5.5.98-src-20261219-1100.zip`，5,726,333 字节，SHA-256 `E15F916D052F165138C39F8ED6393C730D12BCE6EA366CAABB06249727D6F710`，云端下载校验一致）。

## 2. 模块化拼接架构

```
┌───────────────────────── HarmonyOS App (HAP, ArkTS/ArkUI) ─────────────────────────┐
│ UI (responsive: 手机 Tabs / PC 三栏 + 键鼠 + 自由窗口配置)                         │
│ Lifecycle / Permissions / Preferences (M0)                                         │
│ core/ArkTS 实现 (M0 默认可运行；G3 通过后替换为薄桥接)                              │
│   TsgProtocol.ets · TsgHttp.ets · CollabNode.ets · BeaconListener.ets              │
│            │ (M1+ 当 Go core 通过设备门禁)                                          │
│            ▼                                                                        │
│ native N-API 桥 (C++，fork/execv/waitpid，stdout JSON)  ←── entry/src/main/cpp      │
│            │                                                                        │
│            ▼                                                                        │
│ HAP 内置 bin: entry/libs/arm64-v8a/tsg-ohos-core (Go, openharmony/arm64, 静态 ELF)  │
└────────────┬──────────────────────────────────────────────────────┬────────────────┘
             │ HTTP /api/collab/client/* (X-TSG-Collab-Token)        │ UDP 18891 listen
             ▼                                                      ▼
      TarsSecureGuard Gateway (Go, 零第三方依赖)  ←── mobile/ohos-core-go（仅标准库，可共享协议语义）
```

### 2.1 模块归属与替换策略

| 模块 | 语言 | 位置 | 首期策略 | 未来替换 |
|---|---|---|---|---|
| 协议类型/URL 校验/掩码/技能判定 | ArkTS + Go 双实现，语义一致 | `mobile/harmonyos/.../core/TsgProtocol.ets`、`mobile/ohos-core-go/internal/proto` | ArkTS 先用；Go 版作为候选 | 真机通过后 ArkTS 变薄封装，Go 为唯一实现 |
| HTTP/状态机/离线回执 | 同上 | `TsgHttp.ets / CollabNode.ets`、`mobile/ohos-core-go/internal/node` | 同上；Go CLI 可独立 `tick` 测试 | G3 后替换通用文件 |
| UDP 发现 | 同上 | `BeaconListener.ets`、`mobile/ohos-core-go/internal/discover` | 同上 | G3 后替换 |
| UI/窗口/键鼠/权限/Preferences | ArkTS | `mobile/harmonyos/entry/src/main/ets/pages` | 保留，不替换 | 不替换（平台最适配） |
| 高安全验签/调度/索引（候选） | 仓颉（或 Go/Rust 局部） | 独立模块 + C ABI | 首期不做，仅预留边界 | 有工具链与实测后再接入 |
| 网关通用协议 | Go | 网关仓库 + `mobile/ohos-core-go` 保持字段/路径一致 | 不引入第三方 Go 依赖、不启用 CGO | 可抽共享内部包，但需网关全量门禁 |

### 2.2 鸿蒙 PC 上的运行方式

1. **首选（HAP 内置 bin，官方路径，API 24+）**：`mobile/ohos-core-go` 产出 `tsg-ohos-core` 放入 `entry/libs/arm64-v8a/`；`module.json5` 使用官方对象数组格式 `"executableBinaryPaths": [{"path": "libs/arm64-v8a/tsg-ohos-core"}]`、`"extractNativeLibs": true`；`entry/build-profile.json5` 的 `buildOptionSet` 配置 `nativeLib.collectAllLibs: true`，并添加 `externalNativeOptions` 编译 N-API 桥。官方示例中 HAP 安装后 bin 解压到 `/data/storage/el1/bundle/libs/arm64/EXAMPLE`，因此 `entry/src/main/cpp/napi_init.cpp` 先探测 `/data/storage/el1/bundle/libs/arm64/tsg-ohos-core`，再回退 `/data/storage/el1/bundle/libs/arm64-v8a/tsg-ohos-core`；真机以实际路径校准。bin 权限通过 `.permission` 节或 `ohos.permission.INHERIT_PARENT_PERMISSION` 声明，且不得超出 HAP 权限；本工程提供 `entry/bin/tsg-ohos-core.permission.json`（INTERNET / GET_NETWORK_INFO / SET_NETWORK_INFO），`build-ohos.sh` 在提供 `OBJCOPY` 时自动注入。
2. **备选（终端/HiShell 直接运行）**：从 HAP 解出或随包分发 `tsg-ohos-core`，按官方 `binary-sign-tool sign -inFile ... -outFile ... -selfSign 1` 自签名，在鸿蒙电脑终端运行（HarmonyOS 7 需开启侧载开关）。适合开发调试与独立 CLI，不依赖 N-API。
3. **回退（ArkTS 核心）**：若 G2/G3 任一不通过，HarmonyOS 应用继续使用 ArkTS 的 `TsgProtocol/TsgHttp/CollabNode/BeaconListener`，Go 核心只作为独立 CLI/研究产物，不替换通用文件、不宣称已接入。

### 2.3 鸿蒙 PC 端「真正需要」的 Go 核心能力（本轮范围）

- `tsg-ohos-core version`：打印版本 + BuildInfo（GOOS/GOARCH）。
- `tsg-ohos-core validate-url <url>`：与 ArkTS 一致的 URL 安全规则（公网明文 HTTP 拒绝）。
- `tsg-ohos-core tick`：从 stdin 读 `GatewayConfig` JSON，完成 heartbeat → inbox → claim（仅 `harmony.echo` 等已声明技能）→ result → 输出 `RuntimeState` JSON；不接触 UI 与凭证存储（凭证由 ArkTS 传入 stdin，不落日志）。
- `tsg-ohos-core scan --ms 3000`：监听 UDP 18891 `TSG-DISCOVER/1`，输出 `BeaconInfo[]` JSON。
- 单测覆盖：URL 校验、任务执行、状态机（httptest 本地假网关，不引入第三方依赖）。

## 3. 整体开工顺序（离线优先）

> 目标：先做「离线也能继续、且可验证」的顺序；每一步以可复现产物/校验结果收尾，未过门禁不推进替换。

### G0 离线保护与工具链留存（最先做，已完成大部分）
1. 打包当前工作树 `D:\TSG-Build\src-v5.5.98` → 云端 `/home/user/tsg-backup/`，校验 SHA-256（**已完成**）。
2. 云端下载 OpenHarmony Go 1.26.7 工具链，验证 `go tool dist list` 含 `openharmony/arm64`（**已完成**）。
3. 云端交叉编译 Go 探针，确认 AArch64 静态 ELF（**已完成**）。
4. 云端下载 HarmonyOS 设备侧 commandline-tools 26.0.0.201（1.01GB）并校验（**已完成，SHA-256 校验通过**）；后续按需补 Android JDK/CLI 工具。
5. 离线期间在云端继续：Go 核心模块编译/单测、ArkTS 源码静态检查、全量 Go 门禁（云端工作树合并本轮后）。

### G1 完成 M0 双端源码（手机 + 鸿蒙电脑）
1. Android：补齐 UI/ViewModel/单测（**源码已齐，未编译，无 SDK/JDK**）。
2. HarmonyOS：完成 Stage 工程配置（`deviceTypes: phone/tablet/2in1`、自由窗口、资源/图标）+ 单页面响应式三栏/窄屏 Tabs + 键鼠 hover/右键菜单/快捷键 + 覆盖/窄屏切换；`core/` ArkTS 实现先可用。
3. 静态检查：ArkTS/JSON5 结构审查（无 `any`、无未声明依赖）；文档同步。

### G2 Go 核心模块 `mobile/ohos-core-go`（已通过云端测试与交叉编译）
1. 新建独立 Go module（仅标准库，`go 1.26`）；实现 proto / http / node / discover 命令（**已写入**：`cmd/tsg-ohos-core` + `internal/proto` + `internal/node` + `internal/discover` + 单测 + `build-ohos.sh`）。
2. 云端 `go test ./...` 四个包全部 PASS（`cmd/tsg-ohos-core`、`internal/discover`、`internal/node`、`internal/proto`），覆盖 URL 安全校验、令牌掩码、技能白名单、心跳 401 停机、任务领取/回显/失败、离线回执队列补发、网络错误保持轮询、文件队列往返、UDP 信标监听与去重。
3. 云端交叉编译通过（Go 1.26.7 OpenHarmony 工具链，`GOOS=openharmony GOARCH=arm64 CGO_ENABLED=0 GOTOOLCHAIN=local -trimpath -ldflags='-s -w'`）→ `/home/user/tsg-toolchains/out/tsg-ohos-core`：`ELF 64-bit LSB executable, ARM aarch64, statically linked`，无 `PT_INTERP`；大小 5,767,330 字节，SHA-256 `8dcfce190b9d18d1058cfd73d309926b728c5d6f3906d552c29c38778e18bb22`（`build-ohos.sh` 已修正为先主机 `vet/test` 再切 `GOOS=openharmony`，避免测试二进制架构不符）。
4. N-API 桥 `napi_init.cpp` 用云端 commandline-tools 内真实 OHOS NAPI 头文件通过 `g++ -std=c++17 -fsyntax-only` 语法检查（中和 `__availability__` Clang 属性后）；未链接 OHOS NAPI 库、未生成 `.so`。
5. `.permission` 节注入：云端 x86_64 GNU objcopy 不含 AArch64 目标，未在主机完成注入；真机/构建机流程是在设备侧用 OpenHarmony SDK 的 `llvm-objcopy` 或 `binary-sign-tool sign ... -moduleFile tsg-ohos-core.permission.json` 注入并自签名，再放入 `entry/libs/arm64-v8a/`（`module.json5` 已声明 `executableBinaryPaths`；`extractNativeLibs: true`、`collectAllLibs: true` 已配）。

### G3 HAP bin 桥接与打包（源码已齐，需 API 24+ 与真机/DevEco）
1. 添加 `entry/src/main/cpp/napi_init.cpp` + `CMakeLists.txt` + `entry/libs/arm64-v8a/tsg-ohos-core`（**桥接源码已写入**；产物由云端 `build-ohos.sh` 构建，不手写二进制）+ `entry/src/main/ets/core/GoCoreBridge.ets`（真机门禁前不接入默认路径）。
2. `module.json5` 已增加 `executableBinaryPaths`（对象数组）、`extractNativeLibs: true`；`build-profile` 已配置 `collectAllLibs: true` 与 `externalNativeOptions`。注意 `compatibleSdkVersion` 仍为 5.0.0(12)，`executableBinaryPaths` 自 API 24 起支持且仅 2in1 生效，正式打包 PC 包时需使用 API 24+ compileSdk；手机端不得依赖该 bin。
3. 在带 commandline-tools/DevEco 的环境执行 `hvigorw assembleHap`；无环境则只保留源码与构建脚本，**不宣称已完成**。
4. 真机（HarmonyOS 7 PC）验收：`tsg-ohos-core version`、`tick` 真网关、`scan` UDP、ArkTS 桥接读取；任一步失败即记录卡点并停在 ArkTS 回退路径。

### G4 替换通用文件（仅 G3 全绿后）
1. `TsgProtocol.ets / TsgHttp.ets / CollabNode.ets / BeaconListener.ets` 改为调用 `GoCoreBridge` 的薄封装；保留异常映射/UI 进度。
2. 回归：手机端（非 2in1）仍走 ArkTS 核心（Go bin 仅随 2in1 HAP 打包或按 ABI 分流），避免影响未适配设备。
3. 更新协议文档、验收记录与版本说明。

### G5 网关侧模块化升级与收口
1. 抽取可共享的协议常量/字段校验（若需要），保持零第三方 Go 依赖、CGO off、`go.sum` 0 字节。
2. 跑全量门禁（`gofmt` / `go build ./...` / `go vet ./...` / `go test ./...` / `bash scripts/check.sh --attacks`），同步云端镜像与 GitHub，更新事实表/结构账本/路由文档。
3. 如实写明：已编译项、未编译项（Android/HarmonyOS 真机、HAP）、云端备份与工具链校验结果。

## 4. 风险与边界

- **社区工具链风险**：`ohos_golang_go` 是社区移植（非 Go 官方 port）；新版本 API 变更、ABI/签名策略变化可能导致真机启动失败。必须保持 Go 核心可回退到 ArkTS，把替换门禁放在真机验证之后。
- **API 版本门槛**：HAP 集成 bin 需 API 24+（HarmonyOS 6/7 的 PC 设备）；旧设备只能走 ArkTS 核心或自签名 CLI。
- **签名与权限**：HAP 内置 bin 的 `.permission` 不得超出 HAP；独立 CLI 需 `binary-sign-tool` 自签名，不能假设未签名 ELF 可直接执行。
- **手机形态不打包 bin**：Go bin 走 `arm64-v8a` 目录且仅面向 PC/2in1 的 HAP 配置；手机端保持 ArkTS，避免不同 ABI/API 造成安装失败。
- **时间/离线**：云端备份与 Go 工具链已落盘；commandline-tools 下载中。断网后云端已有 Go 工具链，可继续编译 Go 核心与跑 Go 测试；DevEco GUI 依赖的工具未齐前不做 HAP 构建声明。
- **原生分布式接入**：已按用户追加要求调研并接入 `distributedDeviceManager` 可信组网设备读取与 `abilityConnectionManager` 文本通道封装，详见 `docs/HARMONYOS_DISTRIBUTED_NETWORKING.md`；系统组网结果不替代 TSG 网关签名卡与 mesh 信任，令牌不进入原生会话。
- **不伪造**：本轮没有鸿蒙真机、没有 hvigor/ohpm/javac；HarmonyOS/Android 工程为源码交付，Go 核心仅云端交叉编译与单测验证，N-API 桥仅语法检查，不写「已上真机/已生成可安装 HAP」。

## 5. 参考链接

- OpenHarmony SIG Go：https://atomgit.com/openharmony-sig/ohos_golang_go
- Go 1.26.7.ohosv1r1 发布：https://atomgit.com/openharmony-sig/ohos_golang_go/releases/tag/go1.26.7.ohosv1r1
- OHPCD 运行时目录：https://ohpcd.atomgit.com/api/runtimes/catalog
- 华为《应用程序包集成 bin 文件（PC/2in1）》：https://device.harmonyos.com/cn/docs/apiref/harmonyos-guides/hap-bin
- 华为《华为鸿蒙电脑终端中没有编译工具》：https://consumer.huawei.com/cn/support/content/zh-cn16078461/
- OpenHarmony `binary-sign-tool` 文档：https://gitee.com/openharmony/docs/blob/master/zh-cn/application-dev/tools/binary-sign-tool.md
- 钉钉 DWS OpenHarmony 适配说明：https://raw.githubusercontent.com/DingTalk-Real-AI/dingtalk-workspace-cli/main/docs/openharmony.md
- 鸿蒙电脑本地安装/侧载说明（华为云社区，2026-12-14）：https://huaweicloud.atomgit.com/articles/2190
- 华为《电脑应用开发》最佳实践：https://developer.huawei.com/consumer/cn/doc/best-practices/bpta-pc-guide
- 鸿蒙编程语言白皮书 V2.0（Go 为社区支持语言）：https://alliance-communityfile-drcn.dbankcdn.com/FileServer/getFile/cmtyPub/011/111/111/0000000000011111111.20261209094133.86975021212917763586164324242251:50001231000000:2800:40968F4BF5CDD610E9264086E15FAD0DCFD09222059A12E5AF69A06B7F8D0C02.pdf?needInitFileName=true

## 9. v5.6.0 增量：协议修复、常驻循环与异步 N-API

- **修复与真实网关的协议不一致**：心跳 `metadata` 改为字符串（网关按 `string` 解码，旧对象会导致 400）；回执状态改为 `completed`（旧 `succeeded` 会被网关拒绝）；`NormalizeResultStatus` 兼容旧离线队列并拒绝未知状态。
- **新增 `run` 子命令**：`tsg-ohos-core run` 常驻轮询，复用 HTTP 客户端，成功按配置间隔、失败指数退避（默认 1s→30s±20%）、401/404 立即停止，输出 NDJSON 周期/退出事件；支持 `--outbox`、`--max-cycles`、`--interval-ms`。
- **测试**：严格伪网关契约测试 + 常驻循环退避/鉴权停止/上下文取消 + 旧离线队列迁移 + `run` 子命令端到端输出，`go vet ./...` 与 `go test -count=1 ./...` 全过。
- **交叉编译**：`GOOS=openharmony GOARCH=arm64 CGO_ENABLED=0` 产出 AArch64 静态 ELF，5,767,330 字节，SHA-256 `514d22439134087d04251916637e7ecbfade88d8d73b9cb4ed61458735a5ba1f`（仍未注入 `.permission` 节）。
- **N-API 桥**：新增 `runAsync(args, stdin)` Promise（工作线程）并把 stdin/stdout 改为非阻塞 + `poll` 双向读写，修复子进程先输出时可能出现的管道写满死锁；`g++ -std=c++17 -fsyntax-only -Wall -Wextra` 通过官方 NAPI 头文件检查。
- **仍未替换默认链路**：G3 真机门禁（HAP 打包、bin 解压路径、`.permission` 注入、真实网关联调）未通过前，ArkTS 核心保持默认。
