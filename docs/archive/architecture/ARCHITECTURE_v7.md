<!-- 历史方案，已被 v5.4.0 架构取代；现行架构见 docs/spec/01-architecture.md -->

# TarsSecureGuard v7 架构设计报告

本报告记录 2026-11-28 这一轮重构的基线实测、包结构设计与已落地部分。所有结论都以当前仓库 `60de2ca` 的真实代码为依据，不做推测性描述。

## 一、为什么必须重构：三个实测事实

**事实一：根目录 130 个 `.go` 文件全在 `package main`，合计 36 026 行。** 这不是"稍微区分过模块化"，而是完全的扁平静态——所有文件共享同一个命名空间，任何函数可以被任何文件直接调用，编译器无法阻止越界访问。

**事实二：文件级依赖图里存在一个 82 个文件的强连通分量。** 用符号定义/引用关系构建文件级有向图后做 Tarjan 求强连通分量，93 个非测试文件里只有 11 个无环，其余 82 个互相咬死。这意味着**按目录搬家这条路在物理上不成立**：把 `chat.go` 移进 `chat/` 包，它会立刻反向依赖 `tenant.go`，而 `tenant.go` 又依赖 `chat.go`，Go 编译器直接报 import cycle。

**事实三：基础工具函数全部挤在 `main.go`。** 跨文件引用次数最高的符号是：`writeJSON`（42 个文件引用）、`auditLog`（41）、`writeJSONStatus`（30）、`version`（28）、`logMsg`（27）、`requireMethod`（26）。这七个符号被接近百处调用点依赖，却住在同一个 880 行的文件里。这是典型的"上帝文件"：它既承载进程启动逻辑，又承载最底层的 HTTP 工具。

**结论：重构的入口不是"分目录"，而是"先把基础符号下沉成独立包，打断循环图的根"。**

## 二、目标包结构

目标是把依赖图从"一个巨型 SCC"改造成"分层 DAG"，每层只能依赖下层：

```
main（组装层，只做 wiring，不含业务）
  ├── internal/waf          规则引擎与语料评测
  ├── internal/chat         会话、适配器、模型路由
  ├── internal/tenant       租户、身份、配额
  ├── internal/guard        网关守卫、熔断、限流、语义防线
  ├── internal/obs          可观测性、计量、审计链
  ├── internal/tool         工具与 MCP 桥接
  ├── internal/modules      模块开关与能力声明
  └── internal/doctor       自检与诊断
        ↓ 上述八层只允许向下依赖，互相之间通过接口通信
  ├── internal/platform     四平台宿主采集（已完成）
  ├── internal/rbac         授权角色与能力（待定，见第五节）
  └── internal/kernel       HTTP 响应、请求元信息、文本清洗（已完成）
```

`kernel` 与 `platform` 是这张图的叶子节点，**不允许 import 任何一个 internal 包**，这条约束写进了两个包的 package 注释，后续 `scripts/style-check.py` 可以加一条机检守住它。

## 三、已落地：internal/kernel

**做了什么**：把 `writeJSON`、`writeJSONStatus`、`requireMethod`、`clientIP`、`sanitizeAuditField`、`isHTTPURL` 六个纯函数从 `main.go` 迁到 `internal/kernel`（`httpx.go` + `text.go`）。全仓 52 个文件、近百处调用点改写为 `kernel.Xxx(...)`，`main.go` 从 880 行降到 847 行。

**为什么先做这六个**：它们全部是无状态纯函数，不碰 `cfg`、不碰日志、不碰任何业务类型。这是唯一一批"搬走不会引发反向依赖"的符号，也是被引用最多的六个。

**验证**：`go build ./...` 通过，`go test ./` 全绿（13.2 秒，含 476 个既有测试），`go vet ./` 无告警，`gofmt -s` 无差异。

**注意一个边界**：`auditLog` 没有被一起搬走。它表面上是"审计工具"，实际依赖 `cfgMu`/`cfg`（配置包）、`fileLog`（日志文件）、`auditV2Write`（哈希链审计）、`syslogWrapAudit` 四个方向，属于跨域枢纽。强行搬它会立刻制造循环依赖，必须等 `tenant`/`obs` 域先独立。

## 四、已落地：internal/platform

四平台宿主采集层，接口 `Provider` 加六个方法：`SystemInfo`、`Services`、`Processes`、`ListeningPorts`、`Firewall`、`SecurityEvents`，另有可选接口 `Capable` 让平台自我声明能力边界。

**文件与构建标签**：

| 文件 | 构建标签 | 实现通道 |
|---|---|---|
| `linux.go` | `linux && !android` | `/proc`、`systemctl`、`ss`/`netstat`、`nft`/`iptables`、`journalctl` |
| `darwin.go` | `darwin` | `sw_vers`/`sysctl`、`launchctl`、`ps`、`netstat`、`socketfilterfw`/`pfctl`、`log show` |
| `windows.go` | `windows` | PowerShell CIM、`tasklist`、`netstat -ano`、`netsh advfirewall`、`wevtutil` |
| `android.go` | `android` | `getprop`（`init.svc.*` 属性）、`/proc`、`/proc/net/tcp`、`iptables`、`logcat` |
| `other.go` | 其余平台 | 全部返回显式"不支持"错误 |

**一个关键的构建标签坑**：`GOOS=android` 时 Go 会**同时满足 `linux` 和 `android` 两个标签**。所以 Linux 文件的标签必须写 `linux && !android`，否则 Android 构建会同时编进 Linux 实现，出现重复的 `currentProvider()`。这是交叉编译实测踩出来的，不是理论推测。

**安全设计**：所有外部命令经 `exec.go` 的 `run()`，直接 `exec` 不做 `sh -c` 包装，参数以数组传递，输出经 4 MiB `LimitReader` 截断，8 秒 `Context` 超时强制回收，环境变量只保留 PATH/HOME 等最小集合（防止把用户的凭据类变量泄漏给子进程）。

**单测覆盖**：把纯解析函数（`parseSSOrNetstat`、`parseTasklistCSV`、`parseWevtutilText`、`parseGetprop`、`parseProcNet`、`hexIP`、`splitAddrPort`、`parseISOish`）集中到 `parse_common.go`，用四个平台的**真实输出样本**做断言，共 12 个测试全部通过；另有一个 `TestLinuxProviderLive` 在真实 Linux 内核上跑一次只读采集，确认不 panic。

**五平台编译实测**：`linux` / `darwin` / `windows` / `android`(arm64, CGO=0) / `freebsd`（兜底）全部 `go build ./internal/platform` 通过。

## 五、职业系统：查实结论是不重建

用户记得自己做过职业系统，这个记忆是准确的。实测：

- `persona.go` 750 行，注释标题为「v3.8.0 职业系统（Persona System）」，内置学生 / 文字创作者 / 开发者 / 研究者 / 通用五类职业模板
- `routes.go` 第 228–232 行注册了 5 条路由：`/api/admin/v38/personas`、`/persona/select`、`/persona/current`、`/model-matrix`、`/model-preheat`
- `modules.go` 第 75 行声明模块 `persona`，`Default: true`（默认开启）
- `chainopt.go` 实现职业驱动的调用链优化：按职业调整 temperature、超时、工具选择，并用信号量限制并发
- `knowledgebase.go` 第 487–490 行内置四类职业的上下文条目（偏好、敏感边界、推荐模型）
- `v380_test.go` 有 7 个测试：版本、列表、选择/当前、模型矩阵、调用链状态、模块注册、内置职业完整性

**所以职业系统从未丢失，它是完整的。** 用户"感觉好像没了"的真实原因是：**Tauri 客户端没有渲染它**——后端有 5 条 REST 路由，桌面壳里没有任何界面调用。这是展示层缺口，不是功能缺失。

**同时要区分两件事**：`persona` 是**业务职业**（学生/开发者，影响模型选择与调用链），`doctor.go` 里的 `validRoles` 是**授权角色**（global_admin/admin/auditor，影响能不能调某个端点）。两者名字都叫"角色"，但是完全不同的维度。本轮我一度新建了 `internal/rbac` 想把后者升级成能力矩阵，经查实这是重复造轮子——已完整回滚（删包、还原 `main.go` 与 `doctor.go`、测试全绿）。

授权侧的**真实缺口**仍然存在且未修：全仓 `role ==` 只有 5 处命中，实际授权靠 `requireRole` 的角色名匹配加 `isAdminRoute` 的 19 条硬编码路径表，`adminRouteSet` 是手写常量而非从路由声明推导。这个缺口记入待办，但归入后续"授权模型"议题，不再单独造包。

## 六、四平台的性格：为什么用户会在这台机器上

这一节回答"他们为什么用这个平台，是迫于无奈还是主动选择"。数据来自本轮 26 个来源的检索结果。

**Windows——被兼容性锁住的主力。** StatCounter 2026 年 10 月的桌面操作系统份额里 Windows 占 29.08%（该统计口径把 Android 44.56% 与 iOS 17.45% 也算进"桌面"页面浏览量，所以真实桌面端 Windows 依旧是绝对第一）。绝大多数人选它不是因为喜欢，而是因为**软件只在这上面有**：行业软件、驱动、游戏、办公套件。代价是攻击面最大——WFP 本身被攻击者反向利用，EDRSilencer 用 WFP 屏蔽 EDR 的出站流量，NoFilter 通过 `BfeRpcOpenToken` 从管理员提权到 SYSTEM。所以 Windows 端的产品价值不在"加防护"，而在**把系统已有的能力打开**：ASR 规则、LSA 保护、出站策略、持久化面枚举。

**Linux——主动选择的服务器默认。** 份额只有 2.15%（桌面口径），但在服务器侧是压倒性默认。选它的理由是可预测与可脚本化。systemd 的争议持续了十几年（Debian 技术委员会 2013–2014 辩论数月、多名核心开发者辞职、Devuan fork），但反对者最终仍留在主流发行版上，原因很现实：现代软件包只按 systemd 测。安全侧的真正长板是 **eBPF**：内核级观测、1–3% CPU、同步在内核阻断（微秒级），微软自己在 Linux 版 Defender 上已经从 auditd 转向 eBPF sensor。短板同样明确——CNCF 原文写着"限制在 Linux 且需要较新内核（4.13 以上）"，也就是**不可移植**。

**macOS——主动选择的体验，被动接受的封闭。** 份额 2.2%（另有统计把 macOS 计到 6.82%）。选它的多是创作者与开发者，为的是硬件与生态一致性。但对安全产品来说它是四平台里**权限最难拿的**：TCC 子系统没有 API，System Extension 必须用户或 MDM 批准，Apple 官方论坛的结论是 **daemon 无法继承宿主 App 的 TCC 权限**，因为权限作用域不同（一个是 per-user，一个是 system-wide）。所以 macOS 端的正确姿势不是"申请更多权限"，而是**在拿不到权限时优雅退化**：能读 `launchctl`、`ps`、`netstat`、`socketfilterfw` 的部分状态，就读这些，拿不到的系统日志就明说拿不到。

**Android——主动选择的低成本，被动接受的沙箱。** 44.56% 的份额说明它是多数人接触计算的唯一入口。选它的理由是便宜与开放（相对 iOS）。但它的安全模型是四平台里最"硬"的：SELinux 强制模式对**包括 root 在内**的所有进程生效、seccomp-bpf 限制系统调用、Android 9 起非特权应用必须运行在独立 SELinux 上下文中。这不是"限制了恶意软件"，而是**同样限制了安全产品**——普通应用读不到别人的 `/proc`、读不到 `iptables`。所以 Android 端的现实定位是：**只做能做的**（`init.svc.*` 服务状态、自己的进程、`/proc/net/tcp` 端口、`logcat`），把需要 root 的能力降级为"明确告知需要 root"，而不是假装能采。

## 七、分批表与验收口径

| 批次 | 内容 | 状态 | 验收 |
|---|---|---|---|
| B0 | `internal/kernel` 下沉六个基础符号 | 已完成 | build/test/vet/gofmt 全绿；52 文件改写 |
| B1 | `internal/platform` 四平台 + 兜底 | 已完成 | 五平台交叉编译通过；12 个解析单测通过 |
| B2 | `internal/obs`：把 `auditLog`/`fileLog`/`auditV2Write` 抽出 | 待做 | 需先解 `cfg` 依赖，走接口注入 |
| B3 | `internal/tenant`：租户与身份 | 待做 | 依赖 B2 |
| B4 | `internal/waf`：规则引擎独立成包 | 待做 | 依赖 kernel；语料与评测器迁入 |
| B5 | `internal/chat`：会话与适配器 | 待做 | 依赖 B3/B4 |
| B6 | `main` 退化为组装层 | 待做 | 目标：`main.go` < 200 行 |
| B7 | 授权模型（`adminRouteSet` 改为路由声明推导） | 待做 | 不做新包，改造现有 `requireRole` |

每一批的硬门槛一致：`go build ./...`、`go test ./...`、`go vet ./`、`gofmt -s` 四项全过，且不新增任何第三方依赖（`go.sum` 必须保持为空）。

## 八、审计方法

- 复核包边界：`go list -deps ./internal/kernel` 应只含标准库；`go list -deps ./internal/platform` 同样只有标准库
- 复核循环图：重跑符号级依赖分析，`internal` 下各包的 import 必须构成 DAG
- 复核平台实现：`GOOS=<目标> go build ./internal/platform`，五个目标逐个过
- 复核职业系统：`go test -run TestV380 ./` 七项应全绿
- 复核 kernel 迁移：`grep -rn "func writeJSON(" .` 应为空
