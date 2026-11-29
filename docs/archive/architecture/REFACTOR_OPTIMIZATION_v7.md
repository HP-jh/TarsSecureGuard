<!-- 历史方案，已被 v5.4.0 架构取代；现行架构见 docs/spec/01-architecture.md -->

# TarsSecureGuard v7 优化报告

本报告是 `ARCHITECTURE_v7.md` 的配套件，只讲"做了什么、优化了什么、怎么复核、出问题怎么退"，不复述架构论证。

## 一、本轮已交付（可直接复核）

**1. `internal/kernel` 包（新增，2 个文件 93 行）**

迁入六个纯函数：`WriteJSON`、`WriteJSONStatus`、`RequireMethod`、`ClientIP`、`SanitizeField`、`IsHTTPURL`。全仓 52 个文件、近百处调用点改写为 `kernel.` 前缀，`main.go` 从 880 行降到 847 行，删除 33 行冗余定义。

量化收益：根包被引用的前六大符号中，有三个（`writeJSON` 42 处、`writeJSONStatus` 30 处、`requireMethod` 26 处）从 `main` 的命名空间移出，`main` 从"业务 + 工具混合体"变成"业务 + 组装"，为后续 B6 批次（main 退化为组装层）铺路。

**2. `internal/platform` 包（新增，7 个文件 1 231 行）**

四平台宿主采集，接口六个方法，能力可自声明。文件分布：`platform.go` 接口与类型、`exec.go` 受限执行器、`env.go` 最小环境、`parse_common.go` 集中解析、`linux.go`/`darwin.go`/`windows.go`/`android.go`/`other.go` 五个平台实现。

量化收益：这是仓库里**第一个在四个目标 OS 上都有真实实现的功能模块**，此前所有系统交互都散在 `firewalldriver.go`、`doctor.go`、`main.go` 里且只针对 Windows/ Linux 两态。

**3. 单测（12 个新增）**

覆盖四平台真实输出样本：`ss`/`netstat` 两种端口格式、`systemctl list-units`、`journalctl short-iso`、`tasklist /fo csv`、`wevtutil /f:text`、`getprop`、`/proc/net/tcp` 十六进制地址、`launchctl list`。另有一个真实环境只读采集测试。

**4. 回滚掉的重复实现**

`internal/rbac`（角色能力矩阵）经查实与既有 `persona.go` 职业系统属于不同维度、但用户已明确要求不重复造轮子，已完整回滚：删包、还原 `main.go` 的 `requireRole`、还原 `doctor.go` 的 `validRoles`。回滚后 `go build`/`go test` 全绿，可复核 `git status` 无 `rbac` 痕迹。

## 二、四平台的优化对策：把长板放大，把短板规避

这一节是针对性优化清单，按平台性格给做法，不是通用建议。

**Linux：把 eBPF 当成第一优先，而不是可选项。**

`internal/platform` 现在走的还是"命令 + 解析"路线（`ss`、`systemctl`、`journalctl`）。这条路能跑，但它在 Linux 上是**次优解**：`journalctl` 拉日志要扫文本、`ss` 解析拿不到 socket 的完整生命周期、`/proc` 轮询有竞态。Linux 真正的长板是 eBPF——内核级 ground truth、1–3% CPU、同步阻断在微秒级，微软自己的 Linux 版 Defender 也已经从 auditd 迁到 eBPF sensor。

**优化项 L1**：新增 `linux_ebpf.go`（构建标签 `linux && !android`），用 `bpf` 系统调用挂 tracepoint/kprobe，采集 `execve`、`openat`、`connect` 三类事件，替代 `/proc` 轮询。前置条件要写清楚：内核 ≥ 4.13 且开启 BTF，否则**自动降级**回现有的 `/proc` + `journalctl` 路径。降级不是错误，是设计的一部分——CNCF 原文明确说 eBPF"限制在 Linux 且需要较新内核"，不能假设每台机器都满足。

**macOS：不要试图拿更多权限，要设计"拿不到时的样子"。**

四平台里 macOS 的权限最硬。Apple 官方论坛的结论是 daemon 无法继承宿主 App 的 TCC 权限（作用域不同：per-user vs system-wide），System Extension 必须用户手动批准或 MDM 预批，ES client 还需要 entitlement 加 Full Disk Access。这意味着**一个没有签名、没有公证、没有 MDM 的进程，在 macOS 上能拿到的信息天生有限**。

**优化项 D1**：给 `darwin.go` 的每个方法加"权限前置探测"，把"能读到什么"变成结构化输出而不是空数组。具体做法：`SecurityEvents` 在 `log show` 失败时返回带 `Note: "需要 Full Disk Access"` 的结果，而不是 `nil`。空数组会被上层误读为"这台机器没有安全事件"，这是最危险的误判——把"没权限"伪装成"很干净"。

**优化项 D2**：`Firewall` 的 `socketfilterfw` 与 `pfctl` 双通道已经做了，但 `pfctl` 需要 root。补一条：优先用 `defaults read /Library/Preferences/com.apple.alf globalstate` 读取应用防火墙开关（不需要 root），把 `pfctl` 作为补充。

**Windows：不要加防护，要把系统已有但默认关着的打开。**

Windows 29% 的桌面份额意味着兼容性绑架——用户选它多半是被软件锁住。安全产品在这个平台上的最大价值不是再加一层，而是**释放系统自带的能力**。WFP 提供 per-app / per-user / per-connection 过滤、boot-time security、ALE 层只处理连接首包（性能友好），这些能力大部分默认处于宽松状态。

**优化项 W1**：在 `windows.go` 之上加一层 `windows_hardening.go`，只读采集四项：`Get-MpPreference` 的 ASR 规则 ID 与动作、`Win32_DeviceGuard` 的 `SecurityServicesRunning`（HVCI/Credential Guard）、`HKLM\SYSTEM\CurrentControlSet\Control\Lsa` 的 `RunAsPPL`、`Get-NetFirewallProfile` 的 `DefaultOutboundAction`。全部只读，不写。这一层的价值是"说清楚这台机器的安全状态"，不是"替用户改配置"。

**优化项 W2**：`SecurityEvents` 现在用 `wevtutil qe Security /f:text`，需要管理员。补一条降级：无权限时改读 `System` 通道与 `Microsoft-Windows-Windows Defender/Operational`，这两条通道普通用户可以读。

**优化项 W3（安全自保）**：WFP 被攻击者反向利用已有实证——EDRSilencer 用 WFP 屏蔽 EDR 出站流量、NoFilter 用 `BfeRpcOpenToken` 提权。所以 Windows 端的采集进程必须**自己能检测"我的出站被拦了"**：定期向网关自己发一次探测请求，超时就报警。这是被攻击时的唯一信号。

**Android：承认能力边界，把"需要 root"做成显式状态。**

Android 的安全模型对安全产品同样严苛：SELinux 强制模式覆盖包括 root 在内的所有进程、seccomp-bpf 限制系统调用、Android 9 起非特权应用必须独立 SELinux 上下文。普通应用读不到别人的 `/proc`、读不到 `iptables`。

**优化项 A1**：`android.go` 现在已经在走正确路线（`getprop` 的 `init.svc.*`、`/proc/net/tcp`、`logcat`），需要补的是**能力状态字段**：`Capabilities()` 返回 `Firewall: false` 时，上层 UI 要显示"需要 root 才能读防火墙"，而不是显示一个空白的防火墙面板。同时 `Firewall()` 已实现 root 分支，保持"有 root 就自动生效"。

**优化项 A2**：`/proc/net/tcp` 的 IPv6 地址目前保持原始十六进制（`hexIP` 只在 8 位长度时转换）。补一个 32 位 IPv6 小端转换函数，否则 Android 上所有 IPv6 监听端口都显示乱码地址。

## 三、跨平台的共性优化

**优化项 C1：把"空结果"和"无权限"彻底分开。** 这是本轮最重要的设计原则。四个平台都会遇到"命令存在但无权限"的情况，现在的实现里有几处返回 `nil, nil`（`Services` 无 `systemctl`、`SecurityEvents` 无 `journalctl`、Windows `SecurityEvents` 无管理员）。这些位置必须在下一轮统一改成返回带 `Note` 的结构化结果。理由：网关是安全产品，**把"看不到"报告成"没问题"是产品级事故**。

**优化项 C2：采集器与请求路径彻底解耦。** PowerShell 冷启动 200–400 ms、`log show` 扫 5 分钟窗口要几百毫秒、`wevtutil` 读 50 条事件接近一秒。这些**绝不能进 HTTP 请求热路径**。当前 `internal/platform` 只有库、没有调度器，下一轮加 `internal/platform/collector.go`：固定间隔（默认 10 分钟）+ 事件驱动，结果进内存快照，HTTP 侧只读快照。

**优化项 C3：脚本白名单与哈希校验。** 如果后续要把 PowerShell 采集做成可配置脚本，必须走"脚本清单 + SHA256 校验 + 参数白名单"三件套，禁止任何形式的"执行任意脚本"接口。这条是从安全模型推出来的，不是过度设计——一个能执行任意 PowerShell 的网关等于给自己装了 SYSTEM 权限的 RCE。

## 四、风险与回滚

| 风险 | 影响 | 回滚方式 |
|---|---|---|
| kernel 迁移漏改某处调用 | 编译失败，可立即发现 | `git revert` 对应提交 |
| platform 在某平台编译不过 | 该平台无法出包 | 该平台文件独立，删文件即回退，不影响其它平台 |
| Android 构建标签写错（`linux` 未排除 `android`） | 重复符号，编译失败 | 已修正为 `linux && !android`，测试即验证 |
| 解析函数依赖真实输出格式 | 系统升级后格式变化 → 解析失效 | 单测用的是固定样本，格式变化不会自动发现，需在 CI 加真实环境冒烟 |
| 回滚 rbac 不彻底 | 残留 import 导致编译失败 | 已实测 `go build ./...` 通过 |

**基线备份**：本轮改动全部在 git 工作区，`git stash` 可整体回退；基线 `60de2ca` 在远端完整保留。

## 五、下一轮优先级

按"收益 ÷ 风险"排序：

1. **C1（空结果 vs 无权限）**：改动小、影响所有平台、直接决定产品可信度
2. **C2（采集器解耦）**：防止未来把毫秒级采集塞进微秒级热路径
3. **W1（Windows 只读加固采集）**：Windows 是主力用户平台，只读零风险
4. **L1（eBPF）**：收益最大但风险也最大，必须在有降级路径之后再做
5. **B2/B3（obs 与 tenant 抽包）**：架构债，不阻塞功能但阻塞后续所有拆包
6. **D1/D2（macOS 权限退化）**：macOS 用户少，但"假装干净"的问题性质严重

不做的事：不在 `main` 里新增任何业务逻辑；不为任何平台新增第三方依赖；不做"自动打补丁"类功能（补丁分发有签名链，第三方代打会破坏信任链且无法回滚）。
