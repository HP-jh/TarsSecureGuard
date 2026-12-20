🌐 **多语言版本**：[🇨🇳 简体中文（完整版）](README.md) · [🇺🇸 English](README.en.md) · [🇯🇵 日本語](README.ja.md) · [🇰🇷 한국어](README.ko.md) · [🇫🇷 Français](README.fr.md) · [🇷🇺 Русский](README.ru.md) · [🇸🇦 العربية](README.ar.md)

---

<div align="center">

# 🛡️ TarsSecureGuard

### AI 时代的路由器，自带安全带

<p>
<b>解压即用</b> · <b>核心防护不可关</b> · <b>零第三方依赖</b> · <b>七平台</b> · <b>13 客户端 × 31 provider</b>
</p>

<p>
左边接 13 种 AI 客户端，右边接 24 家云端模型 + 7 种本地运行时，<br/>
中间是一条绕不过去的防护链；全部塞进一个 <b>零依赖、静态编译</b>的单文件里。
</p>

<img alt="Version" src="https://img.shields.io/badge/version-5.8.1-success">
<img alt="Go" src="https://img.shields.io/badge/Go-1.27%2B-00ADD8?logo=go&logoColor=white">
<img alt="Deps" src="https://img.shields.io/badge/dependencies-0-brightgreen">
<img alt="Providers" src="https://img.shields.io/badge/providers-24%20cloud%20%2B%207%20local-blue">
<img alt="Routes" src="https://img.shields.io/badge/routes-240-blueviolet">
<img alt="Tests" src="https://img.shields.io/badge/tests-1144%20funcs-lightgrey">
<img alt="License" src="https://img.shields.io/badge/license-MIT-orange">
<img alt="Binary" src="https://img.shields.io/badge/binary-single%20file%20static-informational">

</div>

---

## ⚡ 三十秒看懂

| | |
|---|---|
| **它是什么** | 一个零依赖的单文件 Go 静态二进制。拷过去就能跑；不用装 Python、数据库、Redis，也不用在目标机上装运行时。 |
| **它替你做什么** | 所有 AI 客户端只填一个地址，所有模型从它这儿出去。中间拦注入、记审计、按租户限流。 |
| **它不做什么** | 不是模型，不是聊天界面，不是 API 转售平台。 |
| **它最不一样的地方** | 防护默认开，而且**代码里没有"关掉它"的分支**。 |

一句话：**左边 13 个客户端，右边 31 家 provider，中间一条绕不过去的线，全塞进一个文件。**

> 如果你只想知道"值不值得装"：**值得试，但别指望它替代 LiteLLM 的生态。** 它占的生态位是"零配置 + 单文件 + 防护默认开"，区别写在下面[对账表](#-和谁比)里。

## 🚀 三十秒跑起来

```sh
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/HP-jh/TarsSecureGuard/main/install.sh | sh
```

```powershell
# Windows
irm https://raw.githubusercontent.com/HP-jh/TarsSecureGuard/main/install.ps1 | iex
```

```bash
tsg            # 启动，面板打开 http://127.0.0.1:18889
tsg doctor     # 体检：端口、模型、语言运行时、防火墙
```

> ⚠️ **跑起来先知道两件事**：① 桌面客户端首次启动会自动生成强随机管理密钥并写入 `gateway-key.txt`（0600），公开默认密钥通道已关闭；手动部署请在启动前替换默认密钥。② 语义护栏默认在无本地小模型引擎时走保守规则降级（响应头 `X-TSG-Degraded: rules`）；只有显式关闭 `semanticGuard.degrade` 的严格模式才会让灰区请求返回 503。
> 端口：管理 `18889`，本地模型 `18890`。MCP：`./tarssecureguard --mcp-stdio`。

## 🧭 先说它做不到的

装之前先看这三条，能接受再往下：

- **31 家 provider，实机常测的只有 5 家**（DeepSeek / Qwen / 豆包 / Ollama / LM Studio），其余按官方文档写、待验证。
- **没有代码签名。** 卡巴斯基那类启发式引擎仍可能拦它，处置步骤见 [docs/AV_COMPAT.md](docs/AV_COMPAT.md)。
- **本地审计哈希链不是“不可伪造”。** 有宿主机最高权限的人仍可重算；v5.8.1 提供默认关闭的可选外部签名锚定，但只有外部接收方独立留存时才形成新的信任边界。

完整的九条在[能力边界对账表](#-能力边界对账表)——那张表不是免责声明，是使用说明书的一部分。

## 🎯 它解决什么问题

你装了 Ollama，又装了 LM Studio，还想用云端 GPT；Cursor、Cline、Claude Desktop 每个都要单独配 base URL 和 key；某个客户端不支持某个协议，某个模型又只在这个工具里能用。**你的 AI 生态像一间没有配电箱的房子，每个插座自己拉一根线。**

TarsSecureGuard 是那台配电箱。

```
不用 TSG：  N 个客户端 × M 个模型 × 3 种协议 = 你今晚别睡了
用   TSG：  N 个客户端 → [ 一个 OpenAI 兼容端点 ] → M 个模型
                              ↑ 防护链在这里，绕不过去
```

## 🆕 最近更新（v5.5.9 → v5.5.98，2026-11-30 起）

**先把"说得到"变成"验得到"，再把功能接回来。** v5.5.9–82 的每一条改动都带反向验证：先把漏洞打出来，再修，再证明打不出来了；v5.5.83–89 开始加功能，但每个新功能同样带门禁。

| 主题 | 版本 | 关键改动 |
|---|---|---|
| **WAF 与输入校验** | v5.5.9–18、44 | URL 层归一化（3 轮解码 / 全角折叠 / 零宽剥离）；URL 与字段值改窗口化扫描（8KB 窗 + 1KB 重叠），堵掉"垫 8KB 填充再打 payload"的截断盲区；JSON 数组递归到叶子、form 数组字段名先削 `[]`；`X-Original-URL` 一类路径覆盖头与 `X-HTTP-Method-Override` 一类方法覆盖头**出现即拒**；SSRF 补 NAT64 / 6to4 / Teredo / ISATAP 内嵌 IPv4 复判，堵住 `64:ff9b::7f00:1` 打到 127.0.0.1 |
| **审计链** | v5.5.30–43 | 读路径、写路径、锚点读取全部改 fail-closed——读不了不再当"没有"，一律报不可信；密钥与锚点文件权限宽于 `0600` 即按已泄露处理；验签新增"锚点记过、目录里没有"的整日缺失检出；性能上锚点末行改尾窗读（5.1MB / 5 万条：101ms → 70µs），增量索引让 verify 从三遍全扫变一遍（231ms → 冷 80ms → 热 14µs） |
| **智能体与计划执行** | v5.5.19–28 | 内置模型库 62 张卡 + 10 组职业组合 + 编排档位，`/api/agent/plan` 不再固定路由；多步 shell 计划按 `step_id` 分令牌，缺令牌 fail-closed；计划整体加 60 秒墙钟上限，超时剩余步骤标未执行、与策略拒绝分开计数 |
| **前端与防护分级** | v5.5.45–61 | iOS 视觉层重做（大圆角 / 材质栏 / 分段滑块）、`Ctrl+K` 命令面板覆盖 24 页、仪表盘体检台 0–100 评分接入审计链、系统通知四类告警心跳；防护收敛成 **L1 边界 / L2 身份 / L3 数据 / L4 执行 / L5 审计** 五层 33 个控制点，权限分**看 / 动 / 管**三档 |
| **拆包还债** | v5.5.69–81 | 根包 149 文件 / 38,021 行开始分三层：`internal/platform`（syslog、filelog、磁盘、SSRF、Rust 守卫传输）、`internal/state`（39 个配置类型 + 原子快照）、`internal/core/audit`（Event + Sink + Fanout、Chain）。顺带把热路径无锁读从 24 处清到 5 处，修掉一个锁内 IO 死锁，并把"锁内 saveConfig"做成门禁 |
| **杀软误报** | v5.5.82 | 删掉"启动即把自己加进 Defender 排除 + 写 HKCU 信任键"的兼容层，改成只读检测（`tasklist` 探进程 + `debug/pe` 读自身证书表 + 把手动步骤交给用户）。交叉编译产物里 `Add-MpPreference` / `Set-MpPreference` 归零，并新增 `check-av-heuristics.py` 进 `check.sh` |
| **多设备组网** | v5.5.83–88 | 局域网自动发现（UDP 18891、`TSG-DISCOVER/1`）；能力卡与 Profile 用 Ed25519 签名，昵称/角色随身份广播；团队访问密钥（只存 sha256 + 末 6 位）；老板/管理员通知走 `TSG-TEAM/1`，员工收件箱 200 条，老板指纹自动钉扎 |
| **界面小白化** | v5.5.87 | 侧栏收敛为 7 项，"我的团队"成为核心入口；命令面板 `Ctrl+K` 覆盖全部页面；文案从内部术语改成动作句 |
| **派工单** | v5.5.89 | 一张单一台设备、编号 01–99、五种状态；派工方验收，被派工方只能接单/交回执；只对"待验收"弹提醒。通道 `TSG-TASK/1`，4 个接口，账本 200 条 |
| **代码质量** | v5.5.90 | `tools.go` 799→192 行，`initTools` 398→10 行；`defenseControls` 339 行拆成五层，单函数最长 85 行；新增注册表不变量测试 |
| **夜间收口** | v5.5.91 | 拆 `waf.go` / `tenant.go` / `adapters.go` / `sidecar_hub.go` 四个超长文件，根包 800 行以上文件清零；OAuth 鉴权四处错误链补 `%w` 并加 `errors.Is` 回归；新增 WAF 扫描/字段扫描 bench 门禁（标尺归一化，退化 >10% 报红） |
| **热路径压缩** | v5.5.92 | gzip Writer/Buffer 池化复用；PII 脱敏加数字/`@` 快筛，JSON 字符串直接切片；WAF 归一化与窗口扫描去掉每请求临时分配 |
| **入口收口与稳态** | v5.5.93 | `/v1/chat/completions` 与 Anthropic/Gemini 透传接入统一入站安全链与出站扫描；流式请求显式 501；租户缓存键贯通；上游响应 32MB 上限与读错误检查；降载自愈；配置热重载一次替换、退出先排空、配额落盘串行化；阶段埋点原子读与安全头 CSP 快路径 |
| **模型库与流式整合** | v5.5.94 | 统一模型库（内置主流模型 + provider/本地模型 + Hugging Face 索引，自动检查/更新/缓存）；三档网关运行策略（速度/均衡/稳定）与按模型画像微调；三协议统一执行层（熔断/重试/超时/缓存/兜底）与真实 SSE 流式；拆分 `runtime_globals.go` 全局互斥锁；urgent/agent/agent-loop 接入统一安全链；修复 Gemini 前缀回落与路由状态持久化等遗留缺口 |
| **模块插件化与知识库 Markdown** | v5.5.98 | 设置页“模块与插件”仿 Obsidian：安全/核心模块锁定、其余模块可开关、外部插件按 manifest `settings` schema 自动生成设置表单并热下发；知识库支持 Markdown/YAML frontmatter/`[[wikilink]]`/`#tag`，可导入 `.md` 并导出 Obsidian Vault 或 Notion 导入包 |

另外：攻击回归 45 条接进了夜间 CI，每天兜底跑一次——发版前跑是纪律，每天跑才是保险。

> 📌 **版本口径**：代码版本以 `tsg version` 的输出为准（当前 v5.5.98）。Releases 页的 tag 更新滞后于代码（最新 tag 停在 v5.5.9），逐版记录见 [VERSIONING.md](VERSIONING.md)。

## ✨ 六个核心卖点

### 1. 单文件、零第三方依赖，不是口号是能数的

Linux amd64 产物 **12.3 MB**，`go.sum` 是空文件，`check.sh` 第 3 步专门守这条红线。纯静态编译，拷到 U 盘就能跑；不需要 Python、Postgres、Redis 三件套，也不需要在目标机上装运行时。

代价也要说：没有插件生态，扩展只能改代码或加 provider JSON。这是刻意选的——一个人维护的项目，依赖越少，三年后越跑得起来。

### 2. 防护默认开，而且关不掉

WAF 规则与扫描文件跑着这些，命中即 403，配置和 API 都关不掉：

- 6 条正则规则：路径穿越 / 命令注入 / SQL / XSS / Prompt 注入 / PII；
- **扫描器指纹**：sqlmap、nikto、nuclei、ffuf 等 36 条规则，带 4,096 条命中缓存；
- **敏感路径探测**：`/.env`、`/.git`、`/wp-admin`、`/actuator` 等 26 种，自己的面板路由单独豁免；
- **协议层异常**：Host/全头 CRLF-NULL 注入、`CL + TE` 请求走私、TRACE 类方法、请求体上限；
- **结构化请求体扫描**：工具端点扫参数，chat 端点只扫 `messages[].content`（只扫用户那句话，不扫历史——故意的，为了压误报）；
- **命中联动**：IP 信誉 −30 → 进封禁 → 按防火墙档位施加副作用 → syslog → SSE 实时推送到面板。

性能不是拍脑袋：ASCII 触发字节预筛（纯中文正文直接跳正则）+ 规则合并成一条 alternation + UA 结果缓存。

### 3. 审计是哈希链，能验，不只是能看

普通网关的"审计日志"是一个 txt，谁都能改。TSG 的每条记录带 `prevHash + SHA-256`，按天切文件，重启自动续链，一个请求就能全链重算：

```bash
GET /api/admin/audit/verify?date=2026-12-12
→ {"total": 1841, "intact": true}
# 中间任何一条被改、被删、被插，报出断在第几条
```

全仓 **165 类审计动作**，从 `WAF_BLOCK` 到 `POLICY_VIOLATION` 到 `MODULE_TOGGLE`，统一进链。v5.5.80–81 把入口与链本体搬进 `internal/core/audit`，链格式零变化，旧文件照样验。

### 4. 语义护栏：静态 deny 永远先行，灰区默认规则降级、可切严格 503

- 静态 deny 规则（越狱、身份覆盖、危险命令）**AI 不可推翻**；
- 灰区优先送本地小模型判定；引擎未配置或不可用时，默认按保守规则打分（命中特征写审计，响应头 `X-TSG-Degraded: rules`），不是整站 503；
- 管理员可在设置页或 `POST /api/admin/config` 切换 `semanticGuard.degrade`：`true` 为规则降级，`false` 为严格模式（灰区无引擎即 503）；`GET /api/admin/security/status` 会返回当前模式说明；
- **AI 只能加严**：想把 block 改成 allow，会直接写一条 `POLICY_VIOLATION` 审计。

规则降级是启发式兜底，不等价于模型判定；需要确定性 fail-closed 语义时主动切严格模式并接入本地小模型引擎。

### 5. 连接广度：13 客户端 × 31 家 provider，一行 stdio 即插即护

- **31 份 provider 档案**（24 云 + 7 本地），加一家 = 放一个 JSON，核心代码不动；
- 协议翻译（Anthropic / Gemini 透传）、模型别名、熔断降级、两级缓存、连接池；
- `--mcp-stdio` 注册一条命令，任意支持 MCP 的 agent 就能用上全套受防护工具。

### 6. 工程密度：能数的才算

- 主树 **603 个 Go 文件、116,201 行、240 条接口路由索引、1,144 个测试函数**（v5.8.1 实测，详见 `docs/spec/_facts.md`）；
- `check.sh` 一条命令跑 **19 项**：gofmt、vet、零依赖、代码标准、配置发布、路由索引、接口文档、前端事件、杀软误报面、结构账本、全量测试、测试顺序无关、六目标交叉编译、事实表、规范回归、攻击回归、模块独立编译、WAF 扫描基准；
- **攻击回归 45 条**，发版前必跑；全仓 `go test -race ./...` 当前全绿（根包 31.9s）；
- 零引用代码不留：v5.0 删掉了 `kingdom/phylum`（1,517 行）、`internal/errors`、`internal/pipeline` 和 20 个从未被调用的函数。

## 🧱 这一轮在还什么债

> **v5.5.75–82 在还债，v5.5.83 起切回增长。** 前八个版本没加新功能：把根包按三层拆开、把无锁读从 24 处清到 5 处、把审计哈希链搬进独立包、把"启动即改杀软设置"这条误报根因删掉。v5.5.83–89 接着补多设备组网、职业系统与派工单，但"每加一个功能就补一条门禁"的纪律没变。
>
> 下面每个数字都能在仓库里现场复现：`bash scripts/spec-facts.sh` 统计规模，`bash scripts/check.sh --attacks` 跑门禁。

| 版本 | 做了什么 | 性质 |
|---|---|---|
| v5.5.75–77 | 配置类型族 39 个类型搬进 `internal/state`，快照发布纪律进 `check.sh`（两步门禁） | 结构 |
| v5.5.78–79 | 连接层 8 个无锁读改锁保护；热路径无锁读 24 → 5（剩下全是启动期），顺手修一个锁内 IO 死锁 | 并发正确性 |
| v5.5.80 | 审计入口从"连调五个通道"改成 `Event + Sink + Fanout`，单通道 panic 隔离，detail 清洗 3 次降到 1 次 | 可维护性 |
| v5.5.81 | 审计哈希链本体搬进 `internal/core/audit`，`Append` 不再信任调用方传入的 Hash，修掉验签器 panic | 安全 + 结构 |
| v5.5.82 | 删掉"启动即把自己加进 Defender 排除 + 写注册表"的兼容层，改为只读检测；卡巴斯基误报的代码根因被拔掉 | 安全 |
| v5.5.83–86 | 密钥容器 v2（格式/迁移/兼容）、update 清单与 mesh 卡双签名、出站请求超时与下载上限、审计锚点写入错误可观测 | 安全 + 结构 |
| v5.5.87 | UI 小白化：侧栏 7 项、团队页核心入口、多设备自动发现（修掉发现端口没传下去的真实 bug） | 体验 + 组网 |
| v5.5.88 | 职业系统回归、昵称/角色签名广播、团队访问密钥、老板通知与员工收件箱、老板指纹钉扎 | 功能 |
| v5.5.89 | 派工单：编号、回执、验收；`TSG-TASK/1`、4 个接口、200 条账本、7 个审计动作码 | 功能 |
| v5.5.90 | 代码质量：工具注册表拆组、防护面板按五层拆分；消除 34 处重复工具名与 11 处重复 schema | 可维护性 |
| v5.5.91 | 夜间收口：四个超长文件按职责拆分、OAuth 错误链补 `%w`、WAF 扫描 bench 门禁 | 可维护性 |
| v5.5.92 | 热路径压缩：响应 gzip 池化、PII 脱敏快筛与 JSON 切片扫描、WAF 归一化零分配快路径 | 性能 |
| v5.5.93 | 入口收口与稳态：统一安全链、流式显式 501、租户缓存隔离、32MB 响应上限、降载自愈、热重载/退出/配额加固、热路径去锁 | 安全 + 稳定 |
| v5.5.94 | 模型库与流式整合：统一模型库与 HF 索引自动更新、三档模型驱动网关策略、协议统一执行与真实 SSE 流式、全局锁拆分、安全链与稳定性遗留项收口 | 功能 + 稳定 |
| v5.5.98 | 模块与插件化：不可变安全/核心模块锁定、设置页模块开关与外部插件 schema 自动表单、知识库 Markdown 与 Obsidian/Notion 导出 | 扩展 + 体验 |

根包现在 207 个文件、57,269 行（v5.8.1 事实表）；v5.8.1 把语义降级规则、窗口启动、仓库地址校验、外部锚定服务与发布清单抽进 `internal/*`，根包在新增功能的情况下文件数仍净减 1；真机修复单实例唤醒与锁心跳后行数较 v5.8.0 基线净增 23 行。剩余根包债务继续按“纯逻辑进 internal、根包留门面”推进。

## 🧪 能力边界对账表

写在这里的不是"未来规划"，是**当前代码的实测状态**。这张表存在的意义：你信上面六条的时候，知道它们各自的分量。

| 你可能以为 | 实际是 |
|---|---|
| **两层 WAF 叠着，双保险** | 第一重（WAF 规则与扫描文件）会拦；第二重（影子流水线）只写审计、不阻断。这是设计而非缺陷：它负责用零误报成本攒证据。**真阻断只有一层。** |
| **蜜令牌在保护你** | `injectHoneyToken` 与 `checkHoneyToken` 两头都已接线，抓取回传者会在中间件被标记并联动 IP 信誉。 |
| **mTLS 默认开着** | 恰相反：只在 `config.mtls.enabled=true` **且**证书齐备时才切 TLS 监听，否则保持回环 HTTP。默认部署形态不会被意外改变。 |
| **语义防护开箱就能挡** | 默认无本地小模型引擎时走规则降级（有审计与响应头标记），不是模型判定；只有严格模式（`semanticGuard.degrade=false`）才会灰区 503。 |
| **31 家 provider 都跑通了** | 实机常测的是 DeepSeek、Qwen、豆包、Ollama、LM Studio，其余按官方文档写、待验证。 |
| **七平台一样好用** | Linux / macOS / Windows x64 正经支持；Windows ARM64 与 Android（Termux）是能编能启，离好用有距离。 |
| **哈希链不可伪造** | 本地链与锚点可被宿主机最高权限者重算；v5.8.1 提供默认关闭的可选外部签名检查点（本地 JSONL 或 HTTP 推送），但只有接收方独立留存才形成新边界，且默认未启用。 |
| **有 SLA、有客服** | 没有。发版跟着作者的作业量走。 |
| **装了就不会被误杀** | 没有代码签名。卡巴斯基那类启发式仍可能拦，处置步骤见 [docs/AV_COMPAT.md](docs/AV_COMPAT.md)。 |

> 一个安全工具最值钱的是"它说自己能干什么"，不是"它说自己什么都能"。

## 🥊 和谁比

按部署约束与生态位比较，不评价未实测的竞品细节（完整口径见 [docs/POSITIONING.md](docs/POSITIONING.md)）：

| 类别 | 典型强项 | TSG 的取舍 |
|---|---|---|
| LiteLLM 类模型网关 | provider 覆盖与生态成熟 | 不拼生态广度；主打零依赖单文件、防护默认开、本地优先 |
| New API / One API 类分发平台 | 计费与多租户运营链路 | TSG 不是 API 转售平台，计费不是核心 |
| 本地运行时（Ollama / LM Studio）+ WebUI | 装了就能用 | 它们是运行时与界面，TSG 是前面的治理入口 |
| 通用安全代理/WAF | 规则与流量治理成熟 | TSG 把 AI 协议、语义分级、审计链与 MCP 接在一处，但仍是单机优先的小工程 |

占的生态位：**零配置 + 单文件 + 防护默认开 + 本地优先 + MCP 即插即护**。

## 🤝 如果你愿意帮一把

这个项目真正的瓶颈不是钱，是没人帮我 review、没人帮我在真实机器上跑回归。**下面四件事，每一件都不需要你把任何凭证交给我**：

1. **用你自己的 agent 跑一遍回归。** `git clone` 后跑 `go test -race ./...`，失败就把输出贴成 issue。
2. **装一次，报告卡在哪。** 尤其 Windows ARM64 和 Android——我手上没那些机器，你说一句"第 3 步失败"比我猜十次有用。
3. **把闲置的 agent / 模型额度花在这个仓库上。** 比如给 `dynadef` 的影子规则补 body 扫描测试，或给 `semanticguard.go` 补一个用例。不用转赠账号、不用给我 key。
4. **最强的一种：打脸。** 上面说能挡的，你绕一个给我看。**被证伪一次，这个项目就结实一分。**

发现问题、想骂人、想合作，都可以直接发邮件：**q17364012840@hotmail.com**。安全问题请先看 [SECURITY.md](SECURITY.md)，别在 issue 里贴可利用细节。

## 👤 作者

<!-- AUTO:STAGE:BEGIN -->
**作者情况**：小学生（六年级），2015 年生（约 11 岁），2027 年 9 月升初中。
<!-- AUTO:STAGE:END -->

一个人写，一个人测，一个人发版，所以开发速度受上课和作业限制，**这不是卖点，是约束**。能给的承诺只有一条：每个版本都在 `check.sh --attacks` 全绿之后才推 main；做不到的地方会写进上面的边界表，不装成已完成。

> 这段学段声明由 `scripts/auto-maintain.py` 维护——到 2027 年 9 月它会自己把"小学生"改成"初中生"。

## 📚 文档

- [docs/INDEX.md](docs/INDEX.md) —— 先看这份：哪些文档是权威、哪些只是历史
- [docs/spec/](docs/spec/README.md) —— 架构、代码、安全、测试、发布、审计六份规范 + [机器事实表](docs/spec/_facts.md)
- [docs/api-reference.md](docs/api-reference.md) / [docs/API_ROUTES.md](docs/API_ROUTES.md) —— 204 条路由的叙述版与清单
- [docs/AV_COMPAT.md](docs/AV_COMPAT.md) —— 杀软误报的成因与处置
- [SECURITY.md](SECURITY.md) —— 漏洞披露与安全边界
- [COMPARISON.md](COMPARISON.md) / [COMPATIBILITY.md](COMPATIBILITY.md)
- [VERSIONING.md](VERSIONING.md) —— 版本规则与逐版记要
- [deploy/](deploy/) —— systemd / Docker / K8s / LaunchDaemon

## 📄 许可证

[MIT](LICENSE)。拿去用、拿去改、拿去卖；只求别把核心防护那层削掉——那是它唯一不会撒谎的部分。

<div align="center">

🛡️ **TarsSecureGuard —— 你的 AI 安全带。解压即用，防护常驻。**

<sub>Go 单文件、零依赖、12.3 MB，写完作业才发的版。</sub>

</div>