🌐 **多语言版本**：[🇨🇳 简体中文（完整版）](README.md) · [🇺🇸 English（摘要版）](README.en.md) · [🇯🇵 日本語（概要版）](README.ja.md) · [🇰🇷 한국어(요약)](README.ko.md) · [🇫🇷 Français（résumé）](README.fr.md) · [🇷🇺 Русский（кратко）](README.ru.md) · [🇸🇦 العربية（ملخص）](README.ar.md)

---

<div align="center">

# 🛡️ TarsSecureGuard

### AI 时代的路由器，自带安全带

<p>
<b>解压即用</b> · <b>核心防护不可关</b> · <b>零依赖</b> · <b>七平台</b> · <b>连一切</b>
</p>

<p>
左边接 <b>13 种 AI 客户端</b>，右边接 <b>24 家云端模型 + 7 种本地推理运行时</b>，<br/>
中间是一套密度很高的防护链：<b>行数、路由、审计动作、测试函数全部由脚本现场统计</b>，<br/>
全部塞进一个 <b>10 MB、零第三方依赖</b>的单文件里。
</p>

<img alt="Version" src="https://img.shields.io/badge/version-5.5.25-success">
<img alt="Go" src="https://img.shields.io/badge/Go-1.23-00ADD8?logo=go&logoColor=white">
<img alt="Deps" src="https://img.shields.io/badge/dependencies-0-brightgreen">
<img alt="Providers" src="https://img.shields.io/badge/providers-24%20cloud%20%2B%207%20local-blue">
<img alt="Platforms" src="https://img.shields.io/badge/platforms-7%20targets-blueviolet">
<img alt="Tests" src="https://img.shields.io/badge/tests-check.sh%20%2F%20race%20green">
<img alt="License" src="https://img.shields.io/badge/license-MIT-orange">
<img alt="Binary" src="https://img.shields.io/badge/binary-10%20MB%20single%20file-informational">

</div>

---

> ### 📌 先说两件容易误解的事
>
> **一、版本号。** 号段曾自己打起来：对外到 v4.46.0，代码停在 4.36.1，徽章停在 4.7.7，多语言版停在 3.7.0，后来统一到 v4.3.0。v5.0.0 是实打实的能力升级（统一策略入口、资源沙箱、智能体循环、Mesh 内核、工具白名单），不是又一次改号。
>
> **二、下面每条能力都标了实测状态。** 没做到的地方我不藏，单独列在[《能力边界》](#-能力边界对账表)里。写这份文档的人和写代码的人是同一个，吹了也没人信。

---

> **v5.4 的产品主线**：安全是底座，不再占满首屏。管理台按「总览 → 对话 → 连接 → 策略 → 网络 → 安全与审计 → 设置」组织；组网与资源调度单独成「网络」，没实现的功能明确标“规划中”，不伪装成可用。
>
> 已落地：`main.go` 从 977 行降到 37 行；`internal/mesh` 提供签名能力卡、任务信封与单机 DRF 调度内核；跨机传输与 Rust sidecar 仍按规划推进。

## 🎯 它到底解决什么问题

你装了 Ollama，又装了 LM Studio，还想用云端 GPT；Cursor、Cline、Claude Desktop 每个都要单独配 base URL 和 key；某个客户端不支持某个协议，某个模型又只在这个工具里能用。**你的 AI 生态像一间没有配电箱的房子，每个插座自己拉一根线。**

TarsSecureGuard 是那台配电箱。

```
不用 TSG：  N 个客户端 × M 个模型 × 3 种协议 = 你今晚别睡了
用   TSG：  N 个客户端 → [ 一个 OpenAI 兼容端点 ] → M 个模型
                              ↑ 防护链在这里，绕不过去
```

---

## ✨ 九个别处不太有的特点

### 1️⃣ WAF 密度高：在 10 MB 单文件里，这套检查算厚

`waf.go` 里同时跑着这些，命中就 403，配置和 API 都关不掉：

- 6 条正则规则：路径穿越 / 命令注入 / SQL / XSS / Prompt 注入 / PII
- **扫描器指纹**：sqlmap、nikto、nuclei、ffuf、32 类渗透工具 UA，带命中缓存（4096 条）
- **敏感路径探测**：`/.env`、`/.git`、`/wp-admin`、`/actuator`、`/proc/` 等 30 种，自己面板路由单独豁免
- **协议层异常**：Host/全头 CRLF-NULL 注入、`CL + TE` 请求走私、TRACE 类异常方法、请求体上限
- **请求体结构化扫描**：工具端点扫参数、chat 端点只扫 `messages[].content`（只扫用户那句话，不扫闲聊历史——这是故意的，为了压误报）
- **命中联动**：IP 信誉 −30 → 进封禁 → 按防火墙档位施加封禁副作用 → syslog → SSE 实时推送到面板

性能上也不是拍脑袋写的：ASCII 触发字节预筛（纯中文正文直接跳正则）+ 规则合并成一条 alternation + UA 结果缓存。**这是“低误报、低开销、能长期开着”的写法，不是把正则堆一起就完事。**

边界说清楚：它是规则型，`normal` 默认不扫聊天正文；`strict` 才全扫且会误报。**挡脚本小子和暴力扫描绰绰有余，挡定向构造的人得靠后面几层。**

### 2️⃣ 防护不止一层：影子扫描、蜜罐、解码扰动

- **影子流水线**（`dynadef.go`）：跑在正式 WAF **之前**，命中只写 `SHADOW_HIT` 审计、不阻断。它的价值不是拦，是**用零误报成本攒证据**，再决定要不要提升成硬规则。现在扫查询串 + UA + **完整请求体**（读出后 `NopCloser` 回填，不破坏下游扫描）。
- **蜜罐路由**：`/admin.php`、`/wp-login.php`、`/.env`、`/config.json` 一律假 200 + 2 秒延迟，拖死扫描器。这条已上线生效。
- **解码扰动池**：URL / base64 / HTML 实体多轮解码，专门嗅编码绕过，随影子流水线一起跑（扰动审计 `PERTURB_DECODE`）。
- **tripwire 入站/出站扫描**（`tripwire/`，1770 行独立子包）：入站拦 prompt 注入（高危即 403 + 信誉扣分），出站拦模型输出的数据渗漏（命中不回显）。已接入 `handleChat` 主链，`config.json` 顶层 `tripwire.enabled` 可关（默认开）。

### 3️⃣ 审计链能验，不只是能看

普通网关的"审计日志"= 一个 txt，谁都能改。TSG 的是**哈希链**：每条带 `prevHash + SHA-256`，按天切文件，重启自动续链，一个请求就能全链重算。

```bash
GET /api/admin/audit/verify?date=2026-11-28
→ {"total": 1841, "intact": true}
# 中间任何一条被改、被删、被插，报出断在第几条
```

日志是"我说发生过"，哈希链是"能证明发生过"。全仓 **99 类审计动作**，从 `WAF_BLOCK` 到 `POLICY_VIOLATION` 到 `MODULE_TOGGLE`，统一进链。

### 4️⃣ 语义护栏：宁可把你拦在门外，也不放行半句可疑话

`semanticguard.go` 是我最喜欢的一个模块，因为它把“安全”写成了不客气的逻辑：

- 静态 deny 规则（越狱、身份覆盖、危险命令）**AI 不可推翻**；
- 灰区才送本地小模型判定，引擎挂了直接 **503**，绝不放行；
- **“AI 只能加严”单向合并**：AI 想把 block 改成 allow，会直接写一条 `POLICY_VIOLATION` 审计。

代价是很硬：**没配引擎时，灰区请求全部 503**。新机器上要么接一个 0.5B–1.5B 的小模型，要么把这个模块关掉（静态 deny 仍生效）。这不是 bug，是我选错的默认值——见边界表。

### 5️⃣ 一个二进制，长出不同的手脚

`LangProbe` 启动时并发探测本机运行时（bash / pwsh / Python / Node…），为每个模块挑最合适的实现：Windows 上 PowerShell 管防火墙，Linux 上 Python 跑外部判定，都没有就退回纯 Go，并打印“装这个能解锁什么”。

同一份 10 MB 二进制，在你电脑上和在我电脑上干的活可以不一样——**但它始终是零依赖、拷到 U 盘就能跑的那个文件。**

### 6️⃣ 代码有分类学，不是一堆文件

`kingdom/` 按**界 → 门 → 纲 → 目 → 科 → 属 → 种**七层组织，33 个分类节点。好处很实际：**职业 → 防护策略自动映射**，新增模块时知道该挂哪根树枝，而不是往 `utils/` 里一丢。

（代价是有些枝子上先挂了空壳——比如那个零规则未接线的 WAF 引擎，已写在边界表里。）

### 7️⃣ 连接广度：13 客户端 × 31 家 provider，一行 stdio 即插即护

- **31 份 provider 档案**（24 云 + 7 本地），加一家 = 放一个 JSON，核心代码不动；
- 协议翻译（Anthropic / Gemini 透传）、模型别名、熔断降级、两级缓存、连接池；
- `--mcp-stdio` 注册一条命令，就能让任意支持 MCP 的 agent 用上全套受防护工具。

### 8️⃣ 工程密度：零依赖不是口号，是能数的

- **行数、文件数、路由数、测试函数**见 [docs/spec/_facts.md](docs/spec/_facts.md)，由 `scripts/spec-facts.sh` 现场统计；`go.sum` 是空的（真的零第三方依赖）；
- 纯静态编译，七个产物，安装器带 SHA256 校验；
- **实验线不混进主二进制**：`crownext/`（agent 网格 / MCP 服务端 / 威胁建模 / 保险库）拆成独立 module，主二进制 `go list -deps .` 不含 crownext；但整仓 `go build ./...`、Android 与 demo 命令仍会编译它——边界写在架构规范里，不写成“整仓默认不参与构建”；
- **零引用代码一律不留**：这一版删掉了 `kingdom/phylum`（1517 行）、`internal/errors`（199 行）、`internal/pipeline`（1013 行）和 20 个从未被调用过的函数——**不被调用的代码不该出现在能力清单里**，能数的才算；
- panic recovery 全覆盖、fuzz、8 小时 soak、每个版本回归测试。

### 9️⃣ 治理与观测：小东西也按正经产品做

RBAC 角色×端点矩阵、租户/用户/组三层日配额、OAuth2 + PKCE（标准库验签）、租户行级审计过滤、Prometheus 指标、6 种语言 i18n、中文管理面板、桌面客户端。

### 🔟 智能体面：可执行，但每一步都要先声明

给 agent 用的那层不是"给它一个 shell"，而是**先批准、再执行、可追溯**：

```bash
# 1) 声明意图，换一张能力令牌（5 分钟有效，绑定 用户+角色+命令+意图）
POST /api/agent/intent  {"cmd":"kb.add","intent":"记录本次审计结论"}
→ {"cap_token":"...", "jti":"...", "expires_in":300}

# 2) 带声明与令牌执行；没声明、没令牌、令牌对不上，一律 403 并写审计
POST /api/agent/shell   {"cmd":"kb.add","args":[...],"intent":"...","cap_token":"..."}
→ {"ok":true, "out":{...}, "trail":["schema:ok","trust:ok","rate:ok","inject:ok","semantic:ok","policy:ok"]}
```

- **六层闸门**：schema 校验 → 信任级白名单 → 限流 → 注入预过滤 → 语义门控 → 政策匹配。全部本地字符串与表查找，**实测平均 2.4µs**（验收线 1ms）；
- **信任级三分**：`agent` 只能写知识库 L1，`verifier` 显式只读（写类命令在信任层就被拒），`admin/global_admin` 才有特权命令；
- **注入有防线**：知识库是长期记忆，写进去的内容将来会被重新喂给模型，所以写入载荷要过指令劫持语预过滤，还要过"凭据不得入库"的政策；
- **令牌可吊销**：`GET /api/admin/agent/tokens` 看在场令牌，`POST /api/admin/agent/tokens/revoke` 按 jti / 按用户 / 全部吊销，立即生效；
- **审计分得出谁在干活**：每条调用带 `actor` 与 `phase`（`produce` / `verify`），验证调用和产出调用不会混成一条线。

---

## 🧪 能力边界对账表

写在这里的不是“未来规划”，是**当前代码的实测状态**。这张表存在的意义：你信上面九条的时候，知道它们各自的分量。

| 你可能以为 | 实际是 |
|---|---|
| **两层 WAF 叠着，双保险** | 第一重（`waf.go`）会拦；第二重（影子流水线）只写审计、不阻断（这是设计而非缺陷：它负责攒误报证据）。它现在扫 query + UA + body，但**真阻断只有一层**。 |
| **蜜令牌在保护你** | v5.0 起 `injectHoneyToken`（注入 HTML）与 `checkHoneyToken`（网关中间件校验）两头都已接线：抓取回传者会在中间件被标记并联动 IP 信誉。 |
| **mTLS 默认开着** | 恰相反：只在 `config.mtls.enabled=true` **且**证书文件齐备时才切 TLS 监听，否则保持回环 HTTP。默认部署形态不会被意外改变。 |
| **语义防护开箱就能挡** | 需要自备本地小模型引擎；没配时灰区一律 503。这是默认值选错，不是能力缺失。 |
| **31 家 provider 都跑通了** | 实机常测的是 DeepSeek、Qwen、豆包、Ollama、LM Studio 这几家，其余按官方文档写、待验证。 |
| **七平台一样好用** | Linux / macOS / Windows x64 正经支持；Windows ARM64、Android（Termux）是能编能启，离好用有距离。 |
| **哈希链不可伪造** | 链头无外部锚点，有写权限的人可整链重算。要外部签名或把链头哈希外发才行，未做。 |
| **有 SLA / 有客服** | 没有。发版跟着我的作业量走。 |
| **仓库干净** | `config.json` 里还躺着我本机的 `D:\AI-Tools` 路径，下版清。 |

> 这行字不是我谦虚：**一个安全工具最值钱的是“它说自己能干什么”，不是“它说自己什么都能”。**

---

## 🚀 三分钟跑起来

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

> ⚠️ **两件事先做**：① 把 `security.apiKey` 从 `CHANGE-ME-GENERATE-UUID` 改掉；② 决定 `semanticGuard` 是接引擎还是关掉，否则聊天会 503。
> 端口：管理 `18889`，本地模型 `18890`。MCP：`./tarssecureguard --mcp-stdio`。

---

## 🥊 和谁比

最大对手 **LiteLLM**，国内 **New API / One API**，本地优先 **OmniRoute**。逐项见 [COMPARISON.md](COMPARISON.md)。

| 对手 | 强项 | 它不干的事 |
|---|---|---|
| LiteLLM | provider 覆盖最广、生态成熟 | Python + Postgres + Redis，整套近 1GB；安全不是默认卖点 |
| New API / One API | 国产模型全、计费链路完整 | 定位是 API 转售运营，要 MySQL + Redis |
| OmniRoute | local-first、多路由 | 偏聚合路由，安全治理不是核心 |
| Ollama / LM Studio + OpenWebUI | 装了就能用 | 它们是**运行时**，不是治理网关 |

**打法**：不拼 provider 数量，占一个被忽视的生态位——**零配置 + 单文件 + 防护默认开 + 本地优先 + stdio 即插即护**。别人要部署三件套才能拿到的东西，你解压就有。

## 🏰 三层护城河

1. **工程简洁层**：零依赖、单文件、七平台、140 个路由一个进程。能抄，但要长期克制。
2. **安全知识层**：注入特征、灰区判定、扫描器指纹、误报调优。样本越多规则越准，且这些样本不会开源给对手。
3. **信任层**：安全产品最后的壁垒是“没出过事”。

> **诚实判断**：功能层面可被复制，护城河还在挖。真正的宽度看三个变量：采用量带来的防御数据、stdio 分发飞轮、长期无事故记录。

## 💎 社区版 vs 订阅版

社区版 **免费、MIT**；订阅版买的是省心和持续更新。

| 能力 | 社区版 | 订阅版 |
|---|:---:|:---:|
| 网关 / 模型 / 安全全套 / 七平台产物 | ✅ | ✅ |
| 一键更新包、规则库优先更新、离线评测调优 | — | ✅ |
| 私有化 / 内网合规部署、SLA | — | ✅ |

---

## 👤 作者

<!-- AUTO:STAGE:BEGIN -->
**作者情况**：小学生（六年级），2015 年生（约 11 岁），2027 年 9 月升初中。
写这套东西的时候还在背课文，代码是放学后写的；如果某个功能忽然变慢了，大概率是我期中考。
<!-- AUTO:STAGE:END -->

一个人写，一个人测，一个人发版。所以：

- **为什么零依赖？** 不是设计洁癖，是我不敢保证三年后还记得怎么装依赖。
- **为什么单文件？** 换个电脑解压就跑，别让我妈帮我配环境。
- **为什么测试这么多？** 因为我没有第二个人帮我 review，只能让一整套测试和门禁盯着我。

缺点直说：没有社区运营、没有客服、没有 SLA；Windows ARM64 和 Android 只是“能跑”。

> 这段文字由 `scripts/auto-maintain.py` 维护——到 2027 年 9 月它会自己把“小学生”改成“初中生”，连年级和语气一起换。

---

## 🤝 如果你愿意帮一把（不需要给我任何密钥）

现在这个项目真正的瓶颈不是钱，是没人帮我 review、没人帮我在真实机器上跑回归。而我写代码已经离不开 AI agent 了——它能读代码、能提 PR，但它读不到你的电脑。

下面四件事，**每一件都不需要你把任何凭证交给我**：

1. **用你自己的 agent 跑一遍回归。** `git clone` 后跑 `go test -race ./...`，失败就把输出贴成 issue。你的额度、你的环境、结果公开。
2. **装一次，报告卡在哪。** 尤其 Windows ARM64 和 Android——我手上没那些机器，你说一句“第 3 步失败”比我猜十次有用。
3. **把闲置的 agent / 模型额度花在这个仓库上。** 比如把 `dynadef` 的影子规则接到 body 扫描、或给 `semanticguard.go` 补一个测试。不用转赠账号、不用给我 key，跑完把 PR 或 issue 丢过来就算帮了大忙。
4. **最强的一种：打脸。** 上面说能挡的，你绕一个给我看。**被证伪一次，这个项目就结实一分。**

至于为什么不直接开口要赞助或要密钥：一是我没资格拿别人的凭证，二是这东西现在缺的是时间和一双外部的眼睛，不是钱。

---

## 📚 文档

- [docs/spec/](docs/spec/README.md) —— 架构、代码、安全、测试、发布、审计六份规范 + [机器事实表](docs/spec/_facts.md)
- [docs/audit/2026-11-29-full-repo-audit.md](docs/audit/2026-11-29-full-repo-audit.md) —— 全仓审计报告与整改批次
- [SECURITY.md](SECURITY.md) —— 漏洞披露与安全边界
- [CHANGES.md](CHANGES.md) —— 逐版本变更（含考古）
- [VERSIONING.md](VERSIONING.md) —— 号段规则与版本重置
- [kingdom/README.md](kingdom/README.md) —— 七层分类与职业映射
- [COMPARISON.md](COMPARISON.md) / [COMPATIBILITY.md](COMPATIBILITY.md)
- [docs/v3.2.0-connectivity.md](docs/v3.2.0-connectivity.md) —— 客户端与 provider 接入
- [docs/v3.2.0-unconnectable.md](docs/v3.2.0-unconnectable.md) —— 连不上的那批
- [docs/v3.2.2-governance.md](docs/v3.2.2-governance.md) —— 治理层
- [deploy/](deploy/) —— systemd / Docker / K8s / LaunchDaemon

## 📄 许可证

[MIT](LICENSE)。拿去用、拿去改、拿去卖；只求别把核心防护那层削掉——那是它唯一不会撒谎的部分。

<div align="center">

🛡️ **TarsSecureGuard —— 你的 AI 安全带。解压即用，防护常驻。**

<sub>Go 单文件、零依赖、10 MB 左右，写完作业才发的版。</sub>

</div>
