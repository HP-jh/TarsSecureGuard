🌐 **多语言版本**：[🇨🇳 简体中文](README.md) · [🇺🇸 English](README.en.md) · [🇷🇺 Русский](README.ru.md) · [🇸🇦 العربية](README.ar.md) · [🇫🇷 Français](README.fr.md) · [🇯🇵 日本語](README.ja.md) · [🇰🇷 한국어](README.ko.md)

---

<div align="center">

# 🛡️ TarsSecureGuard

### AI 时代的路由器，自带安全带

<p>
<b>解压即用</b> · <b>核心防护不可关</b> · <b>零依赖</b> · <b>七平台</b> · <b>连一切</b>
</p>

<p>
左边接 <b>13 种 AI 客户端</b>，右边接 <b>24 家云端模型 + 7 种本地推理运行时</b>，<br/>
中间是统一的路由、限流、审计和两层防护——第二层目前只负责记录，下面写清楚了。
</p>

<img alt="Version" src="https://img.shields.io/badge/version-4.3.0-success">
<img alt="Go" src="https://img.shields.io/badge/Go-1.23-00ADD8?logo=go&logoColor=white">
<img alt="Deps" src="https://img.shields.io/badge/dependencies-0-brightgreen">
<img alt="Providers" src="https://img.shields.io/badge/providers-24%20cloud%20%2B%207%20local-blue">
<img alt="Platforms" src="https://img.shields.io/badge/platforms-7%20targets-blueviolet">
<img alt="Tests" src="https://img.shields.io/badge/tests-race%20green">
<img alt="License" src="https://img.shields.io/badge/license-MIT-orange">
<img alt="Binary" src="https://img.shields.io/badge/binary-10%20MB%20single%20file-informational">

</div>

---

> ### 📌 先说两件容易误解的事
>
> **一、版本号。** 号段曾自己打起来：对外到 v4.46.0，代码停在 4.36.1，徽章停在 4.7.7，六种语言停在 3.7.0。现在统一 **v4.3.0**，**只是号段重置，能力没回退**。
>
> **二、README 和代码打架时，以代码为准。** 下面每一条能力我都标了它到底"写到什么程度"，吹过头的部分单独列在[《真实边界》](#-真实边界先说做不到的)里。写这份文档的人和写代码的人是同一个，所以我不打算骗你。

---

## 🎯 它到底解决什么问题

你装了 Ollama，又装了 LM Studio，还想用云端 GPT；Cursor、Cline、Claude Desktop 每个都要单独配 base URL 和 key；某个客户端不支持某个协议，某个模型又只在这个工具里能用。**你的 AI 生态像一间没有配电箱的房子，每个插座自己拉一根线。**

TarsSecureGuard 是那台配电箱：客户端接进来，模型接出去，中间统一限流、统一审计、统一防护。

```
不用 TSG：  N 个客户端 × M 个模型 × 3 种协议 = 你今晚别睡了
用   TSG：  N 个客户端 → [ 一个 OpenAI 兼容端点 ] → M 个模型
                              ↑ 安全链在这里，绕不过去
```

---

## ✨ 五个确实能跑起来的特点

### 1️⃣ 防护有两道，但第二道现在是记录仪

**第一重：`waf.go`（真拦）** —— 硬编码在 `gatewayMiddleware` 里，命中就 403，配置和 API 都关不掉：

- 6 条正则规则：路径穿越 / 命令注入 / SQL 注入 / XSS / Prompt 注入 / PII
- 扫描器 UA 黑名单（sqlmap、nikto、nuclei、ffuf…）
- 敏感路径探测（`/.env`、`/.git`、`/wp-admin`、`/actuator`…）
- Host 与全请求头 CRLF/NULL 注入、`Content-Length + Transfer-Encoding` 走私、异常 HTTP 方法、请求体上限
- 三维令牌桶限流 + 命中后 IP 信誉扣 −30 并进封禁

**第二重：`dynadef.go` 影子流水线（只记不拦）** —— 它跑在第一重**之前**，是我按“还没上报的候选规则先观察”的想法加的：

- 默认只有 2 条规则：`UNION SELECT`、`<script`，字面 `strings.Contains` 匹配
- 命中只写一条 `SHADOW_HIT` 审计，**不阻断、不改响应**
- 而且它的 `readBodyString()` 直接返回 `r.URL.RawQuery`，源码注释写着“不从 body reader 读取”——所以它实际扫的范围是**查询串 + UA**，请求体根本没进扫描

**还有第三份，但那不是防线**：`kingdom/phylum/protectiva/classis/appsecurity/ordo/waf/waf.go` 里另有一个 107 行的 `Engine`，看着挺像回事——但它被 `NewEngine([]waf.Rule{}, "normal")` 以**空规则**创建，`protectiva.NewEngine` 在整个仓库里**从未被调用**，而且 `CheckRequest` 每次请求都 `regexp.MustCompile` 一遍规则串。它是分类学撑起来的脚手架，先摆在那。

**结论**：真能拦住你的只有第一重；第二重是“预备役”，有观察价值、没有防护价值。之前那版 README 只写了一道，是我漏读了 `dynadef.go`——现在补上，并且如实说它没上膛。

顺便说清第一重自己也有的边界：**它是正则匹配，不是流量学习。** `normal` 模式只扫路径和查询串，请求体只扫工具端点；聊天正文只在 `strict` 模式下才全扫——因为 strict 会误报，比如你正常讨论 XSS 就被拦。想绕过，改个编码、换个同义词，概率不小。**这也是我把它写成“规则型”而不是“AI 防护”的原因。**

### 2️⃣ 审计链能验，不只是能看

普通网关的"审计日志"= 一个 txt，谁都能改。TSG 的是**哈希链**：每条带 `prevHash + SHA-256`，按天切文件，重启自动续链，一个请求就能全链重算。

```bash
GET /api/admin/audit/verify?date=2026-11-28
→ {"total": 1841, "intact": true}
# 中间任何一条被改、被删、被插，报出断在第几条
```

日志是"我说发生过"，哈希链是"能证明发生过"。
**但它的边界也得说**：链头没有外部锚点，谁有写权限就能把整条链重算一遍，你不会发现。这需要 admin key 签名或把链头哈希发到外部，目前还没做。

### 3️⃣ 一个二进制，长出不同的手脚

`LangProbe` 启动时并发探测本机有什么运行时（bash / pwsh / Python / Node…），为每个模块挑最合适的实现：Windows 上用 PowerShell 管防火墙，Linux 上用 Python 跑外部判定，都没有就退回纯 Go，并打印"装这个能解锁什么"。

同一份 10 MB 二进制，在你电脑上和在我电脑上干的活可以不一样——**但它始终是零依赖、拷到 U 盘就能跑的那个文件。**

### 4️⃣ 代码有分类学，不是一堆文件

`kingdom/` 按**界 → 门 → 纲 → 目 → 科 → 属 → 种**七层组织，好处很实际：**职业 → 防护策略自动映射**，新增模块时知道该挂哪根树枝，而不是往 `utils/` 里一丢。（代价就是上一条里那个“零规则 WAF 引擎”——先建了房子，人还没搬进去。）

### 5️⃣ 连不上也给方案

对接生态最难的不是"能连的"，是"连不上的没人管"。仓库有一份 [暂不可连接清单](docs/v3.2.0-unconnectable.md)，每家附对接方案草稿；三种接入模式：`embed` / `federate` / `wrap-cli-as-mcp`。

**新增一家 provider = 往 `providers/` 放一个 JSON。核心代码一行不动。**

---

## 🧪 真实边界（先说做不到的）

这一段是我最不想写、但最该写的。**以下每一条都是当前代码的实际状态，不是规划。**

| 你可能以为 | 实际是 |
|---|---|
| **两层 WAF 是双保险** | 第二层是影子规则，只写 `SHADOW_HIT` 审计、不阻断；只扫查询串和 UA，请求体根本不看。默认两条关键字规则。**真实防护只有一层。** |
| **蜜令牌陷阱 / 解码扰动池在保护你** | 代码在，但 `injectHoneyToken`、`checkHoneyToken` 全仓无人调用，`perturbDecode` 只在未接线的 `dynadefMiddleware` 和测试里跑——**生产链路没接**。真正生效的只有蜜罐路由（`/admin.php`、`/.env` 等，延迟 2 秒）。 |
| **语义防护默认开着、能挡灰区** | `semanticGuard` 默认开启，但需要你自己配本地小模型引擎（`semantic_guard.engine_url`）。**没配引擎时，灰区请求一律 503**（fail-close，字面意义的宁可不让用）。新机器上要么接引擎，要么把这个模块关掉——关了静态 deny 规则仍生效。 |
| **WAF 能挡 SQLi / XSS** | 第一重只在 `strict` 模式扫聊天正文；`normal`（默认）只扫路径和工具参数。正则能挡脚本小子，挡不住认真的人。 |
| **PII 全自动脱敏** | 6 类正则（信用卡/SSN/邮箱/手机号/身份证/IPv4）+ 对 JSON 响应做替换。够用，但正则漏掉的格式它也不知道。 |
| **31 家 provider 都验证过** | 31 份档案 = 24 云 + 7 本地，**我实机跑通过的只有一小部分**（DeepSeek、Qwen、豆包、Ollama、LM Studio 这几家常测）。其余是照官方文档写的，能不能通看你运气和我的文档。 |
| **七平台都一样好用** | Linux / macOS / Windows x64 是正经支持；Windows ARM64 和 Android（Termux）是"能编出来、能启动"，离"好用"还有距离。 |
| **有 SLA、有客服** | 没有。发版节奏跟着我的作业量走，见下面的作者说明。 |
| **仓库干净** | 还没到。`config.json` 里还躺着我本机的 `D:\AI-Tools`、`C:\Users\user\...` 路径，下个版本清掉。 |

**这么写不是自毁招牌。** 安全类项目的口碑不是靠"我全都能"，是靠"我说能的就是真的"。一个还在上小学的人写的东西，最值钱的部分恰恰是肯承认哪里薄。

---

## 🧱 能力清单（v4.3.0，带实现程度）

| 域 | 有什么 | 程度 |
|---|---|:---:|
| **第一重 WAF** | 6 条正则、扫描器 UA、敏感路径、头注入/走私检测、方法白名单、限流、IP 信誉 | 已实现，**会拦** |
| **第二重影子扫描** | 2 条关键字规则 + `SHADOW_HIT` 审计 | 已实现，**只记不拦、不扫 body** |
| **动态防护** | 蜜罐路由（生效）、蜜令牌注入/校验、解码扰动池（未接线） | 部分生效 |
| **语义护栏** | 静态 deny/allow + 灰区送本地小模型 + 单向合并 + 指纹缓存 + 单 IP 配额 | 已实现，**需自备引擎** |
| **审计治理** | 哈希链审计 v2（跨天续链/全链验证/租户行级过滤）、共享记忆三层命名空间、OAuth/OIDC（PKCE + 标准库验签）、配置回滚 | 已实现，链头无外部锚点 |
| **连接** | 31 份 provider 档案（24 云 + 7 本地）、custom 模板、模型别名、协议翻译、粘性路由、熔断降级、两级缓存 | 已实现，覆盖不均 |
| **体验** | 5 种职业一键配置、中文面板、i18n、桌面客户端、三站 | 已实现 |
| **工程** | 零第三方依赖、纯静态、安装器 SHA256 校验、panic recovery、fuzz、soak、`-race` | 已实现 |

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

> ⚠️ **两件事先做**：① 把 `config.json` 的 `security.apiKey` 从 `CHANGE-ME-GENERATE-UUID` 改掉；② 决定 `semanticGuard` 是接引擎还是关掉，否则聊天会 503。
> 端口：管理 `18889`，本地模型 `18890`。MCP 接入：`./tarssecureguard --mcp-stdio`。

---

## 🥊 和谁比

最大对手 **LiteLLM**，国内 **New API / One API**，本地优先 **OmniRoute**。逐项见 [COMPARISON.md](COMPARISON.md)。

| 对手 | 强项 | 它不干的事 |
|---|---|---|
| LiteLLM | provider 覆盖最广、生态成熟 | Python + Postgres + Redis，整套近 1GB；安全不是默认卖点 |
| New API / One API | 国产模型全、计费链路完整 | 定位是 API 转售运营，要 MySQL + Redis |
| OmniRoute | local-first、多路由 | 偏聚合路由，安全治理不是核心 |
| Ollama / LM Studio + OpenWebUI | 装了就能用 | 它们是**运行时**，不是治理网关 |

**打法**：不拼 provider 数量，占一个被忽视的生态位——**零配置 + 单文件 + 防护默认开 + 本地优先 + stdio 即插即护**。

## 🏰 护城河（也说说哪里还不够）

1. **工程简洁层**：零依赖、单文件、七平台。能抄，但要长期克制。
2. **安全知识层**：特征、灰区判定、误报率调优——样本越多规则越准。
3. **信任层**：安全产品的最后壁垒是"没出过事"。

> **诚实判断**：功能层面可被复制，护城河还在挖。**现在唯一真实的优势是"没人有动力抄一个小孩写的单文件网关"**——这既是优势，也是它随时可能被超过的原因。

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
- **为什么测试这么多？** 因为我没有第二个人帮我 review，只能让测试盯着我。

缺点直说：没有社区运营、没有客服、没有 SLA；Windows ARM64 和 Android 只是"能跑"。

> 这段文字由 `scripts/auto-maintain.py` 维护——到 2027 年 9 月它会自己把"小学生"改成"初中生"，连年级和语气一起换。

---

## 🤝 如果你愿意帮一把（不需要给我任何密钥）

说实话：**现在这个项目真正的瓶颈不是钱，是没人帮我 review、没人帮我在真实机器上跑回归。** 而我写代码已经离不开 AI agent 了——它能读代码、能提 PR，但它读不到你的电脑。

所以下面这四件事，**每一件都不需要你把任何凭证交给我**：

1. **用你自己的 agent 跑一遍回归。** 在你机器上 `git clone` 后跑 `go test -race ./...`，失败就把输出贴成 issue。你的额度、你的环境，结果公开。
2. **装一次，报告卡在哪。** 尤其 Windows ARM64 和 Android——我手上没有那些机器，你说一句"第 3 步失败"比我猜十次有用。
3. **把你闲置的 agent / 模型额度花在这个仓库上。** 让 agent 读 `dynadef.go` 把影子规则接到 body 扫描上，或者给 `semanticguard.go` 补一个测试。不用转赠账号、不用给我 key，你在自己环境里跑完把 PR 或 issue 丢过来就算帮了大忙。
4. **最强的一种：打脸。** README 里写了能挡的东西，你绕一个给我看。**被证伪一次，这个项目就结实一分。**

至于我为什么不直接开口要赞助或要密钥：一是我没资格拿别人的凭证，二是这东西现在缺的是时间和一双外部的眼睛，不是钱。

---

## 📚 文档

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

<sub>10 MB，零依赖，写完作业才发的版。README 说得比代码好听的地方，已经在《真实边界》里认了。</sub>

</div>
