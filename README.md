🌐 **多语言版本**：[🇨🇳 简体中文](README.md) · [🇺🇸 English](README.en.md) · [🇷🇺 Русский](README.ru.md) · [🇸🇦 العربية](README.ar.md) · [🇫🇷 Français](README.fr.md) · [🇯🇵 日本語](README.ja.md) · [🇰🇷 한국어](README.ko.md)

---

<div align="center">

# 🛡️ TarsSecureGuard

### AI 时代的路由器，自带安全带

<p>
<b>解压即用</b> · <b>安全关不掉</b> · <b>零依赖</b> · <b>七平台</b> · <b>连一切</b> · <b>顺手把你别的 AI 工具也配好</b>
</p>

<p>
左边接 <b>13 种 AI 客户端</b>（Claude Desktop / Cursor / Cline / Continue / Windsurf / Codex CLI / Warp / Cody / JetBrains / Tabnine / Zed / Roo Code / VS Code Copilot）<br/>
右边接 <b>24 家云端模型 + 7 种本地推理运行时</b>（OpenAI / Anthropic / Gemini / DeepSeek / 通义 / 文心 / GLM / 豆包 / Kimi / MiniMax / 混元 / 星火 / Ollama / llama.cpp / vLLM …）<br/>
中间那层，WAF、语义防护、限流、IP 信誉、RBAC、哈希链审计、PII 脱敏，<b>全部强制开启，且不给你关的机会</b>。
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

> ### 📌 先说版本号这件事（因为不说你会困惑）
>
> 这个仓库的版本号曾经自己打起来了：对外号段一路跑到 v4.46.0，代码默认版本停在 4.36.1，README 徽章停在 4.7.7，还有 6 种语言停在 3.7.0——四个数字，四个版本，互相不认识。
>
> 现在统一收敛到 **v4.3.0（最新稳定版）**。**只是号段重置，能力一个没少，不代表功能回退。** 号段规则见 [VERSIONING.md](VERSIONING.md)，考古现场见 [CHANGES.md](CHANGES.md)。

---

## 🎯 它到底解决什么问题

你装了 Ollama，又装了 LM Studio，还想用云端 GPT；然后 Cursor、Cline、Claude Desktop 每个都要单独配一遍 base URL 和 key；某个客户端不支持某个协议，某个模型又只在这个工具里能用。**你的 AI 生态像一间没有配电箱的房子，每个插座自己拉一根线。**

TarsSecureGuard 就是那台配电箱：所有客户端接进来，所有模型接出去，中间统一限流、统一审计、统一防护。**它不生产模型，也不绑架客户端——它让每一个客户端都能安全地用上每一个模型。**

```
不用 TSG：  N 个客户端 × M 个模型 × 3 种协议 = 你今晚别睡了
用   TSG：  N 个客户端 → [ 一个 OpenAI 兼容端点 ] → M 个模型
                              ↑ 安全链在这里，绕不过去
```

---

## ✨ 六个别处不太有的特点

### 1️⃣ 安全不是开关，是地板

绝大多数网关：`security: true`，改一行配置就关了。
TSG：**Security Core 强制加载，代码里没有"关闭"这个分支**。

- **fail-close 铁律**：语义检测引擎挂了？直接 503，宁可不让用，也不放行。
- **"AI 只能加严"单向合并**：策略只允许变严格，想放宽得人来改，且留审计。
- **守门人**：工具执行前拦一道——安全配置禁改、敏感路径禁碰、高危操作两段确认。

> 换句话说：**这台网关的安全策略是水泥浇的，不是抽屉里的开关。** 这也是为什么它的护城河不在功能表上，在"从没出过事"的记录里。

### 2️⃣ 审计链能验，不只是能看

普通网关的"审计日志"= 一个 txt，谁都能改，改完你也不知道。
TSG 的是**哈希链**：每条带 `prevHash + SHA-256`，按天切文件，重启自动续链，一个 HTTP 请求就能全链重算。

```bash
GET /api/admin/audit/verify?date=2026-11-28
→ {"total": 1841, "intact": true}
# 中间任何一条被改、被删、被插，立刻报出断在第几条
```

日志是"我说发生过"，哈希链是"能证明发生过"。**差别在于后者可以拿去对质。**

### 3️⃣ 一个二进制，长出不同的手脚

`LangProbe` 在启动时 3 秒内并发探测本机有什么语言运行时（bash / pwsh / Python / Node…），然后**为每个模块挑最合适的实现**：Windows 上用 PowerShell 管防火墙，Linux 上用 Python 跑 ML 判定，都没有就退回纯 Go 内置实现，并打印一份"装这个能解锁什么"的清单。

同一份 10 MB 的二进制，在你电脑上和在我电脑上干的活可以不一样——**但它永远是零依赖、拷到 U 盘就能跑的那个文件。**

### 4️⃣ 代码有分类学，不是一堆文件

仓库按**界 → 门 → 纲 → 目 → 科 → 属 → 种**七层组织（`kingdom/`）：

```
界 Kingdom   TarsSecureGuard
└ 门 Phylum  防护 / 功能 / 前端 / 后端
  └ 纲 Class 网络 / 数据 / 应用 / 系统安全
    └ 目 Order  WAF / MCP 安全 / 审计链 / 动态防御
      └ 科 · 属 · 种  → 具体模块与策略实例
```

好处很实际：**职业 → 防护策略自动映射**。开发者默认重 MCP 安全，分析员默认重 PII 与导出审计，普通用户简化界面。新增模块时你知道它该挂在哪根树枝上，而不是往 `utils/` 里一丢。

### 5️⃣ 连不上也给方案

对接生态最难的不是"能连的"，是"连不上的没人管"。TSG 有一份 **[暂不可连接清单](docs/v3.2.0-unconnectable.md)**，每家附对接方案草稿；能接的三种模式：`embed`（开源库编进进程）、`federate`（远程服务反代）、`wrap-cli-as-mcp`（任意命令行零代码包装成 MCP）。

**新增一家 provider = 往 `providers/` 放一个 JSON。核心代码一行不动。**

### 6️⃣ 装完还顺手把你别的工具配了

它不只是网关，还是**配置器**：扫描本机已装的 OpenClaw / Continue / Aider / Cline / ZooCode / Codex CLI，一键生成"把该工具指向 TSG"的配置片段，复制粘贴完事。目标全是 MIT / Apache 生态，**零 GPL 污染**。

---

## 🧱 完整能力清单（v4.3.0）

| 域 | 有什么 |
|---|---|
| **安全核心** | WAF（穿越/注入/SQLi/XSS/Prompt 注入/PII）、语义分级 fail-close、三维令牌桶限流、IP 信誉、RBAC、mTLS、SSRF 五红线、CSP 自动生成、6 项安全响应头、tripwire、防自关保护 |
| **审计治理** | 哈希链审计 v2（跨天续链/全链验证/租户行级过滤）、共享记忆三层命名空间、共享信息知识条目、OAuth/OIDC（PKCE + 标准库验签）、配置回滚 |
| **连接** | 31 份 provider 档案（24 云 + 7 本地）、custom 协议模板、模型别名、协议翻译（Anthropic/Gemini 透传）、粘性路由、熔断降级、两级缓存、连接池 |
| **体验** | 5 种职业一键自动配置（模块/参数/记忆/模型矩阵/预热）、中文管理面板、i18n、桌面客户端、官方三站（介绍/下载/性能监控） |
| **工程** | 零第三方依赖、纯静态七平台、安装器 SHA256 校验、panic recovery、Go fuzzing、8 小时 soak、每版本回归测试、`-race` 全绿 |

---

## 🚀 三分钟跑起来

```sh
# macOS / Linux（自动识别系统架构 + SHA256 校验）
curl -fsSL https://raw.githubusercontent.com/HP-jh/TarsSecureGuard/main/install.sh | sh
```

```powershell
# Windows
irm https://raw.githubusercontent.com/HP-jh/TarsSecureGuard/main/install.ps1 | iex
```

跑起来以后：

```bash
tsg            # 启动，面板自动打开 http://127.0.0.1:18889
tsg doctor     # 环境体检：端口、模型、语言运行时、防火墙
```

从源码：

```sh
git clone https://github.com/HP-jh/TarsSecureGuard && cd TarsSecureGuard
go run .       # 或者 ./start.sh / 双击 start.bat
```

> ⚠️ **第一次启动请先改密钥。** 仓库里的 `config.json` 是模板，`security.apiKey` 写的是 `CHANGE-ME-GENERATE-UUID` 占位符——不改等于没锁门。也可以用环境变量 `TARS_API_KEY` 注入，管理操作另需 `TSG_ADMIN_KEY`。
> 默认端口：管理 `18889`，本地模型 `18890`。

MCP 一行接入：

```sh
./tarssecureguard --mcp-stdio
# 在任意支持 MCP stdio 的 agent 里注册这条命令，立刻获得全套受防护工具
```

---

## 🖥️ 平台矩阵

| 平台 | 最低系统 | 状态 |
|---|---|:---:|
| Linux x86_64 / ARM64 | 内核 2.6.32+（纯静态） | ✅ |
| macOS Intel / Apple Silicon | 10.15 / 11 | ✅ |
| Windows x64 | 10 / 11 | ✅ |
| Windows ARM64 | 10/11 on ARM | ⚠️ 实验 |
| Android arm64 | Termux 等 | ⚠️ 实验 |

构建：

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X main.version=4.3.0" -o tarssecureguard .
go test -race ./...
```

---

## 🥊 和谁比，比什么

最大对手是 **LiteLLM**（生态与心智最强）；国内 **New API / One API** 是 Go 路线；本地优先方向 **OmniRoute** 最近。逐项对比见 [COMPARISON.md](COMPARISON.md)。

| 对手 | 它的强项 | 它在这件事上不行 |
|---|---|---|
| **LiteLLM** | provider 覆盖最广、生态成熟 | Python 栈 + Postgres + Redis，部署整套近 1GB；安全不是默认卖点 |
| **New API / One API** | 国产模型全、计费链路完整 | 定位是 API 转售/运营，要 MySQL + Redis，不是单机安全场景 |
| **OmniRoute** | local-first、多路由策略 | 偏聚合路由，安全治理不是核心 |
| **Ollama / LM Studio + OpenWebUI** | 装了就能用、GUI 友好 | 它们是**运行时**，不是治理网关——正好是 TSG 纳管的那一层 |

**打法**：不拼 provider 数量，占一个被忽视但很痛的生态位——**零配置 + 单文件 + 安全默认开 + 本地优先 + stdio 即插即护**。重型网关服务有平台团队的大企业，TSG 服务"今天就想把本地 AI 安全用起来"的个人。

---

## 🏰 护城河（也说说哪里还不够）

三层，从浅到深：

1. **工程简洁层**：零依赖、单文件、七平台。能抄，但要长期克制、放弃生态。
2. **安全知识层**：注入特征、灰区判定、IP 行为指纹、PII 模式、检出率与误报率的调优。**样本越多 → 规则越准 → 误报越低 → 用户越多 → 样本越多。**
3. **信任层**：安全产品最后的壁垒是"没出过事"。"安全关不掉"这个承诺沉淀成默认选择，stdio 让防护随接入扩散。

> **诚实判断**：项目还在成长期，护城河在加宽中，功能层面可被复制。真正的宽度看三个变量：采用量带来的防御数据、stdio 分发飞轮、长期无事故记录。

---

## 💎 社区版 vs 订阅版

社区版 **完全免费、MIT 开源**，能力不打折；订阅版买的是省心和持续更新。

| 能力 | 社区版 | 订阅版 |
|---|:---:|:---:|
| 网关 / 模型 / 安全全套 / 七平台产物 | ✅ | ✅ |
| 一键更新包（免手动构建） | — | ✅ |
| 安全规则库优先更新（最新注入/越狱特征） | 社区节奏 | ✅ |
| lm-eval 离线评测导入 + 调优建议 | 手动 | ✅ |
| 私有化 / 内网合规部署、SLA | — | ✅ |

---

## 👤 作者

<!-- AUTO:STAGE:BEGIN -->
**作者情况**：小学生（六年级），2015 年生（约 11 岁），2027 年 9 月升初中。
写这套东西的时候还在背课文，代码是放学后写的；如果某个功能忽然变慢了，大概率是我期中考。
<!-- AUTO:STAGE:END -->

一个人写，一个人测，一个人发版。所以：

- **为什么零依赖？** 不是设计洁癖，是我不敢保证三年后还记得怎么装依赖。
- **为什么单文件？** 同上。换个电脑，解压就跑，别让我妈帮我配环境。
- **为什么测试这么多？** 因为我没有第二个开发帮我 review，只能让测试盯着我。

缺点也直说：**没有社区运营、没有客服团队、没有 SLA**；发版节奏跟着我的作业量走；Windows ARM64 和 Android 还只是"能跑"，不是"好用"。

> 这段文字由 `scripts/auto-maintain.py` 自动维护——到 2027 年 9 月它会自己把"小学生"改成"初中生"，连年级和语气一起换，不只是改个年龄数字。

---

## 📚 文档

- [CHANGES.md](CHANGES.md) —— 逐版本变更（含考古）
- [VERSIONING.md](VERSIONING.md) —— 号段规则与版本重置说明
- [kingdom/README.md](kingdom/README.md) —— 七层分类架构与职业防护映射
- [COMPARISON.md](COMPARISON.md) —— 竞品逐项对比
- [COMPATIBILITY.md](COMPATIBILITY.md) —— 平台矩阵与构建
- [docs/v3.2.0-connectivity.md](docs/v3.2.0-connectivity.md) —— 13 客户端 + provider 接入
- [docs/v3.2.0-unconnectable.md](docs/v3.2.0-unconnectable.md) —— 连不上的那批，方案在这
- [docs/v3.2.2-governance.md](docs/v3.2.2-governance.md) —— 治理层
- [deploy/](deploy/) —— systemd / Docker / K8s / LaunchDaemon

## 📄 许可证

[MIT](LICENSE)。拿去用、拿去改、拿去卖，都行；只求别把这套安全默认关掉——那才是它值钱的地方。

<div align="center">

🛡️ **TarsSecureGuard —— 你的 AI 安全带。解压即用，安全常驻。**

<sub>10 MB，零依赖，写完作业才发的版。</sub>

</div>
