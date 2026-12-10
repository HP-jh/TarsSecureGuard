# 默认安全矩阵（v5.5）

> 这份文档回答一个问题：**开箱即用的情况下，哪些保护已经在生效？关掉它需要做什么、会在哪里被提醒？**
>
> 竞品的默认值大多相反（PII 脱敏默认关、secret detection 只给企业版）。这份矩阵就是那个"立场"的具体化：默认开、关闭留痕、关闭有告警。

## 1. 判定口径

| 标记 | 含义 |
|---|---|
| **强制** | 代码里没有关闭路径，或关闭即违背安全核心（`off` 已废弃） |
| **默认开** | 首次安装即为开；可显式关闭，关闭后有 doctor 告警或审计 |
| **默认宽** | 有保护但阈值宽松（如限速 120/window），以可用性优先 |
| **可配置** | 需要用户按场景选择，默认值取最保守的可用档 |

"关闭需要什么动作"一栏是**实际可执行的配置键**，不是建议。

## 2. 矩阵

| # | 保护项 | 默认值 | 关闭/调整方式 | 关闭后的提醒 | 判定 |
|---|---|---|---|---|---|
| 1 | WAF（含路径穿越、双重编码、TRACE 等方法拦截） | 开，`mode=normal` | `security.mode` 只允许 `normal`/`strict`；`off` 已废弃 | 无法关闭；`normal` 下 body 注入覆盖窄 | **强制** |
| 2 | 审计哈希链（audit v2） | 开 | `security.auditLogEnabled=false` | doctor：`审计日志` WARN「安全事件不落盘」；审计链为空 | **默认开** |
| 3 | PII 脱敏 | 开，`level=full` | `security.piimaskEnabled=false` 或 `piimaskLevel=basic` | 关闭后响应中的证件/手机/邮箱原样返回；建议配合 doctor | **默认开** |
| 4 | 蜜罐路由（`/.env`、`/admin.php`、`/wp-login.php`、`/config.json`） | 开（boot 内置路由，带随机蜜令牌 + 延迟） | 需改代码默认表（无配置开关） | 命中即审计 `DYNADEF_HONEYPOT` | **默认开** |
| 5 | 鉴权面（`/api/*`、`/ws/events`、`/api/mesh/*`、admin） | 全量要求 API Key | 无（除 `/health`、`/metrics` 等白名单） | — | **强制** |
| 6 | 默认 API Key | `tars-gateway-key` | 首次启动生成 UUID / 手动改 `security.apiKey` | doctor：`默认密钥通道` WARN | **默认宽**（必须换） |
| 7 | onboarding 接管防护 | 只允许回环 + 密钥格式校验 | 无 | 拒绝即审计 | **强制** |
| 8 | 安全响应头 | CSP、`X-Frame-Options: DENY`、`nosniff`、HSTS、`Referrer-Policy` | 无 | — | **强制** |
| 9 | 全局限速 | 120 次/窗口 | v3 扩展段 `rateLimit` | 关闭后无 429 保护 | **默认宽** |
| 10 | 请求体上限 | `/api/mesh/schedule` 2MB；中间件读 body 1MB | 代码常量 | 超限返回 400 | **强制** |
| 11 | 密钥值脱敏（日志/审计 detail） | 开（`scrubSecretValues`） | 无 | — | **强制** |
| 12 | 密钥形状 tripwire（`sk-proj-` 等） | 开 | 代码内置 | 命中即审计并拦截 | **强制** |
| 13 | MCP 工具定义钉扎 | 开，指纹不符 fail-closed | `/api/admin/mcp/pins/approve` 显式批准 | 未钉扎即拒载 + 审计 | **强制** |
| 14 | sidecar 模块 SHA-256 钉扎 | 开，未钉扎/不匹配拒载 | 管理员在 config 里确认摘要 | `SIDECAR_LOAD_REJECTED` 审计 | **强制** |
| 15 | sidecar 最小环境 | 开，只继承 PATH/HOME/TMPDIR | 代码内置 | 网关 API Key 绝不透传 | **强制** |
| 16 | 智能体受限 shell（六层闸门 + 能力令牌） | 开 | 无（`agent`/`verifier` 角色才可用） | 每步审计，令牌 5 分钟过期 | **强制** |
| 17 | 审计文件保留期 | 0 = 永久保留 | `audit.retentionDays` | 清理即审计 | **默认开** |
| 18 | 防火墙策略 | `passive`（只观察不主动封禁） | `security.firewall.policy` | 主动封禁会改系统防火墙，需用户显式选择 | **可配置** |
| 19 | 出站 SSRF 守卫 | 开（内网地址拒绝） | 代码内置 + 白名单 | 拒绝即审计 | **强制** |
| 20 | 语义护栏降级 | 引擎缺失时降级到规则并审计 | 无需配置 | 降级产生 `semanticguard` 审计事件 | **强制** |
| 21 | 安全分档（v5.5） | `balanced`：与 v5.4 行为完全一致 | `security.profile` = balanced / strict / relaxed；`profileOverrides` 按路由类覆盖 | 每次调档写 `SEC_PROFILE_CHANGED` 审计 | **可配置** |

## 3. 三条使用原则（给用户，不是给审计员）

1. **要自由就调档，别关功能。** 觉得 WAF 太吵，先切 `mode=normal`（默认已是），或用 v5.5 的 `challenge` 档让人工确认一次；不要直接把审计或 PII 关掉——那是把事后追溯能力一起关掉。
2. **关了什么，doctor 会告诉你。** 每次启动的 `doctor` 报表会把"审计关了""还在用默认密钥"列为 WARN，不阻断启动，但持续可见。
3. **默认密钥必须换。** 这是唯一一个"默认值本身就有风险"的项——`tars-gateway-key` 是为了零配置能跑起来，不是给生产用的。首次启动的 onboarding 会引导生成 UUID。

## 4. 与竞品的默认值对照

| 能力 | TSG 默认 | LiteLLM 默认 | 备注 |
|---|---|---|---|
| PII 脱敏 | 开（full） | 需显式配置 guardrail | LiteLLM 的 mask 默认不启用 |
| 密钥检测 | 开（内置，请求+响应） | 企业版，仅请求侧 | 上游回显的密钥我们也会看出 |
| 日志脱敏 | 开（写审计前 scrub） | 三个 redaction flag 默认 off | 关着时回调拿全量 prompt |
| 审计可验证 | 开（哈希链 + 离线验签） | 企业版行政审计日志（不可独立验） | 见 `docs/AUDIT_CHAIN_SPEC.md` |
| 蜜罐 | 开 | 无 | 我方独有 |

> 这张表不是营销对比，是"默认值差异 = 产品立场差异"的证据。跟进我们的默认值，对手要改的是收费模型。

## 5. 已落地 / 未落地

已落地（v5.5 P0）：

- **按路由类分档**：`security.profile` 三档 + `profileOverrides` 逐类覆盖，GET/POST `/api/admin/security/profile` 看矩阵与调档，变更进审计。
- **默认零变化**：`balanced` 下 chat 扫 messages（deep）、工具扫参数值、其余端点仅在 `mode=strict` 时扫描——与 v5.4 逐字节一致（单测钉住）。
- **放宽不等于关**：`relaxed` 下 chat 仍扫 messages，只把规则从 deep 降到 normal；工具参数照扫；仅非 chat 业务端点跳过 body。已实测：base64 夹带 XSS 在 balanced 拦、在 relaxed 不拦，而明文 XSS/SQLi 两档都拦。
- **优先级明确**：`profile` 显式选择 > `mode`。`mode=strict` 在 balanced 下仍抬到全端点 deep（旧语义保留）；显式 relaxed 可以盖过它，这是用户主动选择。

已落地（v5.5 P1）：

- **field 扫描**：`balanced` 下 search/other 类启用可疑字段扫描（JSON/form，≤256KB），admin 类不扫（误伤代价高）。
- **challenge 档（人工确认一次）**：中信号命中返回 403 + 一次性令牌（60s，绑 IP/路径/规则），带 `X-TSG-Confirm` 重放即放行一次；令牌一次性，重放再 403。
- **影子模式**：`security.shadowFields=true` 时字段命中只写 `WAF_SHADOW_HIT` 并放行；关回即阻断。
- **链式越权告警**：`security.chainRiskWarn`（nil=开）——10 分钟内"读敏感源 → 外写"落 `CHAIN_RISK`，不阻断。
- **行为漂移告警**：特权命令首用/突发（3 次/5 分钟）落 `SHELL_DRIFT_*`，不阻断。
- **意图漂移告警**：30 分钟意图谱重合率 <0.20 且动作为写/特权级时落 `INTENT_DRIFT`，不阻断。
- **Rust 守卫影子（默认关）**：`security.rustGuardShadow`，开启只对拍不改判定；sidecar 不可达时回退 Go。
- **误报率基线（≤1%）**：`tests/attacks/benign-220.txt` 220 条良性语料（含代码/SQL/命令行等"像攻击"的合法文本），
  `fp_baseline_test.go` 随 `go test ./...` 执行：chat 深扫 1/220 = 0.45%，search 字段扫描 1/220 = 0.45%。
  唯一误报是纯 `INSERT INTO ...` 语句被判 SQL 注入——量级在门槛内，留作后续规则精修样本。

未落地（P2）：

- 误报一键放行：TTL 例外 + 到期自动回收 + 全程审计。
- 链式越权升级为阻断/确认档：当前只告警，需先拿真实误报率。
- Rust 迁移 R1/R2（WAF 内核 + PII/注入扫描 sidecar），见 `docs/BARRIER_PLAN.md` §10。

## 5. 五层归位（v5.5.61）

矩阵按"保护项"编号，好处是逐条可查，坏处是看不出**纵深**：WAF 和审计链在表里只隔一行，但它们在链路上隔了四层。v5.5.61 给每个保护项补了层号，运行时的唯一真相源是 `defense_ladder.go`（`/api/admin/defense/ladder`），本表只负责"为什么默认这么开"。

| 层 | 管什么 | 归位的保护项（对应第 2 节编号） |
|---|---|---|
| **L1 边界** | 请求还没进业务就先筛 | 1 WAF、4 蜜罐、9 限速、18 防火墙封禁、8 响应头里的 Host 校验、IP 信誉与风险分（未单列）、mTLS（可选） |
| **L2 身份** | 你是谁、凭什么是你、能动到哪一档 | 5 鉴权面、6 默认密钥、7 onboarding 接管、RBAC 矩阵、租户（未单列）、权限三档（v5.5.58）、统一策略入口 |
| **L3 数据** | 数据进得来、出得去吗 | 3 PII 脱敏、11 密钥值脱敏、19 SSRF、10 请求体上限、路径边界（未单列）、工具参数 DLP（v5.2） |
| **L4 执行** | 工具与模型的动作边界 | 12 tripwire 密钥形状、13 MCP 钉扎、14/15 sidecar 钉扎与最小环境、16 受限 shell + 能力令牌、20 语义护栏、门禁规则 |
| **L5 审计** | 事后能不能证明 | 2 审计哈希链、17 保留期、锚点与 MAC、进程自保护、资源守护（L0-L3）、CSP 违规报告 |

三条读法：

1. **层不是"越往上越重要"**，是"越往下越靠前"。L1 关了，L2 仍然会鉴权；但 L1 关了以后，攻击面从"被筛过的请求"变成"全部请求"，后面的层要独自扛。
2. **"强制"项没有关闭路径**（如 Host 白名单、鉴权、路径边界、密钥掩码）。它们不进缺口统计——关不掉的东西不需要"关掉失去什么"。
3. **可选未启用项不算缺口**（mTLS、租户）。把它们算成缺口，会让真正的 critical 被淹掉；它们放在面板里灰显，由用户按部署形态决定。

与权限三档（看/动/管）是**正交**的两套：三档管"这个动作的后果有多重"，五层管"这个动作要过几道关"。一个「管」档动作，在 L1 被 WAF 放行、L2 被 RBAC 放行之后，仍要在 L4 过门禁与能力令牌——档位不替代层，层也不替代档位。

## 6. 请求链阶段顺序（v5.5.62，可被测试强制校验）

上面第 5 节解决"每个保护项属于哪一层"，这一节解决"它们按什么顺序执行"。顺序表是唯一权威，落在 `internal/defense/stage.go` 的 `StagePlan`；`gatewayMiddleware` 在每个阶段入口打一个标记，`stages_order_test.go` 用真实请求走一遍链，把实际顺序与表逐项比对。**顺序动了而这里没动，测试必红**——这是刻意的：改动顺序等于改动安全语义。

两条必须理解的读法：

1. 这是**执行顺序**，不是层顺序。`L1.ratelimit` 排在 `L2.*` 之后，是因为三维限流要用 identity 里的租户/用户名才能分桶。
2. `Gate` 是失败语义：`block` 命中即断、`observe` 只记录、`pass` 只转发或包装、`shortcut` 命中即提前返回成功。

| # | 阶段 ID | 层 | 做什么 | 失败语义 |
|---|---|---|---|---|
| 1 | `L5.obs.slow` | L5 | 慢请求采样（查询串脱敏后入观测） | observe |
| 2 | `L5.panic` | L5 | panic 恢复 + 审计 + 500 | pass |
| 3 | `L1.honeypot` | L1 | 蜜罐路由优先拦截 | block |
| 4 | `L1.shadow` | L1 | 影子规则流水线（只记录不阻断） | observe |
| 5 | `L1.anomaly` | L1 | 累计风险分（达阈值才升级处置） | observe |
| 6 | `L1.honeytoken` | L1 | 蜜令牌检测（爬虫回传特征） | block |
| 7 | `L5.obs.hourly` | L5 | 小时请求统计 | observe |
| 8 | `L5.headers` | L5 | 安全响应头 + CSP 生成 | pass |
| 9 | `L3.bodylimit` | L3 | 请求体上限（MaxBytesReader） | pass |
| 10 | `L1.ban` | L1 | 封禁期 IP 直接拒绝 | block |
| 11 | `L1.waf` | L1 | WAF：规则 + 限速 + 字段级 + 挑战 + 影子 | block |
| 12 | `L1.cors` | L1 | 跨域预检（仅受信同源） | shortcut |
| 13 | `L2.public` | L2 | 公开路由短路（静态页面等） | shortcut |
| 14 | `L2.auth` | L2 | 入站鉴权（API 一律校验） | block |
| 15 | `L2.policy` | L2 | 统一策略判定（RBAC + 权限三档） | block |
| 16 | `L2.quota` | L2 | chat 类日配额 | block |
| 17 | `L1.ratelimit` | L1 | 三维限流（IP×类 / Key×类 / IP 总量） | block |
| 18 | `L3.pii` | L3 | 出站 PII 脱敏 + 404 扫描扣分 | pass |

**L4（执行）在这张表里没有对应行，这是刻意的**：工具白名单、守门人、能力令牌、语义护栏的卡口在"工具真正执行"的那一刻（`executeToolAs`），不在请求进来的路上。把它硬塞进中间件链会造成"请求通过 = 工具可执行"的错觉——它们本来就是两个判定点。`TestStagesOfLayer` 会显式断言 L4 在 HTTP 链上为空，防止有人"为了整齐"补一条假阶段。

新增一个阶段的正确姿势：先在 `StagePlan` 里定 ID/层/失败语义 → 在 `gatewayMiddleware` 对应位置插 `stageMark` → 在这里补一行。三步缺一，测试会告诉你缺哪一步。
