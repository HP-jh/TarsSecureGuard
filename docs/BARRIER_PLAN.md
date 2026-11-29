# 从护城河到壁垒：v5.5 竞争力与纵深加固计划

> 版本锚点：v5.4.1（`936e2d8`，首启安全默认修复已落地，门禁 ALL PASS）
> 采集环境：云主机 AMD EPYC 9Y24，GOMAXPROCS=2；性能数字为「判定预算」，不是端到端吞吐承诺
> 本文只做判断与排期，不含实现细节；实现按批次推进，每批独立验收

---

## 0. 三句话结论

**第一，2026 年的竞争焦点已经从「路由与省钱」迁移到「智能体身份与工具面治理」。** 这个战场是今年才成型的，TSG 手里恰好握着骨架；但对手已经开始用 SPIFFE、RFC 8693、A2A 这些标准化武器，我们的能力令牌还停在进程内 HMAC。

**第二，用户提醒的「智能体驱动的嵌入」确实是独有资产，而且比想象的更完整。** 它不是"我们也支持 MCP"，而是"同一个二进制里，网关既是智能体的守卫，又是智能体的宿主、记忆和网络"。竞品是四个拆开卖的产品，我们是四合一的单二进制——这才是难以逾越的那部分。

**第三，「护城河」变「壁垒」不靠再加功能，靠给已有功能加结构。** 具体是四层：可验证性锚到外部、攻击语料随时间复利、默认安全立场与对手商业模式冲突、协议开放成事实标准。功能能被抄走，结构不能。

---

## 1. 格局重读：四类玩家，各抢一块地

### 1.1 模型路由派（老战场，已经打成红海）

LiteLLM 把性能牌打到了极致：Rust 网关 p99 增量 0.66ms、常驻内存约 22MB、2800+ req/s，同一个榜单上 Portkey 是 2.29ms、Bifrost 是 4.54ms。安全侧它做得不差——OWASP LLM Top 10 逐条映射、virtual key 存 SHA-256、客户端错误统一脱敏、模型凭据静态加密。但有三处结构性弱点，值得记住：secret detection 是**企业版功能且只扫请求侧**（上游回显的密钥不会被脱敏）；三个 redaction 开关**默认全关**，关着的时候每个日志回调都拿全量 prompt 和响应；guardrail 的 `litellm_params` 本身可能存着 provider key，加密没覆盖到。

Portkey 打的是合规牌：SOC 2 Type II + ISO 27001、50+ 内置 guardrail、MCP Gateway、Agent Gateway。Bifrost 走"单二进制 LLM+MCP+agent 三合一"，但常驻内存约 199MB——和 TSG 的零依赖小体积完全两条路。Tetrate 的 8 网关对比表把这个赛道的行业标配写得很清楚：guardrail、成本归因、SSO，三件套。

这一派的共同特征：**强在合规认证、云规模、SSO，弱在"默认安全"**。它们的默认关不是疏忽，是产品决策——企业版要卖钱。这就是缝。

### 1.2 Agentic 网关派（新战场，2026 才成型，也是最需要盯的）

`agentgateway` 今年从 LF 捐给 Agentic AI Foundation，Rust 写的，一个二进制同时干 HTTP/gRPC/LLM/MCP/A2A，MCP 侧有工具联邦、按身份的工具作用域、CEL 策略引擎、JWT/MCP auth spec 兼容、Otel 内建。它的定位话术很锋利：不要"常规网关 + AI 网关"两套，要一个数据面。**这是和 TSG 最近的一个对手——同样单二进制、同样 Rust 数据面、同样把 MCP 当一等公民。**

`Whiteswan` 的 Agentic Gateway 是今年安全侧最狠的设计，值得逐条拆：每个 agent 在 spawn 时签发**每会话一对**密钥（SPIFFE/SPIRE），会话结束自动退役；`approve-before-connect`——工具调用执行前按身份/作用域/目标敏感度/行为上下文裁决；命中违规后**阻断下一次调用并排空在途会话**（mid-operation interruption）；多跳委派每一跳做 **RFC 8693 token exchange**，token 里带 `act` 声明链，人→agent→agent→工具，全程可回溯到发起的人。它引的行业数据很扎心：68% 的组织分不清 agent 动作和人的动作，只有 18% 对自家 IAM 管得住 agent 身份有信心。

`Mintive` 的审计实现和 TSG 撞了方向：access-grant history 写入时签名、JWKS 离线验真；但它闭源收费、Agent Bundles/SCIM 驱动。

`IETF draft-agent-gw-02` 已经在写标准了：AID（X.509 绑定的 agent 身份）+ AgentCard（身份绑能力描述）+ CCV 能力声挑战验证 + 语义心跳（用任务语义变体验证功能一致性，失败就隔离）。`draft-miao-agw` 则把 Agent Gateway 拆成 A2A/MCP/模型路由/网络四网关。

这一派的共同特征：**强在标准化（身份、委派、互操作），弱在"网关自己不做事"**——它们都是纯代理，裁决完就转发，没有内嵌执行面、没有本地记忆、没有本地组网。

### 1.3 合规与云派

Respan 吃的是 LiteLLM 泄漏事件的恐慌红利，主打 managed key vault——"凭据不放在你 CI 能碰到的机器上，被投毒的依赖没东西可偷"。Cloudflare AI Gateway 有 MCP Server Portals（open beta）、Access 做身份。这一派的护城河是基础设施规模，学不来也不必学。

### 1.4 我们站在哪

TSG 属于第四类：**本地安全派 / 自托管派**。这一格几乎是空的——Respan 的 self-host 是 Enterprise-only，LiteLLM 的安全全家桶在企业版，Portkey 的私有云要谈合同。目标用户是"信自己的基础设施"的个人、小团队、离线/内网环境，这正是三家用商业模式主动让出来的地。

---

## 2. 我们的独有资产：把"智能体驱动的嵌入"说透

用户提醒得对，而且这块比现有文档写得更完整。我把它拆成五个方向，每个方向都有代码落点，不是话术。

### 2.1 方向 A：智能体驱动网关（外部 agent 把 TSG 当工具面）

```
意图声明（必填，进审计）
   → 能力令牌（HMAC 绑定 用户+角色+命令+意图，5 分钟，次数按信任级 60/10/3）
      → 六层闸门（信任级白名单 / 具名命令注册表 / 参数 schema / 语义门控 / 限流 / 审计）
         → 受限 shell 执行（无真 shell、无子进程、写操作只有知识库）
```

代码在 `agentintent.go`（令牌）与 `agentshell_http.go`（执行面）。关键设计是**令牌只解决授权、不解决执行**，shell 闸门仍然逐层判；吊销即时生效，每次 verify 查表不缓存。这套东西的价值不在"能不能调"，在"事后能说清凭什么调"——`act` 链的原型已经有了，只是没有标准化。

### 2.2 方向 B：网关驱动智能体（TSG 自带一个无特权的 agent）

`internal/agent` 是整个叙事里最被低估的部分：

- `loop.go`：模型→工具→回灌→再判断的最小内核，四条纪律写在文件头——工具白名单**先于执行**（模型可以"想"调任何工具，`Runner.Allowed` 不认就直接拒）、每步记账（轮次/工具次数/token 硬顶）、每轮检查点落盘可 resume、工具结果**视为不可信文本**（包裹+截断后再回灌，防间接注入）。
- `planner.go`：三种计划来源，手工 > 模板 > 模型，模型只是"另一种计划来源"而不是必需品；模型生成的计划同样要 `Validate`，执行时逐步过闸门，**模型没有额外权限**。
- `verify.go`：验证子代理只看两件事——每步是否成功、证据是否落地；不看"谁说的"，不因计划来自模板就放宽。
- 路由面：`/api/agent/loop`、`/api/agent/loop/resume`、`/api/agent/plans`、`/api/agent/shell`、`/api/agent/intent`、`/api/agent/capabilities`。

**为什么这是壁垒而不是功能**：竞品要么纯代理（agentgateway、Whiteswan 裁决完就转发，自己没有 agent runtime），要么纯 agent 平台（Mintive 的 Agent Bundles 有 agent 没有网关内核）。"同一个二进制里既当裁判又当运动员，而且运动员没有特权、裁判的结论可被另一个裁判复核"——这个结构没有对标产品。要抄，得先把"代理"和"运行时"两条产品线合并，那是重构不是加功能。

### 2.3 方向 C：嵌入上下文层

`contextmcp.go` 把共享记忆 + 共享信息组装成上下文包注入对话：固定身份 preamble（角色/租户/日期，每次注入防身份漂移）+ 按主题相关性挑共享信息 + 解析链可见的共享记忆，预算 4096 字符、分段截断、token 数标注 estimated。这是**网关替客户端管上下文**，客户端不必各自维护一摊。竞品全是无状态转发，没有这一层。

### 2.4 方向 D：嵌入模块面

`sidecarhub.go` 的实装很扎实：manifest 发现、artifact 必须在 `modules.d/{id}/` 内且被 argv 显式引用（防任意路径执行）、SHA-256 钉扎由管理员确认、不匹配就拒载并审计、Unix socket / Windows 回环+token、每启动一次 32 字节随机 token、低权限降权（setuid / Job Object）、30 秒健康检查 + 退避重启 + 连续 5 次失败停用、反向代理 `/api/ext/{id}/*` 全流量过 WAF/RBAC/审计、子进程只继承最小环境（网关自己的 API Key 绝不透传）。

这段是"嵌入"最字面的意思：**第三方能力以低权限、可钉扎、可审计的方式长在网关里**。而"一平台一适配器一仓库"的拆分是刻意的插件化设计，不是结构失控。

### 2.5 方向 E：嵌入网络面

`crownext/agentmesh` 有 AgentCard（身份+版本+RBAC 角色+可接受任务类型+能力清单）、Registry、Dispatcher（本地/远程）、三种协作模式（supervisor / p2p / broadcast）、TaskEnvelope。加上 v5.4 刚落的 `tsg-meshd`：quinn QUIC + ALPN `tsg-mesh/1` + SWIM 风格 Alive→Suspect→Dead + seed 探测。**TSG 是唯一把"agent 协作拓扑"和"节点故障检测"长在本地单二进制里的**，竞品的组网全在云控制面。

### 2.6 所以那句话该怎么说

不要说"我们支持 MCP 和 agent"。要说：

> **同一个二进制里，网关是智能体的守卫（意图+令牌+六层闸门）、宿主（内嵌无特权 agent loop）、记忆（上下文包）和网络（AgentCard + QUIC/SWIM）。**

这句话每个字都能指到代码，且没有竞品能整句认领。

### 2.7 但有四个真缺口，必须写进计划而不是藏着

| 缺口 | 现状 | 后果 |
|---|---|---|
| 跨轮渐进的 goal hijack | 只有单次意图与单轮参数检查（`docs/OWASP_AGENTIC_MAP.md` ASI01 自认） | 分十轮慢慢把目标挪走，每轮都合法 |
| 工具组合的链式越权 | 无 A 读 + B 写拼出外传的链式分析（ASI02 自认） | 单步都合规，组合起来是数据外带 |
| 行为漂移检测 | 无"同角色突然高频高危命令"告警（ASI10 自认） | 被劫持的 agent 和被正常扩容的 agent 分不清 |
| 令牌不跨节点、A2A 不标准 | 令牌进程内 HMAC 重启失效；AgentCard 是内部格式，不兼容 A2A | mesh 只调度不授权；对接不了外部 agent 生态 |

前三条是"纵深不够"，第四条是"互操作不够"。前者靠 v5.5 加固批，后者靠 v5.6 协议批。

---

## 3. 壁垒机制：为什么"加结构"比"加功能"难被抄

功能是代码，抄一遍一周。结构是**约束**，抄它要改自己的产品和商业模式。四层递进：

**结构层：让能力互相咬合。** 单点的蜜罐谁都能加；蜜罐命中→审计链→外部可验签→误报样本回灌语料→规则迭代，这条链子抄一半没用，抄全了等于换架构。

**制度层：把默认值变成立场。** 竞品的 redaction 默认关、secret detection 卖企业版。TSG 反着来：审计默认开、PII 默认开、蜜罐默认开。要跟进，对手得推翻自己的收费模型。**默认值是产品战略，不是配置项。**

**语料层：让时间替你干活。** 攻击回归集每加一条，未来的自己就强一分；对手今天抄走蜜罐功能，抄不走三年积累的攻击样本和对应修复历史。这是唯一一条**越晚开始越追不上**的壁垒。

**标准层：让对手兼容你。** 审计链格式、`tsg-mesh/1`、能力令牌 spec 一旦公开且有人用，对手要互通就得按你的格式来。标准是唯一一种"被抄了反而更强"的资产。

据此给出五道壁垒，按投入产出排序：

### B1 可验证审计：把"自己能验"升级成"别人能验"（最高优先级）

现状：auditv2 是哈希链，`/api/admin/audit/verify` 返回 `intact:true`——**网关自己验自己**。这等于让嫌疑人出无罪证明。

做法三步：① 把链格式写成公开规范（字段、排序、种子派生、日切规则）；② 出独立验签 CLI + 一个单文件静态 HTML 验签页（离线打开 jsonl 就能验，不装 TSG）；③ 公钥锚点发布到 GitHub Pages，链头定期签名。验收口径：**把审计日志拷到一台没装 TSG 的机器，第三方能验出 intact 或定位到被篡改的行号**。

Mintive 走的是同方向（写入签名 + JWKS 离线验），但它闭源收费。我们开源 + 单二进制，这条做完就是"可验证审计"的事实标准候选。

### B2 攻击语料复利：把 `/tmp` 里的探测脚本变成资产

现状：两轮探测脚本在 `/tmp/tsg-sec-run*/probes.sh`，一次性，跑完就没了。

做法：收进 `tests/attacks/`，按风险类目组织（路径穿越/双重编码/蜜罐探针/body 注入/密钥形状 tripwire/限速连发/大 body/方法伪造），每次提交跑，新发现的手法加一条，误报样本也加一条（正反成对）。配套 `bash scripts/attack-suite.sh` 进 `check.sh` 的可选档（默认轻量、CI 全量）。

### B3 默认安全清单：把立场文件化

出一份 default-deny 矩阵：逐项声明"哪些保护默认生效、关闭需要什么动作、关闭后在哪里告警"。现在 `config.example.json` 与代码默认值已经对齐（v5.4.1 修的就是这个），把 OWASP LLM Top 10 + Agentic Top 10 双映射挂上去，`docs/OWASP_AGENTIC_MAP.md` 从"自认缺口"改成"缺口+计划批次"。

### B4 双向嵌入闭环：把四个方向说成一个产品

现在五个方向散在五个文档里，用户读不出来。做一份"智能体四象限"图（守卫/宿主/记忆/网络）+ 每条链路的最小可跑 demo（一个脚本把 agent 意图→令牌→闸门→shell→审计→验签串起来）。**壁垒感来自可演示的闭环，不是功能列表。**

### B5 协议开放：`tsg-mesh/1` + 令牌 spec 公开

QUIC + SWIM 已落地，但协议只在代码里。写 ALPN 协议文档（帧格式、Ping/Pong、views 语义、Suspect/Dead 阈值），能力令牌写 spec（四要素、TTL、次数、吊销语义、跨节点扩展位）。这一步不急，但要在 v5.6 前完成，否则 A2A 对接时会返工。

---

## 4. 安全纵深 v5.5：加纵深，但不加束缚

这一轮加固的**设计前提**必须先立住，否则"提高纵深"必然变成"误杀用户"。

### 4.1 三条不可违反的原则

**不放行无声。** 任何降级、放行、跳过都必须产生一条事件（审计 + 指标），没有静默放行。v5.4.1 修的正是这条的反面——审计默认关，等于所有判定都没有记录。

**不惩罚探索。** 只读、低危、幂等操作默认 `warn` 不 `block`。用户点开一个页面、查一条状态、跑一次巡检，不该被安全系统教育。

**不锁死配置。** 任何策略都能被 profile 覆盖、被 TTL 例外放行、被一次性 bypass 打开——**但每次都要留痕、到期自动回收**。自由度是产品属性，不是安全妥协。

### 4.2 分层设计

```
L0 影子层    新规则先跑 observe 7 天：只记录命中与误报样本，不进阻断路径
L1 分级处置  score → log / warn / challenge(confirm_token) / block，阈值按路由 profile
              chat=严格，search=中，admin=最严，静态=放行
L2 误报治理  命中可解释（rule id + 命中片段 hash 前缀 + 建议动作）
             前端能看"为什么被拦 / 怎么放行"；一键临时放行（TTL + 审计 + 到期回收）
             误报样本自动进 B2 语料库
L3 纵深补强  针对测评发现的窄口（见 4.3）
L4 松弛开关  全局 relaxed profile 一键切；紧急 bypass token（一次性/5 分钟/全审计/红色横幅）
```

`challenge` 这一档是这次加固的核心创新点：介于 warn 和 block 之间，不直接拒绝，而是要一次 `confirm_token`（复用 gatekeeper 已有的二次确认机制）。**误判的代价从"用户被拦"降级为"用户多点一次"，同时攻击者拿不到静默通过。**

### 4.3 L3 具体补哪几个口

测评两轮发现的三个窄口，加上 OWASP 自认的三条，一共六项：

1. **WAF body 注入覆盖窄**：目前注入规则对非 chat 请求体覆盖不足，`/api/search` 的 SQLi/XSS/SSTI/命令注入全放行。补法不是"对所有 body 全量正则"——那会把 1.76ms 的 strict 成本乘以每个字段。正确做法是 `wafScanBody` 加 body-class 分支：JSON 逐字段、只扫可疑键（query/q/sql/path/cmd/url/expr）、单字段 4KB 上限、命中可疑再进 deep 扫描。**成本按可疑度付，不按字节付。**
2. **链式越权**：计划/工具序列级分析——同一 `plan_id` 内出现"读敏感源 + 写外部目的"的组合，或"特权命令 + 数据外发工具"，`warn` + 审计标记 `chain_risk`。只 warn 不 block（组合合法场景太多），靠审计事后追。
3. **跨轮意图漂移**：每会话维护意图谱（首轮意图 + 后续声明的向量/关键词偏移），偏移超阈 `challenge`。轻量实现即可，不做语义模型。
4. **行为漂移**：同角色单位时间高危命令频次、新出现的高危命令、时间分布异常（凌晨集中）→ `warn` + 面板告警。规则阈值放配置，默认宽。
5. **部分失败回滚语义**：计划中途失败的既有产出怎么算——现在没有明确规则。定成"已完成的写操作保留并标注，后续步骤标记 skipped，整体 verify 判 fail"，写进 `verify.go` 口径。
6. **工具组合审计粒度**：现在审计能看出"agent 调了 kb.add"，看不出"为了什么"。把 R5 意图字段落进每一层审计（不只 shell）。

### 4.4 验收口径（防"越加越紧"）

- 每新增一条 `block` 规则，必须同时提交**一条良性反例测试**，证明它不误杀。
- 用现有语料 + 新增 20 条良性样本跑误报率，目标 ≤1%；超了就不能进默认档，只能留 observe。
- 新增阻断后跑一遍两轮探测脚本，确认原本该拦的还拦得住（不回退）。
- `check.sh` 新增 `attack-suite` 档，阻断规则变更必须触发。

---

## 5. Rust 迁移判定矩阵：用数据决定边界，不用热情决定

先看实测。这一轮我在云主机上把 hot path 全跑了一遍（`-benchmem -count=2 -benchtime=300ms`）：

| 环节 | 实测 ns/op | 折算 | 备注 |
|---|---|---|---|
| WAF 匹配 strict | **1,720,000–1,760,000** | **1.76ms/次** | 含 full-width 折叠 + rot13 + 反转 + deep 多遍 |
| WAF 匹配 normal | 88,900–89,600 | 89µs/次 | 仍是 strict 的 1/20 |
| WAF 匹配 纯中文 | 30,100–30,400 | 30µs/次 | |
| PII 脱敏 | 148,000–154,000 | 150µs/次，34KB alloc | 22 allocations |
| 注入扫描 短文本 | 192,000–194,000 | 193µs/次 | 34 allocations |
| 注入扫描 长文本 | **12,300,000–12,500,000** | **12.5ms/次** | 线性劣化，长上下文必炸 |
| 审计落盘（持久句柄） | 8,080–8,335 | 8µs/行 | 新开文件旧路径 13.8µs |
| 语义守卫 静态放行 | ~1,560 | 1.5µs | 8 allocs |
| 守卫链编排 | ~181 | 0.18µs | 零分配 |

这张表直接给出结论：**1.5µs 的东西不值得跨进程，1.76ms 和 12.5ms 的东西必须迁。**

### 5.1 迁移边界由 IPC 成本决定

独立 sidecar 走 UDS，一次往返 30–60µs。这个数字是硬门槛：**单次判定低于 200µs 的模块，迁 Rust 的收益会被 IPC 吃掉。** 所以：

- SG classify（1.5µs）、守卫链（0.18µs）、审计单行哈希（8µs）：**不迁**，迁了纯亏。
- WAF strict（1.76ms）、PII（150µs）、长文本注入（12.5ms）：**该迁**，5–15× 收益扣掉 IPC 仍然显著。
- 审计哈希：只迁"批量 Merkle 批处理"那一层（每天结算时算一次根），行级 append 和 fsync 留在 Go，IO 才是主导。

### 5.2 形态三选一，选 sidecar

| 形态 | 评价 |
|---|---|
| cgo 静态库 | 违反"纯 Go、零 CGO"铁律，攻击链与供应链内存风险直接归零的承诺作废。**否** |
| WASM（wazero） | 引入第三方依赖，`go.sum` 不再为空。**否** |
| 独立 sidecar + UDS | 复用 `sidecarhub` 已有能力：manifest、SHA-256 钉扎、最小环境、token 鉴权、健康检查、崩溃退避。零 cgo、零第三方、崩溃隔离。**选这个** |

沿用 `tsg-meshd` 的成熟套路：Rust 侧一个 crate（`tsg-scan`），stdin/JSON 或 UDS 帧协议，Go 侧 `LocateScanner` 探测（env `TSG_SCANNER_BIN` → 同目录 → `target/{release,debug}`），不可用则**自动回退 Go 实现**（引擎降级已有先例：`semanticguard_degrade.go`）。回退路径必须存在，否则 Rust 侧崩溃等于网关失能。

### 5.3 拍板清单（这轮只需要你勾选，不用现在决定）

| 编号 | 迁移项 | 预期收益 | 工作量 | 风险 |
|---|---|---|---|---|
| R1 | WAF 扫描内核（多模式单遍 + fullwidth 预归一） | strict 1.76ms → 目标 ≤200µs | 中 | 规则语义必须逐条对齐，差异靠对拍测试兜 |
| R2 | PII 脱敏（一次扫描多实体 + buffer 复用） | 150µs → 目标 ≤30µs | 中 | 实体边界与 Go 版必须完全一致，否则漏脱敏 |
| R3 | 注入扫描（aho-corasick 预筛 + 长文本分块） | 12.5ms → 目标 ≤1ms | 中高 | 分块边界可能漏跨块模式，需重叠窗口 |
| R4 | 审计 Merkle 批处理（日结算） | 验签 O(n) → O(log n) 证明 | 低 | 格式变更需 B1 规范同步发布 |
| R5 | QUIC/SWIM 数据面 | 已落地（v5.4） | — | 已完成，纳入叙事 |
| R6 | 全量网关 Rust 化 | 不推荐 | 极高 | 失去零依赖与单二进制交付，收益不明 |

**默认建议：R1 + R2 先做（收益最确定、规则可比对），R3 跟进，R4 与 B1 绑定，R6 明确不做。**

对拍方法：Rust 与 Go 双实现跑同一批语料（良性 200 条 + 恶意 200 条），要求**判定完全一致**；不一致的样本进 B2 语料库人工裁定。这是唯一能让"迁 Rust 不引入安全回退"的办法。

---

## 6. 排期：三批，云主机执行

### P0（本轮之后立刻开工，1 个批次）

| 任务 | 验收口径 |
|---|---|
| B1-a 审计链格式规范 + 独立验签 CLI | 无 TSG 的机器上验出 intact / 定位篡改行号 |
| B1-b 单文件离线验签 HTML | 浏览器直接打开 jsonl 可验 |
| B2 两轮探测脚本收进 `tests/attacks/` + `scripts/attack-suite.sh` | `check.sh` 可跑，案例计数入事实表 |
| B3 默认安全矩阵文档 + OWASP 双映射更新 | 每项标注默认值/关闭动作/告警位置 |
| L1+L4 sec profile 骨架（chat/search/admin 三档 + relaxed） | 配置可切，切换有审计，默认行为不变 |

### P1（纵深批）

| 任务 | 验收口径 |
|---|---|
| L3-1 WAF body-class 扫描（JSON 逐字段 + 可疑键 + 4KB 上限） | `/api/search` 注入由"全放行"变为"可疑才拦"；良性长文本不误杀；strict 成本不随字段数线性涨 |
| L3-2 链式越权 warn + `chain_risk` 审计标记 | 读+写组合能标出，合法组合不 block |
| L3-3 跨轮意图漂移 challenge | 十轮渐进改目标的模拟能触发 confirm |
| L3-4 行为漂移告警 | 高频高危命令出告警，正常扩容不告警 |
| L0 影子模式 + L2 误报治理 UI | 新规则先 observe；命中可解释；一键 TTL 放行 |
| 误报率基线 | 220 条样本，误报 ≤1% |

### P2（Rust 与协议批）

| 任务 | 验收口径 |
|---|---|
| R1 WAF Rust sidecar | 对拍 400 条判定完全一致；strict ≤200µs |
| R2 PII Rust sidecar | 对拍一致；≤30µs；漏脱敏为零 |
| R3 注入扫描 Rust | 长文本 ≤1ms；跨块模式不漏 |
| 能力令牌跨节点（mesh 节点证书 + incarnation 防重放） | 两节点间令牌可用、可吊销、重启失效 |
| A2A card 字段兼容（AgentCard 映射到 `/.well-known/agent.json`） | 外部 A2A 客户端能读卡发现能力 |

---

## 7. 不做清单

- **不追 SOC 2 / ISO 27001**：没有速成路径，且与目标用户（自托管/个人/内网）不匹配。要的是"可验证"而不是"有证书"。
- **不做全量 Rust**：失去零依赖与单二进制，等于放弃 B4 的结构优势。
- **不引第三方 Go 依赖**：`go.sum` 为空是门禁项，也是"SCA 面积=0"叙事的根基。
- **不做全量 A2A 实现**：先做 card 字段兼容与 token 标准，协议栈等 v5.6。
- **不把安全规则默认调到最严**：纵深靠分层与可解释，不靠阈值堆叠。

---

## 8. 风险登记

| 风险 | 影响 | 对策 |
|---|---|---|
| WAF Rust 与 Go 规则语义漂移 | 漏拦（安全回退） | 400 条对拍 + 差异样本人工裁定 + 回退开关 |
| Rust sidecar 崩溃 | 网关降级 | 自动回退 Go 实现，沿用 semanticguard 降级模式 |
| 纵深加太紧招致误杀 | 用户流失 | L0 影子 7 天 + challenge 档 + 误报 ≤1% 门槛 |
| 审计格式变更破坏存量验签 | 历史日志验不了 | 规范带版本号，旧格式验签器保留 |
| 令牌跨节点引入新攻击面 | 伪造/重放 | 节点证书 + incarnation + 短 TTL + 吊销表同步 |

---

## 9. 参考来源

- LiteLLM 产品与基准：https://www.litellm.ai/
- LiteLLM OWASP LLM Top 10 映射与已知限制：https://docs.litellm.ai/docs/proxy/security_owasp_llm_top10
- Tetrate《2026 企业 AI 网关 8 家对比》：https://tetrate.io/learn/ai/best-enterprise-ai-gateway
- Mintive《LiteLLM vs OpenRouter vs Portkey》：https://www.mintive.com/blog/litellm-vs-openrouter-vs-portkey
- Portkey vs LiteLLM：https://portkey.ai/lp/portkey-vs-litellm
- Respan《Post-Breach 8 家替代方案》：https://www.respan.ai/blog/ai-gateway-comparison-litellm-breach
- agentgateway（LF / AAIF，Rust，MCP+A2A）：https://agentgateway.dev/
- agentgateway 文档（JWT/RBAC/CEL/Otel）：https://agentgateway.dev/docs/standalone/main/documentation/about/introduction/
- Whiteswan Agentic Gateway（SPIFFE 身份 + RFC 8693 每跳换票）：https://www.whiteswansecurity.com/platform-agentic-gateway
- IETF draft-agent-gw-02（AID / AgentCard / CCV / 语义心跳）：https://www.ietf.org/archive/id/draft-agent-gw-02.txt
- IETF draft-miao-agw（A2A/MCP/模型路由/网络四网关）：https://www.ietf.org/archive/id/draft-miao-agw-core-functional-architecture-00.html

---

## 10. 执行记录（v5.5 P0，2026-11-29）

| 计划项 | 状态 | 交付物 | 验收证据 |
|---|---|---|---|
| B1-a 审计链规范 + 独立验签 CLI | 完成 | `docs/AUDIT_CHAIN_SPEC.md`、`cmd/tsg-audit-verify` | 网关真实日志 41 条 INTACT；改内容/加字段/删行三类篡改分别检出 `hash`/`canonical`/`seq+prevHash` |
| B1-b 单文件离线验签页 | 完成 | `tools/audit-verify/audit-verify.html` | Chromium 实测拖入文件：INTACT/TAMPERED 与 CLI 结论、head 哈希一致 |
| B1-c 规范化一致性 | 完成 | 规范第 4 节 | `<>&`、U+2028、emoji 构造样本双端同 hash；SHA-256 在 0/1/54/55/56/63/64/119/120/200 字节边界与 OpenSSL 一致 |
| B2 攻击回归集 | 完成 | `tests/attacks/suite.sh`、`README.md` | 28 PASS / 0 FAIL / 4 XFAIL；`--keep` 可留现场 |
| B3 默认安全矩阵 | 完成 | `docs/DEFAULT_SECURE_MATRIX.md` | 21 项逐项标注默认值/关闭方式/告警位置 |
| L1 分档骨架 | 完成 | `secprofile.go`、`profileOverrides`、`/api/admin/security/profile` | 三档实测：strict 下 search 注入 403、relaxed 下编码载荷 200 且 chat 仍扫、调档进审计 |
| L4 松弛开关 | 部分 | `relaxed` 档 + `profileOverrides` | 一次性 bypass token 与 TTL 例外未做（P1） |

本轮实测数字（云主机 AMD EPYC 9Y24，GOMAXPROCS=2）：WAF strict 1.76ms/次、normal 89µs、
PII 150µs、长文本注入扫描 12.5ms、审计单行 8µs、语义守卫 1.5µs。Rust 迁移边界据此定为 200µs。

**已知观察项（4 条 XFAIL，非回退）**：非 chat 端点 body 注入未覆盖。修好后套件会报 XPASS，
提示把断言翻面——这是刻意的"断言过期"提醒机制。

**下一步（P1）**：`challenge` 档、影子模式、body-class 扫描、链式越权、跨轮意图漂移、误报率基线。

## 11. 执行记录（v5.5 P1，2026-11-29）

| 计划项 | 状态 | 交付物 | 验收证据 |
|---|---|---|---|
| 字段级 body 扫描 | 完成 | `waf.go`（`wafScanFields` + 字段专用 shell/SSTI 规则） | search 面 4 条 XFAIL 全翻 PASS：SQLi/XSS/命令注入/SSTI 均 403；admin 面不扫避免误伤 |
| challenge 档 | 完成 | `challenge.go`、`X-TSG-Confirm`/`X-TSG-Challenge` | 403+令牌 → 带确认 200 → 同令牌重放 403；`WAF_CHALLENGE_ISSUED/PASS` 入审计 |
| 影子模式 | 完成 | `security.shadowFields` | 开启后 SQLi 200 且 `WAF_SHADOW_HIT` 落盘；关回恢复 403 |
| 行为漂移 L3-4 | 完成 | `internal/shell/drift.go`、`driftbridge.go` | 同角色 3 次特权命令 → `SHELL_DRIFT_BURST`；首用 → `SHELL_DRIFT_FIRST-USE`；只读命令零告警 |
| 链式越权 L3-2 | 完成（告警级） | `chainrisk.go` | 读文件成功后外写 → `CHAIN_RISK`；读失败不记账（反例 0 命中） |
| 意图漂移 L3-3 | 完成（告警级） | `intentdrift.go` | 只读意图后突变特权写 → `INTENT_DRIFT`；意图相近不误报 |
| 部分失败 L3-5 | 完成 | `internal/agent/verify.go` | 报告带 `partial`/`completed_shell`/`rollback_hint`，首步即失败不算部分完成 |
| 攻击套件 | 完成 | `tests/attacks/suite.sh` | 41 PASS / 0 FAIL / 0 XFAIL |

**口径**：L3-2/L3-3/L3-4 全部"只告警不阻断"——这三类都可能合法（批量运维、任务切换、导出报告），
先积累误报数据再决定是否升级为 challenge。`check.sh --attacks` 全绿，审计链复验 INTACT。

**下一步（P2）**：误报率基线（220 条样本 ≤1%）、Rust R1/R2 sidecar、链式越权接二次确认。

## 12. 执行记录（v5.5 P2-R1 原型，2026-11-29）

R1 的第一刀不是"把 WAF 重写一遍"，而是**先量清楚哪一段值得搬**。新增 `guard/tsg-guardd`
（Rust，仅 serde_json 依赖，行 JSON over UDS）+ Go 客户端 `guardrust.go` + 对拍脚本
`scripts/guard-compare.sh`，跑 236 条样本（220 良性 + 16 攻击）与两档长文本：

| 场景 | Go 进程内 | Rust sidecar（含 UDS 往返） | 结论 |
|---|---|---|---|
| 短文本 p50（≤ 200 字节） | 26–34µs | 80–100µs | **留在 Go**，sidecar 纯亏 |
| 13.7KB 文本 | 14.4ms | 0.59–0.82ms | 搬，约 20× |
| 137KB 文本 | 142–156ms | 4.4ms | 搬，约 32× |

判定一致率：236 条中 6 条口径差异（`a && whoami`、`{{7*7}}`、`${7*7}`、`sqlmap/1.7`、
`UNION ALL SELECT 1,2,3` 等，Rust 侧更严），Go 命中 11 / Rust 命中 15。差异全部落在
"字段/长文本扩展规则"上，不是核心规则——说明两套规则需要显式对齐表，不能凭"应该一样"。

**由此定 R1 的接线口径**：只有当待扫文本 > 4KB 时才走 sidecar（此时 Go 侧已是毫秒级，
UDS 的 80µs 完全可忽略）；短文本继续进程内。`security.rustGuardShadow`（默认关）只做影子对拍，
不影响判定；sidecar 连不上/超时一律回退 Go，不留单点。

下一步（R1 收尾）：把 6 条差异逐条对齐或确认"故意更严"，再把 >4KB 分支接进
`wafScanBody` 的长文本入口，并用 220 条语料复验误报率不上涨。

### 12.1 R1 收尾（同日完成）

- **口径对齐到 0 差异**：236 样本、strict 与 normal 两档均 0 差异。过程中做了两种方向的修：
  Rust 侧去掉全局 SSTI/扫描器 UA（那是字段扩展与请求头的事）、命令注入要求"命令 + 参数/绝对路径"；
  Go 侧把 `union all select` 补进规则、把过宽的 `insert into`/`delete from` 换成 `; insert|delete|update|drop`
  （纯 DML 语句在技术讨论里太常见，是误报源）。误报基线随之从 1/220 降到 **0/220**（chat 深扫与字段扫描都是 0）。
- **>4KB 影子对拍已接线**：`wafScanBody` 在文本 >4KB 且 `security.rustGuardShadow=true` 时调用 sidecar，
  结果只写审计 `GUARD_RUST_DIFF`（首次生效写 `GUARD_RUST_COMPARE_ACTIVE`），判定仍用 Go；sidecar 故障写
  `GUARD_RUST_UNAVAILABLE` 并继续。端到端实测：strict + 40KB 工具参数 → 403，审计只有 `COMPARE_ACTIVE`、无 DIFF。
- **一处顺带发现**：normal 档下工具参数里的 SQLi 本来就不扫（规则标 strict），Rust 无条件扫会造成"替换后更严"，
  已按 strict 分档对齐——这类差异只有对拍能发现，靠读代码很容易漏。
