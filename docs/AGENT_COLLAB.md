# 智能体协作面与"每智能体一台浏览器"（v5.5.0）

状态：**v5.5.0 首版落地**（协作总线 + 委托票据 + 身份登记 + 浏览器会话经纪 + HTTP 面，默认关闭）。
本文是施工依据与安全论证，不把"计划中的"写成"已有的"。

## 一、为什么这件事是壁垒，而不是附属功能

网关原本的定位是"一台机器上一个守着 AI 的进程"。一旦允许多个智能体互相调用，问题立刻变形：

- 单个 agent 被提示注入，损失是"它自己的权限"；agent 之间能互相调用，损失变成"横向移动"——被注入的 agent 可以借一个可信 agent 的名义去读它本来读不到的东西。
- 浏览器是最大的串味点。共用一台浏览器 = 共用 cookie、登录态、缓存、下载目录。一个 agent 打开的后台，另一个 agent 可以直接读到。
- 跨客户端协作（家里一台、办公室一台、云上一台）如果靠"内网就算可信"，那等于把网关降级成路由器。

所以这里的取舍很明确：**网关不做"消息转发器"，做"授权与证据的签发者"**。智能体之间不直连、不共享内存、不共享浏览器 profile；每一次委托都要一张网关签的短票据，票只能越用越窄，且必须进哈希链审计。

## 二、调研结论（只留有用的，不堆材料）

1. **A2A（Agent2Agent）已经给出成熟的"智能体对外协议"形状**：Agent Card 描述身份/技能/鉴权方式，发现走 `/.well-known/agent-card.json`，任务有明确生命周期（submitted/working/input-required/completed/failed/canceled）；安全上不发明私有标准，生产必须 HTTPS，凭据放 HTTP 头不放消息体，认证失败 401、已认证但无权 403；Agent Card 可用 JWS（RFC 7515）+ JCS（RFC 8785）签名防篡改。
   来源：<https://a2a-protocol.org/v0.2.6/specification/>、<https://agent2agent.info/docs/faq/>
2. **A2A 的威胁面也被点名**：Agent Card 可能含敏感信息（需访问控制），不要把静态密钥写进卡片；"能力卡质量参差"会直接影响发现与安全姿态。来源：<https://arxiv.org/pdf/2504.16902v1>
3. **浏览器隔离的正确单位是 browser context，不是窗口**：Playwright 的 context 等价于"全新 profile"，cookie/localStorage/sessionStorage 完全隔离，创建成本毫秒级；官方也明确"不同用户用不同 context"是标准做法。来源：<https://playwright.dev/python/>、<https://playwright.nodejs.cn/dotnet/docs/browser-contexts>
4. **开源实践也在往"每 agent 一台浏览器 + 默认拒私网"走**：OpenClaw 给 agent 独立 Chromium profile、CDP 控制、并给出"默认阻断私网/内网目标"的 ssrfPolicy；Obscura 把"每 agent 一个零状态会话"当产品定义。来源：<https://cryptoclawdocs.termix.ai/tools/browser>、<https://www.obscura.sh/>
5. **反面教材同样清楚**：`browser act kind=evaluate` 能在页面里执行任意 JS，提示注入可以借此把浏览器变成任意代码执行面——所以"能评估 JS"必须是可关的开关，而不是默认能力。

结论：**协议不自己发明（对齐 A2A 的 Card/任务形状），隔离不自己写渲染（交给 Playwright/CDP），但授权、票据、审计、默认拒绝必须自己握在网关手里**。这正好是我们能形成壁垒的地方：开源给你组件，不给你"跨 agent 的信任边界"。

## 三、四层结构与数据流

```
  agent A ──(1) 取票──▶ 网关网关 /api/collab/token
     │                        │ 签 Delegation（subject/target/skill/深度/TTL≤5min）
     │◀───────────────────────┘
     │
     │ (2) 带票提交委托 /api/collab/delegate {from,to,skill,intent,payload_sha256,nonce,path}
     ▼
  ┌───────────── 网关协作总线 ─────────────┐
  │ 身份锚：agentID ↔ 公钥（enroll，可过期） │
  │ 能力卡：自签名 + 必须匹配身份锚           │
  │ 票据：验签 → 主体/目标/技能/深度/TTL      │
  │ 任务：防重放(nonce)、票据一次性(JTI)、防环 │
  │ 审计：哈希链，允许也记、拒绝也记           │
  └────────────────────────────────────────┘
     │ (3) 只回执，不回正文
     ▼
  agent B（自己按本地六层闸门再判一次）
```

正文不进网关：任务只带 `payload_sha256`。网关是控制面，不是数据面——这既省带宽，也避免"网关被当成透明代理"。

浏览器面：

```
agent ──▶ /api/collab/browser/open   → 分配独立 profile 目录（0700）+ 下载目录
      ──▶ /api/collab/browser/navigate → 协议/域名白名单/私网/凭据 URL 检查 + 页面配额
      ──▶ 外部 Chromium/Playwright 用 --user-data-dir=<profile> 启动
```

## 四、已落地（v5.5.0 代码事实）

| 能力 | 位置 | 关键约束 |
|---|---|---|
| 委托票据 + 衰减 | `internal/collab/delegation.go` | ed25519 签名；v5.5.84 起可选 ML-DSA 附加证明（`PQ` 字段）；子票只能缩目标/技能/深度/TTL；`MaxDepth=0` 不得再转 |
| 协作总线 | `internal/collab/bus.go` | 未登记不能注册；非白名单票据一律拒；nonce 与 JTI 都一次性；拒绝也写审计 |
| 身份登记 | `internal/collab/enroll.go` | agentID 钉公钥 + 有效期；换钥需管理员显式重登记 |
| 审计哈希链 | `internal/collab/bus.go` | `VerifyChain()` 离线重算，改一个字段即断链报出序号 |
| 浏览器会话经纪 | `internal/agentbrowser/broker.go` | 每 agent 独立 profile（0700）；默认拒绝一切导航；私网/回环默认拒；页面/会话配额；TTL 回收 |
| HTTP 面 | `collab_http.go` | 默认 404（`state/collab-policy.json` 未启用）；写操作要求 admin；异常只回 code 不回内部细节 |

测试：`internal/collab`（票据衰减/冒名/重放/环/审计篡改）、`internal/agentbrowser`（profile 隔离/权限/遍历名/白名单/配额/TTL）、`collab_http_test.go`（端到端：登记→注册→签票→委托→审计→浏览器）。

v5.5.84 的双签口径：根票与子票的 Ed25519 签名不变，额外 `PQ` 字段携带 ML-DSA 证明；
Ed25519 身份钥给 ML-DSA 公钥签绑定消息，验签先验绑定再验 ML-DSA。`mesh.requirePQ` 管
mesh 卡/信封，也驱动 `Bus.RequirePQ` 决定是否强制要求票据带 PQ；旧票据没有 `PQ` 字段，
默认策略下照常可用，只有显式严格策略才拒收。

## 票据吊销

票据默认只有"到期"这一种死法，最坏窗口等于 TTL（≤5 分钟）。要"现在立刻收回"，调
`POST /api/collab/revoke`，body 是那张票据本身（JSON）。三条规则：

1. 只吊销网关自己签过的票——吊销表不能变成"谁都能塞垃圾 jti 把别人票打掉"的入口；
2. 吊销记 jti **和**摘要，子票只带父摘要（`Parent`），所以吊销父票自动连坐它派生出的全部子票；
3. 幂等：重复吊销同一张票返回成功，不报错（对齐 RFC 7009 §2.2 的语义）。

## 五、威胁模型与对策（这张表是验收口径）

| 威胁 | 现状 | 对策 |
|---|---|---|
| 冒名注册（自称某 agent） | 已挡 | 身份锚 enrollment：卡公钥必须等于登记公钥；登记过期即失效 |
| 转授权放大（一张票滚成全权） | 已挡 | 单调衰减：target/skill 子集、深度 -1、TTL 不增 |
| 票据长期有效/被偷后长期可用 | 已挡 | TTL ≤ 5 分钟 + JTI 一次性；总线侧再卡上限 |
| 重放同一任务 | 已挡 | nonce 24h 去重；票据 JTI 复用即拒 |
| 协作成环 / 无限跳转 | 已挡 | `path` 记录 + 目标重复即拒 + 深度上限 8 |
| 审计被事后改 | 已挡 | 哈希链逐条 `prev/hash` 重算，返回首个断点 |
| 跨 agent 浏览器串会话 | 已挡 | 每会话独立 profile + 独立下载目录；启动参数钉死 user-data-dir |
| 票发出去了想立刻收回 | 已支持（v5.5.4） | `POST /api/collab/revoke`（admin）只认网关自签的票；吊销父票按摘要连坐，所有子票下一次 `Submit` 直接 `token_revoked`；重复吊销幂等 |
| agent 把浏览器当外带通道 / 撑爆磁盘 | 已挡（v5.5.3） | 每会话下载配额：文件数（默认 200）+ 字节（默认 64MB）；超限后 `Navigate` 直接拒，只有 `Navigate` 成功才允许下一次导航；会话过期时下载目录清空（profile 保留取证） |
| 页面被重定向到一个没校验过的新域名 | 已挡（v5.5.2） | 解析锁：只认本会话 Navigate 校验并钉住的 host，其余 `MAP * ~NOTFOUND`（Chromium `ERR_NAME_NOT_RESOLVED`）；在解析层而不是 HTTP 层收口，所以 `302` 换域名同样打不开 |
| 浏览器被指去内网/元数据服务 | 已挡（v5.5.1） | 域名白名单 + **DNS 解析后逐个 IP 复判**（私网/回环/链路本地/组播/未指定/IPv4-mapped）+ 解析失败按拒绝；命中后把域名钉到已校验 IP（`--host-resolver-rules`），堵住"校验完再换地址"的 TOCTOU |
| 提示注入跨 agent 传播 | 部分 | 票据限 target/skill；正文不进网关；但"B 是否把 A 的话当指令"仍要 B 侧做内容分级（下一轮接 semanticguard） |
| 一人多 agent 的权限叠加 | 待做 | 现在按 agentID 独立授权；缺"同一 owner 的 agent 组"聚合视图与配额（下一轮） |
| 跨客户端传输 | 待做 | 目前是单网关 HTTP 面；跨客户端走 mesh 已验签的信封（v5.5.1 接） |

## 六、开源结合方式（明确"用谁的、不用谁的"）

- **协议形状对齐 A2A**：`AgentView` 就是精简版 Agent Card（身份/技能/等级/有效期）；任务字段与 A2A Task 同构（id/from/to/skill/intent/deadline/path）。不自研第二套"智能体协议"，也不假装已经是 A2A 的完整实现（流式、push notification、extended card 都还没做）。
- **浏览器交给 Playwright/CDP**：我们只做"分配 profile + 出口策略 + 配额 + 审计"，渲染与自动化由成熟驱动做。对外暴露 `Session.Args()`，等价于 Playwright `browser.newContext()` 的硬隔离版本。
- **MCP 工具按 agent 授权**：工具白名单与 `tools_allowlist.go` 已有，下一步把"某 agent 能调哪些 MCP 工具"绑到能力卡技能上，而不是全局开关。
- **不引入第三方 Go 依赖**：A2A 的 JSON-RPC 形状可以手写（结构简单），不引 SDK；浏览器驱动在外部进程，Go 侧只走 HTTP/CDP，`go.sum` 继续为空。

## 七、路线图（每步可独立验收）

- **v5.5.0（本次）**：总线/票据/身份/审计/浏览器经纪 + HTTP 面 + 默认关闭。
- **v5.5.1**：跨客户端——把 A2A 风格任务信封接到 `internal/mesh` 的签名信封上，跨机走已有的 Ed25519 + 防重放，不新增协议。
- **v5.5.1（本次）**：浏览器 DNS 解析后私网复判 + 域名→IP 钉住（`--host-resolver-rules`）+ 静态钉住表（`pins`）。
- **v5.5.2（本次）**：解析层默认拒绝（`lockResolve`，未钉住即 `~NOTFOUND`），把重定向缺口从 HTTP 层降到 DNS 层收口；配置矛盾在启动期报错。
- **v5.5.3（本次）**：每会话下载配额（文件数 + 字节数）+ 过期即清下载目录 + 符号链接不计入。
- **v5.5.4（本次）**：票据主动吊销（`POST /api/collab/revoke`）+ 父票吊销连坐子票 + 幂等。
- **v5.5.5**：驱动侧钩子（`onBeforeRequest` / `will-download`）实现逐跳与实时掐断；域名白名单热更新。
- **v5.6.x**：协作内容的"不可信输入"分级（agent 间消息默认按 untrusted 处理，进 semanticguard）；按技能绑定 MCP 工具；协作审计并入 `tsg-audit-verify` 的日链。

## 八、运维（默认关闭，怎么开）

`state/collab-policy.json`（无密钥，纯策略）：

```json
{"enabled": true, "allowDomains": ["example.com", "*.docs.example.com"],
 "allowPrivate": false, "maxSessions": 2, "maxPages": 32, "sessionTTLMinutes": 30,
 "pins": {"example.com": "93.184.216.34"},
 "lockResolve": true, "maxDownloadFiles": 200, "maxDownloadMB": 64}
```

开启顺序：写策略文件 → 重启网关 → `POST /api/collab/enroll` 钉 agent 公钥 → agent 用自己私钥签 Agent Card 并 `POST /api/collab/register` → `POST /api/collab/token` 取票 → `POST /api/collab/delegate`。

关掉只需把 `enabled` 改 false：协作面立刻 404，票据与已开会话不自动清理（需要重启回收），这一点写清楚，避免"以为关了就干净"。

## 九、已知边界（不许拿它吹牛）

- 单网关内协作已通；跨客户端还是"计划"，没接 mesh。
- 浏览器只做"策略与分配"，没有内建 Chromium；没装驱动的机器上 open 成功但导航不会真的发生——这是设计（控制面与执行面分离），但文档必须说清。
- v5.5.2 用解析锁（`MAP * ~NOTFOUND`）在 DNS 层挡住"重定向到未校验域名"，但**已钉住的 host 内部再跳到它自己的子路径/兄弟域名仍不可逐跳看内容**；精细到"哪一跳、什么方法、带什么 body"仍需驱动侧 `onBeforeRequest` 或本地反代。DoH/自定义解析器还没接。
- 下载配额靠"导航前核算目录"实现：**驱动在某次导航期间连续下载、直到导航完才被发现超限**，这一跳的字节已经落盘；要真正实时掐断需要驱动侧 `onDownloadWillBegin` / `will-download` 钩子。核算只数普通文件、不跟随符号链接，且到达上限即停止累加（防止"几百万小文件"把核算本身变成攻击点）。
- 解析锁要求驱动在 `Navigate` 之后按 `Session.Args()` 启动（args 里带着当时钉住的 IP）；换一个 host 需要重启驱动。白名单只能是字面域名，带 `*` 的条目会在 `NewBroker` 阶段直接报错。
- 票据吊销只有"过期"和"JTI 一次性"，没有主动吊销列表；泄露票据的最坏窗口 = TTL（≤5 分钟）。

---

## 六、v5.5.98 跨客户端智能体协作调研与落地（网关持久化任务队列）

### 6.1 调研结论：为什么必须依赖网关

对比现有协议与工具后，跨客户端协作缺的不是"再包一层 RPC"，而是**可审计的离线任务队列 + 短票据授权 + 客户端身份**：

1. **A2A（Agent2Agent）** 给出了 Agent Card、任务生命周期（submitted/working/completed/failed/canceled）与 401/403 语义，适合公网 HTTPS 的在线直连；但它默认双方可达，不解决家里/办公室客户端位于 NAT 后、离线重连、由网关统一收口鉴权与审计的问题。
2. **MCP** 是模型到工具/资源的上下文协议，不提供跨客户端长驻任务队列、客户端心跳与领取语义；把跨端任务塞进 MCP 工具调用会丢失队列持久化与终态证据。
3. **消息队列/自建 WebSocket 中继** 能转发消息，但把授权留给客户端自己判断，违背本仓库"网关做授权与证据签发者"的边界；也不天然复用现有委托票据、nonce/JTI 防重放与哈希链审计。
4. **因此网关的差异化能力是**：客户端只持有网关签发的一次性明文令牌（网关落盘只存 SHA-256 哈希）；管理面发单时网关签发深度 1 的委托票据并校验角色下限；任务在网关持久化排队，客户端上线后靠心跳/收件箱/原子领取/回传完成闭环；任何状态迁移都进协作审计哈希链，网关重启后任务不丢。

### 6.2 v5.5.98 落地事实

| 能力 | 位置 | 关键约束 |
|---|---|---|
| 持久化任务 Broker | `internal/collab/broker.go`、`internal/collab/bus.go` | 状态文件 `state/collab-bus.json`（原子写入，0600）；最多 128 客户端、任务终态裁剪上限 400；客户端令牌 `tsgcol_` 仅存 SHA-256 哈希，TTL 1 分钟–7 天（默认 24 小时）；在线窗口 45 秒；吊销客户端会取消其 queued/running 任务 |
| 任务生命周期 | `ApproveRemoteTask` / `ClaimRemoteTask` / `CompleteRemoteTask` | `queued → running → completed|failed`，过期自动 `expired`，取消 `cancelled`；仅所属客户端可领取/回传；结果上限 64000 字、错误 1000 字；nonce/JTI 一次性防重放 |
| 管理面 HTTP | `routes.go`、`collab_client_http.go` | `/api/collab/clients`（GET 列表；POST 需 admin，仅本次返回明文 token）、`/api/collab/clients/revoke`、`/api/collab/dispatch`（角色下限 admin/global_admin/team_lead/user，`waitSeconds` 0–120，超时返回 202 + `pending:true`）、`/api/collab/tasks`（列表/按 id 查询，返回 `ticketJti` 不返回票据本体） |
| 客户端面 HTTP | `collab_client_http.go`、`auth.go` | `X-TSG-Collab-Token` 或 `Authorization: Bearer tsgcol_*`；`/api/collab/client/heartbeat|inbox|claim|result`；协作面关闭统一 404；认证失败 401 并写 `COLLAB_CLIENT_AUTH_DENY` 审计；body 上限 512KB + `DisallowUnknownFields` |
| 审计事件 | `internal/collab/bus.go` 持久化哈希链 | `COLLAB_CLIENT_ENROLL/ENROLL_DENY/AUTH_DENY/REVOKE/CLAIM/RESULT`、`COLLAB_DISPATCH/DENY` 及任务 `expire` |
| 画布阶段流水线 | `canvas_compile.go`、`canvas_pipeline.go`、`canvas_modules.go` | 节点类型新增 `module`（内置模块动作经工具守门执行）、`plugin`（侧车插件 `/invoke` 声明动作）、`collab`（跨客户端智能体阶段，经网关发单并可选等待）；前一阶段输出默认作为后一阶段输入，模板支持 `{{goal}}/{{prev}}/{{context}}` |
| 画布定时执行 | `canvas_schedule.go`、`boot.go` | 支持 `interval`（1–10080 分钟）与 5 段 cron；状态落盘 `state/canvas-schedule.json`；每 10 秒 tick、同一画布防重入、执行前过入站扫描与语义分级、5 分钟超时；审计 `CANVAS_SCHEDULE_START/SKIP/SECURITY_BLOCK/DONE` |
| 前端 | `frontend/app.11.canvas.js`、`app.12.canvas-panel.js`、`app.13.orchestration-extra.js`、`index.html`、`app.css` | 画布工具栏新增模块动作/插件动作/跨端智能体节点；属性检查器可编辑目标客户端/技能/输入模板；新增「定时执行」与「跨客户端智能体协作」面板（令牌一次性显示、客户端心跳状态与吊销、直接派单、最近任务、审计链校验） |

### 6.3 已知边界与后续

- 跨端任务正文与结果会随 `state/collab-bus.json` 落盘（0600），供 NAT 后离线客户端重连领取；管理面查询可读正文，客户端面 inbox 只给摘要。不要把它当作端到端加密的不可信中继——信任根仍是网关主机。
- `/api/collab/client/*` 在主鉴权中间件按公开前缀放行，由 WAF 与 `collabClientGuard` 独立 fail-closed 校验令牌；它不暴露任何管理面权限。
- 侧车插件 `/invoke` 需要插件处于 running 且 manifest 声明 action；本轮测试覆盖内置模块动作与跨端阶段，插件运行路径沿用既有 sidecarHub 逻辑。
