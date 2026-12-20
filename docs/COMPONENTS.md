# 轮子索引（COMPONENTS）

一页看完：这个仓库里已经有什么轮子、在哪、怎么调、什么不要重写。

规则只有两条：

1. 动工前先查这张表，表里有就用，不新写一遍；
2. 表里没有的能力才允许新建文件，建完必须在这里补一行。

| 能力 | 位置 | 对外面 | 一句话 | 不要重写的东西 |
| --- | --- | --- | --- | --- |
| HTTP 响应 / 请求元信息 | `internal/kernel` | `WriteJSON` `WriteJSONStatus` `RequireMethod` `ClientIP` `SanitizeField` `IsHTTPURL` | 全仓唯一的 JSON 输出与请求工具层，依赖图最底层 | 不要再手写 `w.Write([]byte(...))` 拼 JSON |
| 文本清洗 | `internal/kernel` | `SanitizeField` | 抹控制字符、截断、去注入换行 | 不要再写第二套 sanitize |
| 四平台采集 | `internal/platform` | `platform.Current()` → `Provider`；`NewCollector(interval)` | Linux/Windows/darwin/android 的系统采集抽象，哨兵错误区分"没权限/不可用/真的空" | 不要在业务层写 `exec.Command` 调 tasklist/netstat |
| 采集缓存 | `internal/platform` | `Collector.Snapshot()` | 后台 30s 轮询 + 立即返回快照 | 不要在请求热路径现场采集 |
| 受限 shell | `internal/shell` | `New(host, kb, version)`、`(*Shell).Run(c, cmd, args, intent)`、`Preflight`、`Execute`、`CapabilitiesFor`、`AuthorizeFor` | 六层闸门 + 信任级白名单 + 具名命令注册表，无 os/exec | 不要再做"给 agent 一个真 shell"的设计 |
| 信任级 | `internal/shell` | `Trust`（none/observe/write/privileged）、`roleTrust` | 角色→信任级映射是白名单唯一口径 | 不要在 handler 里另写一套角色判断 |
| 闸门判定 | `internal/shell` | `Decision{Allowed, Layer, Reason, Trail}` | 六层逐层 ok/deny，拒绝能定位到层 | 不要自建"检查流水线" |
| 脱敏（结构层） | `internal/secret` | `MaskTree(node)`（根包薄壳 `maskSecretsInTree`）| 按键名模式递归把任意 JSON 树的密钥打码 | 不要按字段硬编码白名单（加一家 provider 就漏） |
| 脱敏（值层） | `internal/secret` | `ScrubValues(s)` | 把真实密钥值在任意文本里替换成 `***` | 不要把密钥原文写进日志/审计/错误体 |
| 脱敏（出口守卫） | `internal/secret` | `Scrub(v)` `ScrubJSON(v)`（根包 `scrubDS`）| 工具结果的统一出口，双层清洗 | 不要绕开 `scrubToolResult` 直接返回工具结果 |
| 密钥键名判定 | `internal/secret` | `IsKeyName(k)` | 词边界 + 白名单，避免 monkey/keyboard 误伤 | 不要用裸 `strings.Contains(k,"key")` |
| MCP 工具钉扎 | 根包 `mcppin.go` | `mcpPinFilter` `mcpPinVerifyCall` `mcpPinApprove` `mcpToolFingerprint` | (服务器,工具) 定义指纹钉死，新增/变更 fail-closed | 不要信任 `tools/list` 的原始输出直通模型 |
| 钉扎原始通道 | 根包 `mcp.go` | `callExternalMCPOpt(..., rawList=true)` | 钉扎自检必须读未过滤列表，否则批准空转 | 不要让"复核/批准"吃自己过滤后的输出 |
| 审计哈希链 | 根包 `auditv2.go` | `auditV2Write(action, tenant, group, user, ip, detail, trace)`、`auditV2Verify(day)` | 每条带 prevHash + SHA-256，按天切文件，可全链重算 | 不要另写一份"审计日志"txt |
| 审计入口 | 根包 `main.go` | `auditLog(action, user, detail)`、`auditLogT` | 统一走 fileLog + 哈希链 + syslog，落盘前两次清洗 | 不要直接 `fileLog` 写业务事件 |
| 零信任基线对账 | 根包 `whitelist.go` | `wlReconcile(reason)`、`wlKind*` 常量 | 白名单基线变更必留审计、fail-closed | 不要静默追加白名单条目 |
| 知识库 | 根包 `knowledgebase.go` | `(*KnowledgeBase).Put/Get/List(category,minLevel)/Delete` | 分级（public/internal/confidential）加密存储 | 不要在别处再写一个"记忆"存储 |
| 能力令牌 | 根包 `agentintent.go` | `capIssue(user,role,cmd,intent)`、`capVerify(...)`、`capRevokeJTI/User/All` | HMAC 签名 + 四要素绑定 + 次数上限 + 可吊销 | 不要用长期 API Key 代替一次性授权 |
| 意图声明 | 根包 `agentintent_http.go` | `POST /api/agent/intent` | 先声明再执行，声明进审计 | 不要让写类命令免声明执行 |
| 语义护栏 | 根包 `semanticguard.go` + `internal/semanticguard` | 静态 deny → 灰区模型判定；无引擎默认规则降级（可切严格 503） | 静态规则 AI 不可推翻，降级只得更保守并写审计 | 不要把静态 deny 交给模型裁量 |
| 路由与角色矩阵 | 根包 `tenant.go` / `routes.go` | `rbacCheck(id, method, path)`、`routeClass`、`requireRole` | 角色×端点类逐格 allow/deny，代码层硬编码 | 不要在 handler 里发明新的权限判定 |
| 模块开关 | 根包 | `moduleEnabledByID(id)`、`moduleRoute` | 功能按模块开关，关掉即不起作用 | 不要用配置字符串自己判断 |
| 组网设计（未落地） | `docs/MESH_DESIGN.md` | 设计稿，无代码 | SWIM 成员 + 能力卡 + 批采样/晚绑定/DRF 调度，复用本地六层闸门 | 不要新建第二条执行路径，不要默认开 mesh |
| 智能体计划 | `internal/agent` | `Choose(goal, Request{ManualSteps,Template}, llm)`、`(*Runner).Run(plan,user,role,capToken)`、`Verify(plan, items)` | 意图→计划→逐步授权执行→验证；模板/手工零模型依赖 | 不要让计划自带授权、不要用模型自述当验证结论 |
| 计划 HTTP 面 | 根包 `agentplan_http.go` | `GET/POST /api/agent/plan`、`POST /api/agent/plan/run` | 三来源出计划 + 执行并出报告；shell 步骤仍要 cap_token，多步 shell 用 cap_tokens 按 step_id 分令牌；计划级 60s 墙钟，超时剩余步骤不执行；生成响应带 availableChecks/checksUsed，check 名不合法直接 422 | 不要再开一条"计划免闸门执行"的接口 |
| 内置检查器 | 根包 `agentplan_http.go` | `agentCheckAdapter.Run(name)`、`agentKnownChecks`、`(*Plan).ValidateWithChecks(known)` | platform.resources / modules.state / guards.state / audit.chain / caps.state / whitelist.baseline / secret.state；check 步的名字在生成阶段就对照注册表核验，模型幻觉名字直接拒 | 不要在检查器里写任何有副作用的动作；新增检查器要同步 `agentKnownChecks`（有测试守） |
| 编译档案 | 根包 `buildprofile.go` | `profileAllowsModule(id)`、`profileName()`、`deniedIn(prof,id)` | 三档裁剪（full/node/sensor）是编译期上限，运行时开关只能在其内收回 | 不要在业务代码里 import 判断 `buildProfile`，一律走 `profileAllowsModule` |
| 档案构建 | `scripts/build.sh` | `bash scripts/build.sh [full\|node\|sensor]`、`--check` | 三档产物落 `dist/`，`--check` 只做交叉编译校验 | 不要再手写 `go build -tags` 命令行 |
| 版本与文档 | `VERSIONING.md` `README.md` `CHANGES.md` | — | 对外只认一套号段，五处同改 | 不要让代码、README、徽章三处各说一套 |

## 架构决策记录（ADR）

为什么这么定的理由在 `docs/adr/`（0001 fail-closed、0002 禁 exec、0003 SWIM、0004 锁分档、0005 守卫编排链、0006 签清单）。改行为先改 ADR。

## 包抽取的既有样板

凭证脱敏已从根包抽成 `internal/secret`：实现进包、根包只留薄壳（旧函数名 + 配置快照注入 + 缓存失效钩子）。
后续抽 `internal/audit` / `internal/guard` 照这个样板做——先注入依赖（不带全局变量进包），再留薄壳保证调用点与测试零改动。

## 提交前自检

一条命令：`bash scripts/check.sh`。它跑 gofmt -s、go vet、全量测试、六目标交叉编译，输出 PASS/FAIL 汇总。

## 新增轮子的判定

1. 先在本表搜：能力是否已被某个既有组件覆盖；
2. 覆盖了就复用，参数不够就扩既有组件的函数，不要新开一个"差不多的"；
3. 确实没有，才新建文件，并在本表补一行（能力/位置/对外面/一句话/不要重写的东西）。
