# TarsSecureGuard API 参考

> 本文件是**叙述**，不是清单。权威清单是自动生成的 `docs/API_ROUTES.md`
> （共 172 条，与 `routes.go` 强一致，由门禁校验）；本文件已写了哪些、还差哪些，
> 看 `docs/API_COVERAGE.md`。两边的交叉校验由 `scripts/check-api-docs.py` 负责：
> 这里写了代码里不存在的接口会直接让门禁失败（幽灵路由），
> 没叙述的接口数记在 `docs/spec/api-docs-uncovered.baseline`，只许降不许升。

## 通用规范

- **Base URL**: `http://127.0.0.1:18889`（端口在代码里写死，`TARS_PORT` 不生效）
- **鉴权**: 优先读请求头 `X-API-Key: <apiKey>`；没有该头时回落到
  `Authorization: Bearer <apiKey>`。密钥由网关在 `gateway-key.txt`（与可执行文件同目录）
  自动轮换，**不存在"默认密钥"**——老文档里的 `tars-gateway-key` 只是离线演示值，
  联网环境请删掉并让网关自己生成。
- **内容类型**: 写接口一律 `application/json`；部分写接口会拒绝 `text/plain`
  （避免 CORS 简单请求绕过预检）。
- **脱敏**: 响应默认对 PII/密钥类字段打码。需要原样数据（例如 Mesh 能力卡要交给
  对端验签）时，处理器会在响应头写 `X-TSG-Mask: off`，该类响应不做脱敏。

---

## 1. Chat API

### POST /api/chat/completions
OpenAI 兼容的聊天补全端点。

**请求体**
```json
{
  "model": "gpt-4",
  "messages": [{"role": "user", "content": "hello"}],
  "temperature": 0.7,
  "stream": false
}
```

**响应**
```json
{
  "id": "chatcmpl-xxx",
  "object": "chat.completion",
  "choices": [{
    "message": {"role": "assistant", "content": "Hi there!"}
  }]
}
```

**错误码**
| 状态码 | 说明 |
|--------|------|
| 401 | API Key 无效 |
| 503 | 模块已关闭 |
| 429 | 速率限制 |

---

## 2. Admin API

### GET /api/admin/logs
获取系统日志。

**参数**: `?level=INFO&limit=100`

**响应**
```json
{"logs": ["[INFO] TarsSecureGuard v4.15.0 starting..."]}
```

### GET /api/admin/config
获取当前配置（密钥脱敏）。

### POST /api/admin/config
更新配置。

### GET /api/admin/modules
获取模块状态列表（v5.5.95）：内置模块含 `locked`/`lockReason`/`source`，外部插件模块
（`plugin:<id>`）含 `running`/`state`/`settingsSchema`/`settings`（敏感字段脱敏）及
`pluginDir` 指引；安全底座与核心入口锁定不可关闭。

### POST /api/admin/modules
启用/禁用模块（`{"id":"…","enabled":true|false}`）。安全底座与核心入口拒绝关闭；
`plugin:<id>` 用于开关外部插件模块，写入 `config.json modules.plugin:<id>` 并触发热重载。

### POST /api/admin/modules/settings
保存外部插件设置（`{"id":"plugin:<id>","settings":{…}}`）。按 manifest 声明的
`settings` schema 校验类型/范围/可选项，敏感项留空保持不变且响应脱敏；写入
`sidecar.modules.<id>.config` 后经 `/init` 热下发，变更进审计。

---

## 3. 安全中心 API

### GET /api/admin/security/status
安全总览（威胁数、WAF 拦截数、健康度）。

### POST /api/admin/security/scan
执行安全扫描。

### GET /api/admin/security/waf-logs
WAF 拦截日志。

---

## 4. 知识库 API

### POST /api/kb/ingest
摄入文档。

**请求体**
```json
{"title": "doc1", "content": "..."}
```

### POST /api/kb/query
查询知识库。

**请求体**
```json
{"query": "什么是 TSG"}
```

### GET /api/kb/docs
列出已摄入文档。

---

## 5. Obsidian API

### POST /api/obsidian/sync
同步整个 Vault。

**请求体**
```json
{"vault_path": "/path/to/vault"}
```

### POST /api/obsidian/parse
解析单条笔记。

---

## 6. 语音纠错 API

### POST /api/voicecorrection/correct
纠正语音输入文本。

**请求体**
```json
{"text": "今天的天气真不错"}
```

---

## 7. 企业互操作 API

### POST /api/v1/interop/receive-command
接收 TarsEnterprise 指令。

**请求体**
```json
{
  "command": "sync_role",
  "target": "admin",
  "payload": {"role_id": "admin"},
  "source": "tars-enterprise"
}
```

### GET /api/v1/interop/events
SSE 实时事件流。

---

## 8. 自动更新 API

### GET /api/admin/update/status
更新状态。

### GET /api/admin/update/check
检查新版本。

### POST /api/admin/update/apply
应用更新（自动重启）。

### POST /api/admin/update/rollback
回退到上一版本。

---

## 9. 运行状态与探针

### GET /health
存活探针，不需要鉴权，返回进程是否起来。给编排器/脚本用，别当业务接口。

### GET /ws/events
WebSocket 事件流（状态推送、审计事件）。前端「实时」那一栏靠它，不是轮询。

### GET /api/status
网关总览。默认只回摘要：`models_total` / `models_running` 这类计数在，
完整模型目录被挪走了（5 秒轮询没必要拖 8KB 的模型表）。
需要完整模型列表时显式带 `?with_models=1`，老客户端靠这个保持兼容。

### GET /api/stats · GET /api/stats/history
当前统计快照 / 历史曲线。前者是"现在多少"，后者是"过去一段时间怎么变的"，
两个都跟随 `stats` 模块开关，模块关闭时返回 503。

---

## 10. Mesh 组网 API（默认关闭）

组网接口都受 `mesh` 模块开关约束：模块没开时统一 404，这是默认姿态——
网关不会因为"恰好有这个路由"就把组网面暴露出去。`/api/mesh/discover` 是唯一例外：
禁用时也返回 `enabled:false` 和本机身份，供页面画开启引导。

### GET /api/mesh/status
本机 Mesh 侧车（Rust sidecar）是否可用。返回 `platform` / `available` / `path`，
可用时带 `version`；定位到二进制但 `--version` 跑不起来时带 `error`。
`available:false` 不代表组网坏了，Go 回退路径照样能做放置调度。

### POST /api/mesh/schedule
任务放置调度。请求体是 `WireRequest`（`jobs`、`offers`，可选 `nowMS` 指定评估时刻）。
返回 `engine` 字段说明这一轮是谁算的：`rust` 表示侧车算了，`go` 表示回退；
侧车失败时额外带 `fallbackReason`，结果里是 `assignments` 与 `rejects`。

### GET /api/mesh/card
导出本机能力卡（`nodeid/agentid/endpoint/pubkey/level/sig` 等）。
这张卡要原样交给对端验签，所以整条响应标 `X-TSG-Mask: off` 跳过脱敏——
v5.5.64 的真实故障就是 `endpoint` 被 IPv4 规则打成 `****:9443`，签名必然不过。

### POST /api/mesh/join
把对端能力卡登记进来。卡签名校验失败返回 403，并写一条 `MESH_JOIN_REJECT` 审计；
成功返回 `{"ok":true,"node":...,"agent":...}` 并写 `MESH_JOIN` 审计。

### POST /api/mesh/task
接收任务信封（`envelope` + 可选 `payloadBase64`，上限 256KB）。
**当前只做准入，不执行 payload**：验签、级别、配额过了就 `accepted:true`，
执行器要等 sandbox + agent loop 接进来。别把"接收成功"理解成"任务跑完了"。

### GET /api/mesh/members
当前成员列表，每项是一张能力卡副本，同样 `X-TSG-Mask: off`——
这一跳不解码，下一跳就没法验签。

### GET /api/mesh/discover
附近设备与本机身份。返回 `enabled` / `moduleEnabled` / `autoDiscover` / `running` /
`addr` / `local` / `peers`。`peers` 里每项带 `card`、`fingerprint`、`addr`、`lastSeen`、
`trusted`、`connected`；卡片同样跳过脱敏，因为下一步可能直接交给 `/api/mesh/trust` 验签。
只发现不等于信任：未信任的卡只出现在 `peers`，不会自动进 Hub。
禁用时仍返回 200 和 `enabled:false`，前端据此显示“开启多设备互联”引导。

### POST /api/mesh/discover/scan
立即广播一次发现信标。发现器还在启动时返回 503 并提示 1–2 秒后重试；
成功返回 `{"ok":true}`。

### POST /api/mesh/trust
请求体 `{"card": <能力卡>, "accessKey": "<团队访问密钥>"}`。团队设置过访问密钥时必须带对，
错钥只返回笼统提示；其余校验为验签、过期检查、拒绝本机、按 `sha256(pubkey)[:8]` 指纹去重，
最多 128 台；首次信任写入 `mesh.trustedFingerprints` 并落盘，然后登记进 Hub。
失败返回 400/403 和可读原因；成功返回 `{"ok":true,"node":...,"fingerprint":...}` 并写
`MESH_TRUST` 审计。信任钉的是公钥指纹，设备改 `nodeId` 不会让旧信任失效。

### GET · POST /api/mesh/profile
团队身份。GET 返回 `nickname` / `role`（owner 老板 / admin 管理员 / member 员工）/
`roleLabel` / `fingerprint` / `ownerFingerprint` / `accessKeySet` / `accessKeyHint` /
`canNotify`。POST 保存 `{"nickname":"1-32 字符","role":"owner|admin|member"}`；
设成老板时把本机指纹写进 `mesh.ownerFingerprint`。昵称和角色会随发现信标签名广播。

### POST /api/mesh/access-key
生成团队访问密钥，body 可带 `{"rotate":true}`。明文只在生成这一次返回，配置里只存
`sha256` 和末尾 6 位提示；已设置时若不带 `rotate` 只返回提示，不回显旧钥。
只有老板/管理员能生成。轮换只影响下一次新设备加入，已信任设备不会被自动踢掉。

### POST /api/mesh/notify/send
团队通知发送，body `{"text":"1-2000 字符","recipients":["指纹…"]}`；`recipients` 为空表示
所有已连接设备。仅本地角色为老板/管理员可发。消息用 mesh 私钥签名，复用发现器的
UDP 通道（`TSG-TEAM/1`）发到对端，不对局域网再开 HTTP 端口。

### GET /api/mesh/inbox
本机团队通知收件箱，返回 `messages` / `unread` / `count`。只列出通过签名校验、
且发送方为已信任设备的通知；本机钉了老板指纹时，只收这台老板设备的通知。

### POST /api/mesh/inbox/read
标记已读，body `{"ids":["…"]}`；空数组表示全部标记已读，返回剩余 `unread`。

### GET /api/mesh/tasks
派工单列表。返回 `tasks`（自己派出的 `direction:"out"` 与派给自己的 `direction:"in"`）、
`counts`（assigned / running / waiting / done / rejected）和 `canDispatch`。
每张单有 `seq`（01–99 显示编号）、`title`、`detail`、`state`、`text`（回执/验收意见）、
`fromNickname` / `toNickname` 与设备指纹。

### POST /api/mesh/tasks/dispatch
派工，body `{"title":"1-60 字符","detail":"可选，最多 1000 字符","to":"目标指纹，空=所有已连接设备"}`。
仅老板/管理员可发。每个目标设备各生成一张独立工单，返回 `delivered` / `failed` / `seq` / `id`。
工单用 mesh 私钥签名，走发现器 UDP 通道（`TSG-TASK/1`）。

### POST /api/mesh/tasks/receipt
回执，body `{"id":"工单 ID","state":"running|waiting","text":"最多 500 字符"}`。
只能由被派工的一方发，且工单必须派给本机；回执发回派工人，同步更新本机账本。
对方离线时返回 409，提示等对方上线后再试。

### POST /api/mesh/tasks/verdict
验收，body `{"id":"工单 ID","accept":true,"note":"可选意见"}`。只能由派工人对自己派出的单发；
`accept:true` 置为已完成，`false` 置为已退回并带回原因，对方可再次回执。

---

## 11. 知识库 API（一套存储 + 一个索引）

### GET /api/kb/list
列条目。`?category=` 按分类过滤，`?min_level=` 限制最低密级（默认公开级）。

### GET /api/kb/get
按 `?id=` 取单条，取不到返回 404。

### POST /api/kb/setkey
设置知识库加密口令（`{"passphrase":"..."}`）。返回 `{"status":"user_key_set"}`，
口令本身不会回显。

### POST /api/kb/delete
删一条（`{"id":"..."}`）。**内置常识条目返回 409**——它们随版本提供、只读。
实现上先删索引再删存储：反过来的话存储删成功、索引删失败就会留下
"搜得到但取不到"的幽灵。

### GET /api/kb/stats
存储与索引的对照数：`entries`（条目数）、`byCategory`、`index`（索引块数）。
索引是投影不是事实，这个接口就是让两者差额可见。

### POST /api/kb/reindex
用存储重建索引，返回重建条数 `entries`、丢弃块数 `dropped` 和重建后的 `index`。
任何"索引和存储不一致"的怀疑都应该先跑它自愈，而不是改代码或手删数据目录。

### POST /api/kb/markdown/import
批量导入 Markdown（v5.5.95）：`{"files":[{"name":"笔记.md","content":"---…"}], "category":"notes"}`，
也支持单条 `{"title":"…","content":"…"}`。解析 YAML frontmatter、`[[wikilink]]` 与 `#tag`
写入统一知识库与倒排索引；上限 200 个文件 / 4MB。

### POST /api/kb/markdown/export
导出知识库为 zip（v5.5.95）：`{"target":"obsidian"}` 生成标准 Obsidian Vault
（`.obsidian/app.json` + YAML frontmatter/双向链接/标签）；`{"target":"notion"}` 生成
Notion「Markdown & CSV」导入包（去 frontmatter、元数据转引用块、wikilink 转本地链接）。
返回 JSON 内 `base64` zip、文件名与导入说明；未知 target 返回 400。

---

## 12. 首启引导 API（仅本机同源）

这四个接口只在 **首次启动 + 本机回环 + 未完成引导** 三个条件同时成立时开放。
旧实现把这个前缀当公共路由，任何本机/局域网进程都能改管理密钥再以 global_admin
进去——这是完整的鉴权绕过，现在的边界是：非回环 403、已完成 403、
跨源写 403（并记 `ONBOARDING_CROSS_ORIGIN_BLOCK` 审计）、非 `application/json` 415。

### GET /api/onboarding/status
`{"firstRun":bool,"completed":bool,"version":"x.y.z"}`。前端靠它决定要不要弹引导。

### POST /api/onboarding/apikey
设置管理密钥（`{"key":"..."}`）。密钥要求 32–256 字符、不含空白/控制字符、
不能是默认占位值；只改首个管理员密钥，成功后写 `ONBOARDING_KEY_SET` 审计。

### POST /api/onboarding/demo
一键 Demo：打开 `chatApi/cloudModels/builtinTools/webSearch/stats` 五个模块、
开 WAF、置 `normal` 模式，然后异步触发一次模型发现（不阻塞响应）。

### POST /api/onboarding/complete
标记引导结束，之后上面两个写接口立即失效。

---

## 13. 审计链 API

### GET /api/admin/audit/verify
验当日审计链。需要全局审计视野（`global_admin` / `global_auditor`）。
`?date=YYYY-MM-DD` 指定日期，默认今天；`?deep=1` 强制整份重扫锚点索引——
默认增量路径只能证明"size/mtime/末行没变"，中段被同尺寸改写时看不出来，
要确定答案就显式要一次 deep。

### GET /api/admin/audit/export
导出当日审计（逐行扫描，超长行按 `auditV2MaxLineBytes` 截断并计入 `skipped`）。
当日无文件返回 404。**导出不改写原文件**，只是读。

---

## 14. 观测面状态

### GET /api/admin/selfprotect/status
自保护状态：进程守护、退出拦截、是否已被请求关闭等。

### GET /api/admin/av-compat/status
杀软兼容层扫描结果（缓存命中就直接回缓存）。Windows 侧用它判断要不要走兼容路径。

### GET /api/admin/limits/effective
**生效值**，不是配置原值：数值字段配 0 一律表示"用默认"，这里返回套完默认后的
真实上限；同时附 `zeroMeansDefault` 目录，说明哪些字段的 0 是"默认"而不是"零配额"。

### GET /api/admin/security/csp
CSP 现状：是否启用、是否 report-only、是否开 nonce、当前生效策略和已收集报告数。

### GET /api/admin/tripwire/status
Prompt Injection 检测（Tripwire）状态：`enabled`、引擎版本、
已启用模块（normalize/injection/exfil/decode/markdown）。禁用时也返回 200，
只是 `enabled:false`——探针别把"关着"当"挂了"。

---

## 15. 站点与搜索

### GET `/`
前端单页。公共路由（`/`、`/index.html`、`/admin` 三者同源同内容），免鉴权。
首启时在 `<body>` 上注入 `data-first-run="1"` 让前端走引导页；HTML 出口还会埋一个
一次性蜜令牌，抓取回传者会被标记。**必须 `Content-Type: text/html` + `no-store`**，
否则引导态和令牌会被缓存住。

### POST /api/search
`webSearch` 模块的网页搜索：body `{"query":"…"}`（也认 `q`），返回前 8 条结果。
模块关闭时走模块闸门；搜索失败不报 5xx，而是返回空结果 + `message`——搜索供应商
抖动不该被当成网关故障。

### ALL /api/feishu/
飞书集成的占位端点：原样回显 `endpoint` 与一句"配置 App ID/Secret 后启用"。
它存在的意义是让前端的探测请求有个确定的形状，而不是 404。

### GET /api/admin/kingdom/status
模块王国注册表（`kingdomRegistry`）：分类法 `taxonomy`、兼容旧接口的 `legacy` 模块清单
和版本号。未初始化时返回 `{"error":"kingdom not initialized"}` 而不是空结构。

---

## 16. 对话与上游协议兼容

### POST /api/chat/test
聊天测试台：发一次对话，结果进内存历史（供页面"最近测试"列表）。

### GET /api/chat/test/history
测试台历史，`{"history":[…],"total":n}`。**只在内存里**，重启即空。

### POST /api/urgent/chat
紧急对话：只需 `{"prompt":"…"}`，直连 `qwen2.5-3b` 走最短路（`routeChat`），
返回 `{success, response, agent:"urgent-responder", backend}`。
上游失败时把错误塞进 `response` 且仍回 200——它被设计成"有话说"而不是"报错"。

### GET /v1/ · GET /v1
OpenAI 兼容入口。`/v1` 本身返回服务名、版本和可用端点清单；`/v1/models` 给模型列表；
`/v1/chat/completions` 是主补全路径。兼容端点的错误体按上游 spec 输出
`{"error":{"message":…}}`（方法不对是 405），**不套本仓的 i18n 错误形状**。

### POST /v1/messages
Anthropic 原生协议透传：收 `AnthropicMessageRequest`，翻译后走同一条上游链路。
客户端把 base_url 指过来就能用，不需要改 SDK。

### POST /v1beta/models/
路径形如 `/v1beta/models/{model}:generateContent`。Gemini 兼容：模型名从路径里 `extractGeminiModelFromPath` 取，再走适配层。
同样是"协议翻译端点"，错误体沿 OpenAI 兼容形状。
v5.5.94 起支持原生流式后缀 `:streamGenerateContent`（含 `?alt=sse`），不再返回 501。

### 统一协议执行与真实 SSE 流式（v5.5.94）
- `/v1/chat/completions`、`/v1/messages`、Gemini 生成路径在 `"stream":true` / `:streamGenerateContent` 时返回 `text/event-stream`，按各自协议输出原生事件，并在首个分片前回退、写出后不再重试。
- 三条路径都接入统一执行层：provider 熔断（`cbAllow`/`cbRecord`）、按模型策略的超时/重试/兜底模型、非流式响应缓存（受策略 `cacheMode` 控制）、观测记录与出站 tripwire 扫描。
- 协议入口尊重用户选择的网关策略，并支持同协议多 provider 与兜底模型回退；流式分片累积超过 1MB 时保留尾部继续扫描，命中即断流并返回 403/协议错误事件。
- Gemini 前缀模型名（`gemini-*`）现正确落到 `google-gemini` provider，修复此前前缀回落返回不存在 provider ID 导致 503 的问题。

### 模型库与网关策略接口（v5.5.94）
- `GET /api/admin/model-library`
  统一模型库列表：返回内置条目、启用 provider 的模型、本地模型与 Hugging Face 索引合并后的 `models` 与 `status`，支持 `q`、`source`、`provider`、`cap`、`sort`、`limit`、`offset` 查询参数。
- `GET /api/admin/model-library/status`
  返回模型库统计与待更新状态：内置/提供方/本地/HF 数量、最后检查与刷新时间、待新增/待更新/待移除模型数、自动更新配置与上次报告。
- `POST /api/admin/model-library/refresh`
  重新拉取 Hugging Face 模型索引并落盘缓存（`state/model-library-hf.json`），请求可带 `source` / `q` / `limit`。
- `POST /api/admin/model-library/check`
  只检查待更新模型，不修改当前库；返回 `added` / `updated` / `removed` 摘要，便于前端提示“有可用更新”。
- `GET /api/admin/gateway-policy`
  读取网关运行策略（模式 `speed`/`balanced`/`stability`、超时、重试、缓存模式、兜底模型）；带 `?model=` 时额外返回该模型的生效参数 `effective`。
- `POST /api/admin/gateway-policy`
  保存网关运行策略；非法模式、越界超时/重试、非法缓存模式或兜底模型名返回 400，保存成功后立即影响后续聊天与协议请求。

---

## 17. 本地模型与设备

### GET /api/models
模型列表，分页 `?limit=`（默认 15，上限 50）+ `?offset=`。与 `/api/admin/models`
是同一处理器、两条路由：一条给前端展示，一条受 `localModels` 模块闸门管。

### GET /api/admin/models
同上，但带模块闸门（`moduleRoute("localModels")`）。模块关闭时整条路径不可用。

### POST /api/admin/models/start
加载本地模型。**L2 熔断期直接拒**（资源守护器释放后自动恢复），避免"一边熔断
一边加载"把内存打爆。加载动作记审计。

### POST /api/admin/models/stop
停止本地模型，返回 `{success:true, running:false}`，记 `MODEL_STOP` 审计。

### GET /api/admin/models/status
`{running, model}`：当前是否在跑、跑的是哪个。

### GET /api/admin/device
设备信息（CPU/内存/磁盘/GPU 的探测结果），`getDeviceInfo()` 原样返回。

### POST /api/admin/device/scan
按当前硬件给出可落地的模型推荐（内置几条量化版本，含体积与下载地址）。
它是"建议"不是"自动下载"。

### POST /api/admin/model/download
发起模型下载任务：body 指定名称与地址，进度写进 `dlState`，前端轮询下面的状态接口。

### GET /api/admin/model/download/status
全部下载任务的进度快照（按名称排序），供进度条轮询。

### POST /api/admin/models/open
在系统文件管理器里打开模型目录（Windows `explorer`、macOS `open`、Linux `xdg-open`）。
首次运行向导用得上；**不下载、不改文件**。

### GET /api/admin/fallback/status
回退策略状态：`enabled`、失败阈值 3、目标 `local`、`autoRecover` 与历史。
当前是固定回执形状，参数不来自配置文件——改这里要连文案一起改，否则会骗人。

---

## 18. 安全中心

### GET /api/admin/security/decisions
防护决策短账本 + 计数。`?limit=`（1–100，默认 30）、`?kind=dlp`、`?verdict=deny`
过滤；`?lite=1` 只回事件不回统计，给高频轮询用。

### GET /api/admin/security/threats
威胁库视图（`threatDB` 快照），支持按类型/状态过滤。只读。

### GET /api/admin/security/anomaly
动态防护打分面板：挑战/封禁两条阈值、半衰期、客户端近 10 条打分与规则命中。
阈值来自运行时配置，改配置即时反映。

### POST /api/admin/security/resolve
把一条威胁标为已处理：body `{"id":"…"}`。只改状态，不动原始证据。

### GET /api/admin/security/quarantine
隔离区清单（`quarantineDB` 快照）+ 总数。

### POST /api/admin/security/quarantine/restore
从隔离区恢复：body `{"id":"…"}`。恢复动作记审计，保留原隔离记录。

### GET /api/admin/security/mcp/servers
对每个配置的外部 MCP 服务器做安全评估（`evaluateMCPServer`），返回逐台结论。
只读，不拉起进程。

### POST /api/admin/security/mcp/validate
对单个 MCP 服务器做一次校验：body `{"name":"…"}`。校验结果不回写配置。

### GET /api/admin/mcp/pins
MCP 工具钉扎快照（哪些 server/tool 已被批准）。**路由角色下限 `admin`/`global_admin`**，
由 `guardRoles` 同时写进中间件与处理器。

### POST /api/admin/mcp/pins/approve
批准一个工具钉扎：body `{"server":"…","tool":"…"}`。同样限 `admin`/`global_admin`。

### GET · POST /api/admin/security/profile
GET 返回当前安全档位与生效矩阵（`secProfileSnapshot`）；POST 改档位，可带
`profile`、`overrides`、`challenge` 等字段。改档位属改默认安全姿态，限
`admin`/`global_admin`。

### POST /api/admin/security/csp/update
改 CSP 运行参数：`enabled`、`reportOnly`、`customPolicy`、`reportURI`。传空对象即无操作。

### GET /api/admin/security/csp/reports
CSP 违规报告（最多最近 100 条）。

### POST /api/admin/security/csp-report
浏览器 `report-uri` 上报入口。**请求体硬上限 64 KiB**，超了直接 400；
不做鉴权之外的额外校验——它必须能被浏览器匿名打到。

### POST /api/admin/tripwire/scan
手动跑一次 Prompt Injection 检测：body `{"text":"…","direction":"inbound|outbound","source":"user|model|tool"}`。
返回命中项与处置建议，**不执行任何处置**。

---

## 19. 管理运维

### GET /api/admin/audit-logs
审计查询，按租户硬隔离（`MT_AUDIT_ISOLATION`）：`global_admin`/`global_auditor` 可查全部，
`?tenant=x` 定向跨租户查询会记 `AUDIT_CROSS_TENANT_ACCESS`；`admin`/`auditor` 仅本租户；
`team_lead` 仅本租户本组；`user`/`readonly` 在矩阵层就被拒。

### POST /api/admin/config/revert
回滚到上一份合法配置。仅 `admin`（处理器内直接判角色，不走矩阵）。
回滚前的那份会被存成"上一份"，所以连点两次是来回切，不是一路向前。

### GET /api/admin/hardware/assessment
硬件评估（`hardwareAdvisor` 模块）：CPU/内存/磁盘评分与推荐档位。只读。

### GET /api/admin/sidecar/status
边车（sidecar）模块状态快照：模块清单、拒绝清单、告警位。只读。

### POST /api/admin/sidecar/reload
全量重载边车模块，含"重新纳管此前停用的模块"。**会改变运行态**，限管理员。

### ALL /api/ext/
路径形如 `/api/ext/{模块}/{路径…}`，边车反向代理。模块 ID 先过注册表校验（与 manifest 一致才放行），再按剩余路径转发。
它挂在完整中间件链之后：WAF / RBAC / 限流 / 审计全部生效——**代理不是后门**。

### GET /api/admin/iprep/status
IP 信誉表快照：`enabled`、逐 IP 分数、封禁位。只读。

### POST /api/admin/iprep/unban
解封一个 IP：body `{"ip":"…"}`。处理器内判角色（需 `admin`），并清掉对应信誉分。

### GET /api/admin/router/status
智能路由透明化：每个 arm 的统计、最近决策、探索率 epsilon。评分榜与动态防护页的数据源。

### GET · POST /api/admin/scoreboard
模型评分榜。GET 读；POST 触发一次"把边车跑完的 lm-eval 结果导入"，属于手动刷新。

### GET /api/admin/guard/status
资源守护器面板：当前档位（L0 正常 / L1 降级 / L2 熔断 / L3 停机流程）、生态位、
内存上限、L3 触发时间、模型加载熔断位。

### GET /api/admin/defense/ladder
防御阶梯只读面板。**不改任何判定**：缺口修复建议只作为文本返回，由人自己执行。

### GET /api/admin/semantic/status
语义防护灰区画像：`enabled`、总判定数、灰区数、缓存长度、配置。只读。

### POST /api/admin/v32/auto-discovery/scan
触发一次本地发现扫描（`autoDiscovery` 模块）。当前实现是"记日志 + 回执"，
真正扫描在下面的 results 里同步做。

### GET /api/admin/v32/auto-discovery/results
本地发现结果（`discoverLocal()`）：本机可用的模型/运行时/工具。

### POST /api/admin/shutdown
从前端发起的合法关闭。要先有身份（`identityFromRequest`），再走自保护流程，
不是无脑 `os.Exit`——否则任何人都能一键停网关。

---

## 20. 租户与共享上下文

### GET /api/admin/tenants/status
租户状态面板（矩阵类 `tenant.status`）：`global_admin` 看全部，
`admin`/`auditor`/`team_lead` 仅本租户，`user`/`readonly` 在矩阵层已拒。

### GET /api/admin/whitelist/status
零信任白名单注册表：动态 kinds 的完整性状态 + 静态清单（`wlRegistryView`）。

### GET /api/admin/audit/group-summary
按组审计视图：`?tenant=x&group=y`。`team_lead` 自动限定本租户本组；
`global_admin` 可跨租户，跨租户查询同样记 `AUDIT_CROSS_TENANT_ACCESS`。

### GET /api/admin/v322/status
v3.2.2 治理层总览：共享记忆/共享信息的规模、守门人、OAuth、审计 v2 状态。
`admin.read` 类，聚合但不泄密（只给计数与开关，不给内容）。

### GET · POST · DELETE /api/context/memory
共享记忆 REST：GET 按 `?prefix=` 列条目，POST 写入，DELETE 删除。租户由身份决定，
不是请求参数——客户端改不了自己的作用域。

### GET · POST · DELETE /api/context/info
共享信息 REST：同上形状，`?limit=` 控制 GET 的条数。信息是"事实卡片"，
记忆是"对话摘要"，两者分开存，键空间也分开。

### POST /api/context/build
组装一次上下文包（`buildContextPack`）：body 是 `ContextBuildOpts`，空 body 等于全默认，
两者都没指定时默认把共享信息与共享记忆都带上。返回 `{success, pack}`。

---

## 21. 更新与 MCP 市场

### GET /api/admin/installer-info
给前端"打开本地客户端"按钮做决策：`hasDesktopClient`、`platform`、`arch`。
探测的是本机有没有桌面客户端，不是"要不要装"。

### GET /api/v1/mcp/marketplace
MCP 市场清单：内置集成（`Registry`）逐个带上版本/安装/启用/运行/进程号/是否有更新。

### GET /api/v1/mcp/marketplace/check-all
对每个已安装集成跑一次更新检查，返回 `name/current/latest/hasUpdate`。
会打网络，属于"慢接口"，前端要显示进度。

### ALL /api/v1/mcp/marketplace/
路径形如 `/api/v1/mcp/marketplace/{name}/{action}`，按 `action` 分派：空 → 状态，`download` / `enable` / `disable` / `update`。
未知集成 404、未知动作 404——不猜。

### GET /api/v1/mcp/community/sources
社区包源清单（`registry`）：信任级别、启用状态、上次刷新时间。

### POST /api/v1/mcp/community/sources/
新增包源。`personal` 信任级别是"个人源"，其包默认要显式确认才装。

### DELETE /api/v1/mcp/community/sources/delete/
路径尾部带 `{id}`。删除一个包源（连带它的缓存包）。

### POST /api/v1/mcp/community/sources/refresh/
路径尾部带 `{id}`。刷新单个源：重新拉索引、更新缓存。

### POST /api/v1/mcp/community/refresh-all
刷新全部源。失败源单独记，不影响其它源。

### GET /api/v1/mcp/community/packages
缓存里的包清单，`?q=` 按名称/描述模糊搜、`?source=` 按源过滤。

### GET /api/v1/mcp/community/packages/
路径尾部带 `{id}`。单个包详情（清单字段 + 下载地址 + sha256 + 签名）。

### POST /api/v1/mcp/community/packages/download/
路径形如 `/{id}/download`。下载并安装：先下到临时文件，**sha256 缺失即拒收**，再按信任锚验签，
两者都过才落到安装目录，最后记审计。个人源的包会在响应头带
`X-Personal-Package: true` 提示前端先确认。验签失败一律 400，文件不落地。

### POST /api/v1/mcp/community/packages/verify/
路径形如 `/{id}/verify`。只验不装：跑 sha256 与签名两关，逐关返回 OK/FAIL 明细，便于排查"为什么装不上"。

### POST /mcp
MCP 外部端点（JSON-RPC 风格）：body 是 MCP 请求体，经 `mcpExternal` 模块闸门。
模块关闭时整条路径不可用。

---

## 22. 智能体与工具

### POST /api/agents/
路径即 `/api/agents/{id}`：取第 5 段当 agentID，用指定智能体跑一次对话。ID 不存在走默认助手。

### GET /api/agents
智能体清单：内置 4 个（通用/代码/写作/安全分析）+ 用户自定义。

### POST /api/chat/team
多智能体协作：body 是 `AgentTeamRequest`，按角色分派后汇总。

### POST /api/tools/
路径形如 `/api/tools/{name}`，直接调用内置工具：工具名从路径取，body 是参数 map。工具必须在白名单注册表里，
且与 `/api/admin/tools/catalog` 同源——页面上看不到的工具，这里也调不到。

### POST /api/agent/loop
启动一次智能体循环（多步计划执行），必须先有身份。返回循环 ID 与首步状态。

### POST /api/agent/loop/resume
从暂停/待确认处恢复循环。恢复同样要身份，且只能恢复自己的循环。

### GET /api/agent/plans
列出 `state/plans` 下的计划文件，返回 `{plans, count}`。目录不存在时给空列表而不是报错。

---

## 23. 观测

### GET /metrics
Prometheus 拉取端点（`text/plain; version=0.0.4`）。走 `gatewayMiddleware` 鉴权
（`X-API-Key`），RBAC 归入 app 端点类——全角色可读，`readonly` 也能拉。
**输出保证不含任何密钥**，这是它敢开放给只读角色的前提。

### GET /api/admin/traces
最近 trace 与 span 时间线，`?limit=`（上限 = 环形缓冲容量）。在内存里，重启即失，不落盘。

---

## 24. 治理层（v3.2–v3.8）

### GET /api/admin/v32/providers
Provider 注册表面板：顺序、熔断状态、`keySet` 布尔。`?lite=1` 精简。
**永不输出密钥本体**，只有"有没有配"。

### POST /api/admin/v32/providers/probe
手动触发健康探测：全量，或 `?id=xxx` 单个。与 `auto-discovery/scan` 同级（`admin.write`）。

### GET /api/admin/v32/pool
HTTP 连接池指标（`poolStats`）：空闲/在用/复用率。

### POST /api/admin/v32/pool/tune
运行时调参：`{"adaptive":true|false,"maxIdlePerHost":32}`。请求体上限 4 KiB。

### GET /api/admin/runtime/languages
运行时语言探测报告（首次调用触发探测并缓存）：`available`/`missing` 两类清单。

### GET /api/admin/tools/catalog
工具目录：与 `tools_allowlist.go` 共用同一注册表，保证"页面上看到的"就是"模型能用的"。

### GET /api/admin/kb/backup/export
导出知识库备份（`{filename, content}`），`LevelPublic` 脱敏级别，限管理员并记审计。

### GET /api/admin/mcp/status
MCP 总览：外部服务器数、已批准 pin 数。只读，不拉起进程。

### GET /api/admin/v32/cache
缓存指标（`cacheStats`）：命中率、条目数、容量。

### GET · POST /api/admin/v33/capabilities
GET 能力矩阵（`capKnown` + 描述 + 自动改道开关）；POST 写覆盖层
`{"model":…,"capabilities":null|{…}}`，`null` 表示"恢复自动推断"。

### GET · POST /api/admin/v34/meter
Token 计量。GET 回今日/各天/按模型 top/最近明细；POST 清零并记 `METER_RESET` 审计。

### POST /api/v34/meter/estimate
按文本估算 tokens 与成本参考：`{"text":"…","model":"…"}`。纯计算，不调上游。

### GET · POST /api/admin/v34/connectors
GET 目录 + 实例；POST 启用/更新/禁用实例。目录是内置模板，实例是用户配置。

### GET · POST /api/admin/v35/profile
GET 档案清单 + 当前模块态；POST `apply`/`save`/`delete` 一个档案。
档案 = 一组模块开关的命名快照，"当前档案"由模块态是否与档案闭合态完全一致推断。

### GET · POST /api/admin/v35/adaptive
GET 建议列表 + 模块使用画像；POST 应用一条建议（应用后仍可回退）。

### GET · POST /api/admin/v35/ui-mode
GET 当前 UI 模式；POST 切换 `beginner`|`advanced`。只影响前端呈现密度，不改权限。

### GET /api/admin/v37/extender
扩展器探测：逐目标 `detect()` 是否已安装 + 端点信息，汇总已安装数。

### GET /api/admin/v38/personas
职业（persona）清单 + 当前职业。`?lite=1` 只回精简字段——前端首屏用 lite 版本。

### POST /api/admin/v38/persona/select
切换职业：body `{"id":"…"}`。切换会连带改变模型推荐与链路提示。

### GET /api/admin/v38/persona/current
当前职业详情 + 持久化的职业状态（`cfg.Persona`）。

### GET /api/admin/v38/model-matrix
模型矩阵：扫描本机模型，按当前职业需求标注匹配度。

### POST /api/admin/v38/model-preheat
按当前职业自动匹配并"预热"模型。当前实现是记日志 + 返回预热状态，**不真的拉起模型**。

### GET /api/admin/v38/model-catalog
按职业给的模型目录：`?persona=`（默认当前）、`?limit=`（截断）。

### GET /api/admin/v38/model-recommend
按职业 + 任务类推荐模型：`?persona=`、`?task=`（默认职业任务类）、`?limit=`（默认 5）。

### GET /api/admin/v38/chainopt/status
链路优化状态：当前职业、会话提示（`currentChatHints`）与优化建议。只读。

### POST /api/agent/shell
网关自带智能体的受限 shell。三道闸门：`intent` 必填（没声明就拒并记
`AGENT_SHELL_DENY`）、`cap_token` 必须由 `/api/agent/intent` 签发且绑定同一
用户/命令/意图、每次调用都写审计并带六层闸门轨迹与 actor/phase。
路由角色下限 `agent`/`verifier`/`admin`/`global_admin`。

### POST /api/agent/intent
为一条命令声明意图，换取能力令牌：`{"cmd":"kb.add","intent":"记录审计结论"}`。
令牌绑定用户 + 命令 + 意图，换不了别的命令。

### GET · POST /api/agent/plan
GET 回计划模板与来源清单（`templates`、`maxSteps`）；POST 按目标生成计划。
生成的计划**不执行**，执行要走 `/api/agent/plan/run`。

### POST /api/agent/plan/run
执行计划：`{"plan":…,"cap_token":"…","cap_tokens":{"s1":"…"}}`。
按 step_id 给每步单独的能力令牌，未列出的步骤回落到 `cap_token`。
角色下限含 `team_lead`/`user`——计划执行不是管理员专属。

### GET /api/agent/capabilities
"我这个角色能调哪些命令"的清单。验证者看到的是一份只读能力表。

### GET /api/admin/agent/tokens
列出当前存活的能力令牌（`capList`）。限 `admin`/`global_admin`。

### POST /api/admin/agent/tokens/revoke
吊销能力令牌，三选一：`{"jti":…}` / `{"user":…}` / `{"all":true}`。
吊销立即生效，不等令牌自然过期。

---

## 25. 国际化

### GET /api/i18n/bundle
某个语言的完整语言包：`?lang=`，缺省按 `Accept-Language` 猜（`pickLang`）。

### GET /api/i18n/t
单键翻译：`?key=…&lang=…&n=<数量>`。`n` 用来选复数形态；缺 `key` 直接 400。

### GET /api/i18n/languages
可用语言清单，按语言码排序。

### GET /api/i18n/dashboard
i18n 面板数据：各语言条目数、缺失键、回退统计。

### POST /api/admin/i18n/reload
强制重载语言包（改完语言文件不用重启）。

### GET /api/i18n/stream
SSE：语言包变更通知。**非敏感只读流**，但公共路由不等于允许任意站点读取——
响应里显式删掉 `Access-Control-Allow-Origin`，让跨源 `EventSource` 在浏览器层被拒。

---

## 26. OAuth

### GET /oauth/login
302 到 IdP（`oidcFetchDiscovery` 后取授权端点）。OAuth 未配置时 **503 fail-close**，
不会退化成"本地放行"。

### GET /oauth/callback
IdP 回调：换 token、验签、发会话（`tsg_s_*` 前缀）。公共路由，靠 state + 验签自保。
IdP 带 `error` 回来时也走到这里，返回明确错误而不是 500。

### POST /oauth/logout
注销 OAuth 会话。**只接受会话令牌**（`tsg_s_*`），拿 API Key 来注销会被 400 拒掉——
API Key 不是会话，注销它没有语义。

### GET /api/admin/oauth/status
OAuth 配置健康视图：是否启用、缺哪几项、当前会话数。只给开关与计数，不泄密。


## 跨客户端智能体协作（v5.5.98）

> 仅当 `state/collab-policy.json` 的 `enabled=true` 时开放；关闭时以下客户端面与管理面均返回 404。
> 客户端面走独立令牌头 `X-TSG-Collab-Token: tsgcol_…`（或 `Authorization: Bearer tsgcol_…`），
> 网关只保存令牌 SHA-256 哈希，状态持久化在 `state/collab-bus.json`；管理面沿用登录身份与角色下限。

- `GET /api/collab/clients`：列出已登记远端客户端（在线状态、技能、排队/运行任务数）；`POST /api/collab/clients` 需 admin 写权限，登记或轮换客户端并一次性返回 `token`（`agent`、`name`、`skills`、`expiresMinutes`、`replace`）。
- `POST /api/collab/clients/revoke`：吊销指定 `agent` 的客户端，排队/运行中任务标记 `cancelled`。
- `POST /api/collab/dispatch`：管理面发跨端任务（角色下限 `admin`/`global_admin`/`team_lead`/`user`）；网关签发深度 1 的委托票据并排队，`waitSeconds` 0–120 可选同步等待终态（超时返回 HTTP 202 与 `pending:true`）。
- `GET /api/collab/tasks`：管理面查询任务列表（`?limit=`/`?status=`）或单条详情（`?id=`），含 `ticketJti`，不返回票据本体。
- `POST /api/collab/client/heartbeat`：客户端心跳，刷新在线状态（45 秒在线窗口），可更新名称、技能与元数据。
- `GET /api/collab/client/inbox`：客户端查看发往自己的排队/运行任务摘要（不含正文与结果）。
- `POST /api/collab/client/claim`：客户端原子领取最早排队任务（可指定 `taskId`），任务从 `queued` 变 `running`。
- `POST /api/collab/client/result`：客户端回传所属运行中任务的结果（`status=completed|failed`，结果上限 64000 字）；结束后通过通知通道唤醒等待中的发单请求。

---

## 27. 移动端、3D 知识库、语音听写与编排扩展（v5.5.99）

### GET /api/admin/security/external/status
安全中心外部引擎适配层状态：返回 Gitleaks/Nuclei/Trivy/OSV-Scanner/YARA/ClamAV、Windows Defender 与 360 云查的可用性/安装检测结果；未安装的引擎如实标记为不可用，不会伪装已启用。

### POST /api/admin/security/external/scan
按需调用外部引擎扫描（JSON 指定 `scanner` 与 `path`，路径经校验且不跟随越界）；外部二进制不随单文件 EXE 分发，360 云查需管理员自备企业 Key。

### GET /api/v1/mcp/ecosystem
MCP/插件生态运行态：已安装、已启用、运行中的适配器汇总，以及真实组网能力（`meshCaps`），用于与自签能力卡一致的能力声明。

### GET /api/admin/modules/contract
模块/插件标准化契约文档：生命周期、代理超时、设置项 schema 与组网声明（`gateway.kind/capabilities/meshRoles/tools/minTsgVersion`）的字段说明。

### GET /api/admin/keypoints
关键点编排配置与当前职业/画布解析结果（`?persona=`、`?canvas=`）；`POST` 校验并保存关键点配置，安全关键点锁定不可关闭/后移，`reset:true` 恢复默认。

### GET /api/admin/canvas
画布工作流管理：`GET` 列表/详情（含 `?id=`），`POST` 新建或更新；内置模板与用户画布共存，需 `keypointOrchestration` 模块启用。

### POST /api/admin/canvas/validate
校验画布 DSL：节点/边上限、唯一触发器、环、可达性、工具白名单与条件表达式；失败返回具体原因，不做静默修正。

### POST /api/admin/canvas/activate
激活指定画布为当前工作流（`id`），激活状态持久化并参与关键点计划解析。

### POST /api/admin/canvas/delete
删除指定用户画布（`id`）；内置模板不可删除。

### POST /api/admin/canvas/compile
试编译画布：输出关键点计划、工具白名单与阶段序列，供 UI 预检而不真正执行。

### POST /api/agent/canvas/run
用画布编译结果驱动智能体执行（经关键点链、工具守卫与入站安全扫描）；需要足够角色权限，模块关闭时返回 404。

### GET /api/kb/graph3d
知识库 3D 语义星图数据：节点（条目/标签）、边（相似度）与用户自定义布局覆盖，供前端 Canvas2D 静态 3D 渲染；不改动知识库事实数据。

### POST /api/kb/graph3d/layout
保存或重置用户在 3D 星图中的布局覆盖（`id` + 坐标，`reset`/`resetAll`）；带大小上限与并发锁，覆盖持久化到状态目录。

### GET /api/voice/dictation/status
语音听写能力说明：浏览器侧 ASR 模式、网关侧领域词表规模、支持的语音编辑指令（换行/删除最后一句/清空/撤销/保存/把 A 改成 B）与 `planEndpoint`。

### POST /api/voice/dictation/apply
接收识别文本与当前草稿，执行领域词纠错、口述标点与编辑指令（追加/替换/删除/撤销等），返回纠正文本、下一版草稿与变更列表；单段与草稿均有长度上限。

---

## 28. 开源智能体内嵌桥接与组网协同（v5.6.2）

模块 `agentBridge`（默认开启，依赖 `chatApi`）。与 Extender 只生成配置片段不同，本组接口负责探测、沙箱拉起、解析与协作；许可证如实标注：Codex/Aider 为 Apache-2.0，OpenCode/MetaGPT/CrewAI/SWE-agent/OpenClaw/agent-framework 为 MIT。所有执行走临时沙箱目录、最小环境变量、资源约束与进程树回收；写模式与宿主工作区复制仅管理员可用。

### GET /api/agents/bridge
返回开源智能体目录、本机安装探测、Mesh 能力标签（`agentbridge:<id>`/`multi-agent`）、桥接配置摘要、最近 20 次运行历史与安全口径。非管理员看不到本机可执行文件绝对路径。

### POST /api/agents/bridge/run
在沙箱执行单个运行时：`runtime`（`codex`/`opencode`/`metagpt`/`crewai`）、`prompt`、`mode`（默认 `readonly`；`workspace` 仅管理员且仅 Codex/MetaGPT 支持）、`workdir`（仅管理员，复制进沙箱副本）、`timeoutSeconds`。返回状态、文本输出、事件摘要、沙箱生效项/降级原因与工作区变更文件列表；不修改宿主原目录。

### POST /api/agents/bridge/swarm
多智能体接力：`prompt` + `members:[{runtime,role}]`（最多 4 个，缺省自动选本机可用运行时），按规划→执行→复核顺序把上一步输出注入下一步上下文，每个成员独立沙箱执行。

### GET|POST /api/agents/bridge/config
仅管理员。保存运行时绝对路径覆盖、超时（5–600 秒）、并发槽（1–8）与 `allowEnv` 白名单变量名；只存变量名，不落盘任何密钥。GET 返回当前配置与配置文件路径。

### POST /api/collab/client/agent/run
供安卓/鸿蒙协作客户端用 `X-TSG-Collab-Token` 触发网关只读桥接执行（`runtime` 可留空自动选第一个可用运行时、`prompt`、`timeoutSeconds`）；拒绝写模式与工作区路径。

---

## 29. 3D 分层思维导图与跨端智能体编排（v5.7.0）

独立模块 `mindmap`（核心模块，默认开启，依赖 `keypointOrchestration` 与 `chatApi`）。导图是独立可携带的 `.mindmap.json` 文件（默认落盘 `state/mindmaps/`），运行态单独保存在 `.runtime.json`；节点按 9 层语义组织：项目定位（顶层）→ 提示词与任务 → 智能体与客户端 → 多智能体协作 → 复核与审计 → 人工决策 → 总结 → 模块沉淀 → 后续开发。写操作、运行与人工决策走角色门禁并写审计；模块关闭时路由由 `moduleRoute` 裁掉。

### GET|POST /api/mindmaps
`GET` 列出全部导图摘要（名称、节点数、运行状态、版本、更新时间）与模块启用态，角色下限含 user/agent/verifier；`POST` 需 `admin`/`global_admin`/`team_lead`，按 `template` 创建 `story`（故事模板）或 `empty`（空白）导图，可带 `name`/`positioning`/`description`，成功后同步知识库分类 `mindmap`。

### POST /api/mindmaps/import
导入独立导图 JSON（请求体即 `.mindmap.json` 内容，≤2 MiB）；校验非法 ID/重复 ID/校验失败时返回 4xx；成功写入并同步知识库。

### GET /api/mindmaps/modules
列出从导图沉淀出的可复用模块记录（`state/mindmap-modules.json`）：模块 ID、名称、来源导图、定位/摘要、画布流 ID、节点/边快照与创建时间。

### GET|PUT|DELETE /api/mindmaps/
导图条目入口，按 `<id>/<子资源>` 分发：
- `GET /api/mindmaps/<id>`：完整快照（document、runtime、validation、devices、agents、models、modules、layers）。
- `PUT /api/mindmaps/<id>`：保存整份导图（写角色，运行中返回 409；服务端保持版本号自增并重新布局/校验）。
- `DELETE /api/mindmaps/<id>`：删除导图（admin 族角色，运行中拒绝），写审计。
- `POST /api/mindmaps/<id>/validate`：校验导图并返回 `Validation`。
- `POST /api/mindmaps/<id>/layout`：按 3D 分层语义重新计算未固定节点坐标。
- `POST /api/mindmaps/<id>/nodes`：新增节点（`parentId`/`type`/`title`/`prompt`/`layer`/`targetKind`/`target`/`runtime`/`skill`/`options`）。
- `PUT|DELETE /api/mindmaps/<id>/nodes/<nodeId>`：修改节点字段或递归删除子树（根节点不可删）。
- `POST /api/mindmaps/<id>/run`：异步运行整张导图（可带 `model`/`persona`/`dryRun`）；执行前过入站安全扫描与关键点规划检查；支持本机模型路由、内置智能体桥、已组网客户端（按技能与心跳负载自动选设备）、知识库四类节点目标；并发协作分支最多 4 路。
- `POST /api/mindmaps/<id>/choice`：在 `waiting_choice` 状态选择路径（`optionKey` 为 A/B 等，仅 `user` 及以上角色），清空未选分支并继续执行。
- `GET /api/mindmaps/<id>/context?format=markdown|json&maxRunes=`：导出智能体可读上下文（markdown 正文或 JSON），响应头带 `X-TSG-Mindmap-Version`。
- `GET /api/mindmaps/<id>/export`：下载 `<id>.mindmap.json`。
- `GET|POST /api/mindmaps/<id>/kb`：查询导图对应知识库条目（`mindmap:<id>`）或立即重新同步。
- `POST /api/mindmaps/<id>/promote`：把最后一个 `module` 节点沉淀为可复用模块并生成/更新画布流 `mm-<id>`。
- `POST /api/mindmaps/<id>/schedule`：按导图生成画布流并校验/保存 `CanvasSchedule`（`enabled`、`intervalMinutes` 或 `cron`、`timezone`、`goal`、`model`），复用画布定时执行器。

### 只读工具、MCP 与 Shell 接口
- MCP / 工具注册表新增只读工具 `tars_mindmap_list`、`tars_mindmap_get`、`tars_mindmap_context`（模块 `mindmap` 关闭时不可调用）；写/运行/选择/沉淀不暴露为工具，避免绕过角色门禁。
- Shell 新增只读命令 `mind.list`、`mind.get <id>`、`mind.context <id> [markdown|json] [maxRunes]`（`TrustObserve`，无任何写/运行命令）。
- 3D 前端由 TypeScript 引擎（`web/mindmap3d/engine.ts` → `frontend/app.19b.mindmap3d.js`，无 WebGL/无常驻 rAF）与 `frontend/app.19.mindmap.js` 组成；Python 导图 CLI 位于 `scripts/mindmap_cli.py`。

---

## 30. 双击即用桌面客户端与 MCP 仓库自动发现（v5.8.0）

### 客户端自动引导与身份
- `GET /api/client/bootstrap`：仅本机回环访问（校验 `Origin` 与 `Sec-Fetch-Site`，`Cache-Control: no-store`），返回 `api_key`、`api_base`、`identity`、`first_run`、`auto_key`、`version`，供本机前端/桌面壳自动填充管理密钥；密钥绝不出现在 URL 或日志里。
- `POST /api/desktop/bootstrap`：桌面壳凭一次性令牌或 `X-TSG-Desktop:1` 同源请求换取管理密钥。
- `POST /api/desktop/wake`、`GET /api/desktop/startup`、`POST /api/desktop/pair`：单实例唤醒、启动状态与桌面配对。
- `POST /api/admin/desktop/pairing`：管理员签发一次性配对码（仅 admin/global_admin）。
- `GET /api/identity/me`：返回当前身份（ID、显示名、角色、租户、认证方式、模块、团队、能力与网关版本）。
- `POST /api/identity/profile`：修改当前身份显示名/头像，多用户写 `Users`、单管理员写 `Identity`。
- `GET|POST|DELETE /api/admin/users`：管理员列出/新增/删除本地用户；`GET /api/admin/security/key` 只返回掩码，`POST /api/admin/security/key` 轮换管理密钥且新密钥只在本次响应返回一次。

### 目标仓库 MCP 自动发现
模块 `mcpDiscovery`（默认开启，依赖 `mcpExternal`），均要求 `admin`/`global_admin`：
- `POST /api/admin/mcp/discover/scan`：接受 `repoPath` 或 `repoUrl`，扫描 `.mcp.json`/`mcp.json`/`claude_desktop_config.json`/`server.json`/`smithery.yaml`/`package.json` 等声明并做许可证、启动器与可疑特征自检；结果在内存保留 2 小时。
- `GET /api/admin/mcp/discover/list`：列出已落地到固定目录 `mcp-discovered/packages/<id>` 的包、验证状态与网关外部 MCP 注册表。
- `POST /api/admin/mcp/discover/install`：复制仓库到固定目录、改写启动路径、先做原始 `initialize → tools/list` 探测，再写入 `mcp.externalServers` 并走网关真实 `tools/list` 调用验证；失败如实标记 `failed` 且不保留注册。
- `POST /api/admin/mcp/discover/test`：按包 ID 经网关重新测试 `tools/list` 并更新状态。
- `POST /api/admin/mcp/discover/remove`：仅删除固定落地目录内的包，并同步移除对应外部 MCP 注册。

## 31. 语义护栏模式显式化与可选审计外部锚定（v5.8.1）

### 语义护栏模式
- `GET /api/admin/security/status` 新增 `semanticGuard` 对象：`mode`（`rule_degrade` / `strict_fail_closed` / `off`）、`label`、`description`、`enabled`、`degrade`、`engineConfigured`，用于安全总览与设置页显示当前口径。
- `GET /api/onboarding/status` 同样返回 `semanticGuard`，首次引导页据此展示当前模式说明。
- `POST /api/admin/config` 白名单新增 `semanticGuard.degrade`（布尔）：`true` 为规则降级（默认，无本地小模型引擎时走保守规则并写 `SEMANTIC_DEGRADED` 审计、响应头 `X-TSG-Degraded: rules`）；`false` 为严格模式，无引擎时灰区请求返回 503。

### 可选审计外部锚定
模块默认关闭，不改变本地审计链与既有验签结果（详见 `docs/AUDIT_EXTERNAL_ANCHOR.md`）：
- `GET /api/admin/audit/anchor/external`：需要 `global_admin` 或 `global_auditor`。返回 `externalAnchor`：`enabled`、`mode`（`disabled` / `local_signed` / `remote_push`）、`urlConfigured`、`intervalMinutes`、`checkpointCount`、`lastCheckpoint`、`lastDelivery`。
- `POST /api/admin/audit/anchor/external`：需要 `global_admin`。立即生成（同一本地锚点则复用）Ed25519 签名检查点并写入 `state/audit-external-anchors.jsonl`；配置了 `audit.anchor.url` 时 POST 到该 http(s) 端点。投递失败返回 HTTP 502 并附带状态，本地留档保留。
- `POST /api/admin/config` 白名单新增 `audit.anchor.enabled`（布尔）、`audit.anchor.url`（http(s) URL 或空串）、`audit.anchor.intervalMinutes`（1–1440，后台检查点间隔）。
