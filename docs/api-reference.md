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
获取模块状态列表。

### POST /api/admin/modules
启用/禁用模块。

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

四条组网接口全部受 `mesh` 模块开关约束：模块没开时统一 404，这是默认姿态——
网关不会因为"恰好有这个路由"就把组网面暴露出去。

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
