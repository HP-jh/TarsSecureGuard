# TarsSecureGuard v5.7.0 总体开发规范与工程方案

本文既是本轮开发规范，也是面向实现者的方案说明。变更前基线：`main` 提交 `497871a`（v5.6.2），工作树干净。目标版本：**v5.7.0**（minor 升级，禁止跳到 6.0）。

## 1. 版本与兼容规则

- 遵循 SemVer：新增向后兼容能力升 minor，版本号统一为 `5.7.0`。只更新当前版本断言与移动端版本字段，不改写 CHANGELOG 中历史版本记录。
- 旧字段、旧路由、旧模块 ID、旧配置结构只增不删不改义。新模块 `mindmap` 默认开启，依赖 `keypointOrchestration` 与 `chatApi`；关闭后其全部 HTTP 路由返回 503，安全核心不可关闭。
- 不引入任何第三方 Go 依赖（`go.sum` 保持为空），不启用 CGO；前端不引入运行时框架或外部 CDN。

## 2. 版本边界与总体架构

本轮以独立领域包 + 网关适配层 + 独立前端源码三层落地：

```
internal/mindmap/                 纯 Go 领域包：格式、布局、校验、存储、模板、上下文
  types.go                        Document / Node / Edge / Layer / Option / Runtime / Event
  validate.go                     上限、ID、层级、环、选项、父子关系校验
  layout.go                       3D 分层坐标分配（可固定节点不重排）
  store.go                        原子文件存储：<appDir>/state/mindmaps/<id>.mindmap.json
  template.go                     默认完整故事模板（定位→提示词→协作→复核→A/B→总结→模块→开发）
  context.go                      面向智能体的 Markdown/JSON 上下文构建
  mindmap_test.go                 领域包单测

mindmap_http.go                   模块路由、CRUD、校验、运行/选择、上下文、KB、模块、设备快照
mindmap_run.go                    异步运行状态机（队列、并发协作、暂停/恢复、事件持久化）
mindmap_exec.go                   节点执行器（本地模型 / agentbridge / collab 客户端）与设备放置
mindmap_kb.go                     知识库融合、Canvas 模块沉淀、模块注册表

internal/shell/mindmap.go         受限 shell 导图只读命令（mind.list / mind.get / mind.context）
tools_mindmap.go                  MCP/工具注册表导图只读工具（列表、读取、上下文）

frontend-src/mindmap/engine.ts    TypeScript 3D 分层投影引擎源码（无 WebGL/无常驻 rAF）
frontend-src/mindmap/view.ts      TypeScript 导图工作台界面逻辑源码
frontend-src/mindmap/tsconfig.json
scripts/build-mindmap-ts.sh       tsc 编译 engine.ts → app.19b.mindmap3d.js、view.ts → app.19.mindmap.js 并校验 'use strict'
frontend/app.19b.mindmap3d.js     3D 引擎编译产物（与源码同时提交）
frontend/app.19.mindmap.js        工作台逻辑编译产物（与源码同时提交）
frontend/app.1.core.js            仅新增页面元数据、动作表、渲染/初始化映射与清理钩子
frontend/index.html               新增 script 引用
docs/...                          双报告、架构/API/CHANGELOG/事实表刷新
```

硬依赖关系：`internal/mindmap` 不 import 根包；根包 import 该领域包并通过适配器访问模型、collab、agentbridge、KB、canvas；shell 包不 import 根包或领域包，只用最小本地接口。前端 TS 源码不直接访问未鉴权接口，统一走现有 `apiGet/apiPost` 封装与 `data-tsg-click` 事件委派。

## 3. 数据格式与 3D 分层

独立文件 `state/mindmaps/<id>.mindmap.json`：

- `schemaVersion = 1`，`id` 只允许字母数字 `-` `_`（最长 48），`name` 必填 ≤120 字，`positioning` 为项目定位。
- `layers` 固定 9 层语义：0 项目定位、1 提示词/任务、2 智能体/客户端、3 多智能体协作、4 复核审计、5 人工决策、6 总结、7 模块沉淀、8 后续开发。
- 节点上限 128、连线上限 256、提示词 ≤8000 字、输出保存截断 ≤12000 字、文档体积上限 2 MiB。
- 节点字段：id、type（positioning/prompt/agent/collab/review/choice/summary/module/develop/kb/note）、title、prompt、layer、x/y/z、pinned、parent、status、targetKind（local/bridge/client/kb）、target、runtime、skill、mode、options、selected、output、error、moduleId、kbDocId、meta。
- 父子关系以 `parent` 构成树，额外 `edges` 仅作跨链标注；校验必须保证唯一根、无父子环、每个引用存在、决策节点至少两个选项且分支可映射。
- 未固定（`pinned=false`）节点保存时由 `Layout` 确定性分配坐标：同层节点按子节点序号在 X 轴展开，层间沿 Y 轴向下，Z 轴随层深偏移，形成 3D 分层。用户修改坐标后 `pinned=true` 不再被自动覆盖。

## 4. 运行状态机

- 运行状态单独持久化到 `state/mindmaps/<id>.runtime.json`：`runId/status/currentNode/queue/steps/events/pendingChoice/startedAt/finishedAt/lastError`。事件上限 500，每个节点记录开始/完成/失败/跳过与耗时。
- 运行入口 `POST /api/mindmaps/{id}/run` 异步启动：先完成身份与角色校验、入站安全预处理、模块开关校验、文档校验、设备放置；立即返回 `runId`。同一导图同一时间只允许一个运行实例（409）。
- 队列从根节点开始。`positioning` 直接产出定位文本；`prompt/agent/develop/review/summary` 按目标执行并把输出写回节点与事件；`collab` 并行执行其直接子节点（上限 4，复用同一执行器，每完成一个立即落盘并写事件）；`kb` 从知识库检索并输出命中摘要；`module` 自动调用模块沉淀；`choice` 进入 `waiting_choice` 并保存待选状态，不消费后续队列。
- `POST /api/mindmaps/{id}/choice` 传入 `optionKey`（及可选 note）：校验节点与选项、写入选择结果、未选分支标记 skipped、选定分支入队并恢复执行。重复选择返回 409。
- 失败即停：节点标记 failed，剩余队列标记 skipped，运行状态 failed；可修正后重新运行（重置节点 status，但保留 pinned 坐标、模块与知识库关联）。
- 执行顺序保持确定：每个节点完成后把其子节点（按文档节点顺序）压到队首；`collab` 直接处理子节点且不再把子节点入队。

### 节点执行目标

1. `local`（默认）：复用 `routeChat(model, messages)`，system 提示包含项目定位、节点类型约束与相关上下文（`{{context}}`、`{{prev}}` 替换，总量截断），输出截断后写回。运行入口已调用现有 `prepareChatSecurity`，因此不绕过 WAF/RBAC/限流/脱敏。
2. `bridge`：调用 `agentbridge.Manager.Run(ctx, RunRequest{Runtime: node.Runtime, Prompt, Mode:"readonly"}, false)`；禁止 workspace/写模式；超时与并发由桥接层现有上限控制；失败映射为节点失败并记录原因。
3. `client`：目标形如 `client:<agent>`，复用 `runCanvasCollabStage` 派发签名任务（`loadMeshKey`、`dispatchRemoteTask`、`bus.WaitRemoteTask`），技能取 `node.Skill`（默认 `agent.bridge`），负载超限直接拒绝；在线状态来自 collab 心跳视图。`placement=auto` 时从在线、未吊销客户端中按技能匹配与当前 pending+running 负载选最轻者，并写回节点 target 与心跳观测时间。
4. 测试通过根包可替换执行钩子 `mindmapExecOverride` 注入假执行器，避免单测依赖模型或外部进程；测试结束恢复并在 `t.Setenv("TSG_APP_DIR", ...)` 隔离文件。

## 5. HTTP API 与权限

新增路由统一经 `moduleRoute("mindmap", ...)`，方法检查用 `kernel.RequireMethod`，错误响应统一 `kernel.WriteJSONStatus`，写操作调用 `auditLog`，不使用 `http.Error` 或裸 `w.WriteHeader`：

| 方法/路径 | 角色下限 | 说明 |
| --- | --- | --- |
| GET `/api/mindmaps` | admin/global_admin/user/team_lead/agent/verifier | 列表（摘要） |
| POST `/api/mindmaps` | admin/global_admin/team_lead | 创建（可从故事模板或空文档） |
| GET `/api/mindmaps/{id}` | 同上读取角色 | 文档 + runtime + validation + 设备快照 |
| PUT `/api/mindmaps/{id}` | admin/global_admin/team_lead | 整图保存（自动布局、校验、同步 KB） |
| DELETE `/api/mindmaps/{id}` | admin/global_admin | 删除文档/运行态；保留已沉淀模块 |
| POST `/api/mindmaps/{id}/validate` | 读取角色 | 返回 CanvasValidation 风格校验结果 |
| POST `/api/mindmaps/{id}/layout` | admin/global_admin/team_lead | 重新布局未固定节点 |
| POST `/api/mindmaps/{id}/nodes` | admin/global_admin/team_lead | 新增节点（标题/类型/父节点/提示词/目标） |
| PUT `/api/mindmaps/{id}/nodes/{nodeId}` | admin/global_admin/team_lead | 更新节点内容/目标/pinned |
| DELETE `/api/mindmaps/{id}/nodes/{nodeId}` | admin/global_admin/team_lead | 删除节点及其子树（不得删根） |
| POST `/api/mindmaps/{id}/run` | admin/global_admin/team_lead/user/agent | 异步运行（可带 model/persona/dryRun） |
| POST `/api/mindmaps/{id}/choice` | admin/global_admin/team_lead/user | 人工决策暂停恢复 |
| GET `/api/mindmaps/{id}/context` | 读取角色 | `format=markdown|json`，供智能体读取的上下文，带版本头 |
| GET `/api/mindmaps/{id}/export` | 读取角色 | 下载独立 `.mindmap.json` 文件 |
| POST `/api/mindmaps/import` | admin/global_admin/team_lead | 导入文档并重新校验 |
| POST `/api/mindmaps/{id}/kb` | admin/global_admin/team_lead | 立即写入知识库并回填 kbDocId |
| GET `/api/mindmaps/{id}/kb` | 读取角色 | 反查关联知识条目 |
| POST `/api/mindmaps/{id}/promote` | admin/global_admin/team_lead | 将执行过程沉淀为可复用模块并生成画布流 |
| GET `/api/mindmaps/modules` | 读取角色 | 模块注册表列表 |
| POST `/api/mindmaps/{id}/schedule`（复用画布调度） | 见下 | 生成可定时执行的画布流后可沿用现有画布定时任务 |

路径解析采用严格 ID 白名单，拒绝 `..`、斜杠、控制字符。所有写操作按角色记录审计码：`MINDMAP_CREATE/SAVE/DELETE/NODE/DISPATCH/CHOICE/IMPORT/KB/PROMOTE/SCHEDULE`；运行内部事件同时写 `MINDMAP_RUN` 摘要。

## 6. 知识库、模块、设备与 Shell/MCP 预留

- **知识库融合**：每次保存或运行完成，生成 Markdown 文档（frontmatter 含 `mindmap_id/type/version`，正文为定位、分层节点树、节点状态、输出、选择结果与模块 ID），调用 `kb.Put` 做 upsert，ID 固定 `mindmap:<docID>`，写入 `level: internal`、tags 含 `mindmap`，并调用 `kbIndexEntry`；`GET /api/mindmaps/{id}/kb` 核对关联。知识库搜索可命中导图内容，形成双向联动。
- **模块沉淀**：`state/mindmap-modules.json` 保存模块记录（id、name、sourceMapId、summary、positioning、节点快照、createdAt）。同时创建一张合法 CanvasFlow（trigger → keypoint security.inbound → keypoint agent.plan → keypoint tool.guard → keypoint model.execute → 可映射的 agent/collab 阶段 → review → audit），ID 固定为 `mm-<mapid>` 且 ≤48 字符（同源更新，不堆叠重复画布）；主流程步骤映射规则：本地节点→agent 节点，远程客户端节点→collab 节点，其余以 note 保留。若映射不完整或校验失败，只保存模块记录并在响应明确 `canvasError`，绝不覆盖旧画布。
- **设备心跳与跨设备分工**：`mindmap` 快照返回 collab 客户端列表（在线、技能、负载、lastSeen）与 mesh 状态摘要；`placement=auto` 的节点在运行前自动选在线客户端；鸿蒙手机/电脑和安卓伴随端继续以 `harmony.bridge` / `android.bridge` 技能接单，复用现有软总线/N-API/Go 核心与心跳链路，不新增未经验证的移动端原生声明。移动端版本同步到 5.7.0。
- **受限 shell**：`internal/shell` 新增可选 `mindmapCap`（List/Get/Context），注册 `mind.list`、`mind.get`、`mind.context` 三个 `TrustObserve` 只读命令，不提供运行或写入；`agent_shell_http.go` 用适配器按调用方角色读取同一存储并裁剪输出。若能力未注入显式报错。
- **MCP**：工具注册表新增 `tars_mindmap_list/get/context`，归属模块 `mindmap`，MCP `tools/list` 自动暴露、`tools/call` 走既有执行与审计；只读，不暴露写/运行工具，避免通过 MCP 绕过人工选择与角色门禁。

## 7. 前端（TypeScript → 内嵌 JS）

- 新页面 `mindmap`（导航归入“知识与策略”，移动端归“我的”），命令面板自动索引。名字“3D 思维导图”。
- TypeScript 实现（`frontend-src/mindmap/view.ts` → `app.19.mindmap.js`）：全局 `renderMindmap()`、`initMindmap()`，页面卸载清理 `window.__tsgMindmapCleanup`；3D 投影由 `engine.ts` → `app.19b.mindmap3d.js` 提供。
- 3D 视觉：事件驱动投影 + CSS 渐变贴图（无 WebGL、无常驻 rAF，不引入 Three.js），9 层语义平面与节点卡片为轻量 DOM；支持拖动旋转视角、滚轮缩放、双击回正、层标签与状态色。
- 交互：左侧/顶部导图切换与新建；节点点击选中，右侧面板编辑标题、提示词、目标类型、目标、runtime、技能、pinned；新增节点、删除节点、保存节点、保存整图、重新布局；运行/刷新/导出/复制上下文/写入知识库/沉淀模块；等待决策时显示选项按钮 A/B；设备在线列表与运行时间线；每 1.5 秒轮询，页面离开停止。
- 门禁适配：所有事件使用 `data-tsg-click` / `data-tsg-change` 并在 `app.1.core.js` 的 `TSG_ACTIONS` 注册；不使用 `.innerHTML`（避免突破 107 上限）；编译产物必须以 `'use strict';` 开头且 ≤800 行；更新 `frontend_bundle_test.go` 脚本清单与放行列表。

## 8. 语言扩展落地

- **Go**：核心领域包、API、运行引擎、shell/MCP 适配。
- **TypeScript**：`frontend-src/mindmap/engine.ts` + `view.ts` + `tsconfig.json`；用本机 tsc 编译到 `frontend/app.19b.mindmap3d.js` 与 `frontend/app.19.mindmap.js`，源码与产物同仓；`scripts/build-mindmap-ts.sh` 固化编译、开头校验、≤800 行校验与 `node --check`。
- **Python**：`tools/mindmap/tsg_mindmap.py` 独立 CLI，仅标准库；离线支持 `validate` / `layers` / `export-md`（读取 `.mindmap.json` 输出校验 JSON、9 层定义与 Obsidian 可读 Markdown），同时提供网关 HTTP 操作子命令；`scripts/mindmap_cli.py` 为兼容包装入口；不参与网关运行时。
- Rust/仓颉本轮只保留既有位置并记录扩展边界（WASM 插件宿主需要独立 sidecar 与工具链，不伪造编译结果）。

## 9. 架构债与编码规范（硬约束）

- `scripts/spec-baseline.txt` 为上限而非目标：本轮新增代码不得增加 FILE-800、HTTP-ERROR、ERR-WRAP、FMT-PRINT、CTX-BG、ROLE-NAME、TEST-VM 任一计数。
- 新 Go 文件控制在 800 行以内；超过就拆。新 `fmt.Errorf` 必须含 `%w`；新测试命名不得以 `TestV` 或 `TestM` 开头（用 `TestAgentMindmap...` / `TestBoardMindmap...` 等）；新后台执行优先传递请求 ctx，不得已需要独立生命周期时用 `context.TODO()` 并配超时，不写 `context.Background()`。
- HTTP 处理：先 `kernel.RequireMethod`；请求体 `http.MaxBytesReader`；JSON 解析失败统一 400；权限失败 403/401；未找到 404；冲突 409；校验失败 422；内部错误 500 且不泄露路径。不在新代码里写裸 `r.Method !=`。
- 并发：运行态与文档修改用互斥锁保护；所有持久化采用临时文件 + rename；事件和输出截断长度按 rune 计算；不得在持锁时做外部进程/网络/模型调用。允许在运行时修改文档时以“运行中拒绝修改节点/整图”返回 409，避免运行态与编辑竞态。
- 文档与脚本：改路由后 `python3 scripts/gen-route-index.py` → `python3 scripts/check-api-docs.py`；改结构后 `python3 scripts/gen-layer-map.py --write`；数字以 `bash scripts/spec-facts.sh` 为准；全量门禁 `bash scripts/check.sh --attacks` 必须 ALL PASS。

## 10. 实施顺序与验证清单

1. 双报告落地并提交审阅（`docs/V570_USER_REVIEW.md`、本文件）。
2. `internal/mindmap` 领域包 + 单测（模板完整性、校验拒绝、布局确定性、存储隔离、上下文裁剪）。
3. 根包 `mindmap_*.go`：HTTP 路由/权限、运行引擎与暂停恢复、执行目标、设备放置、KB 同步、模块沉淀、工具注册、shell 适配。
4. `go test -count=1 ./...` 专项与全量通过，覆盖：模板 CRUD、运行到 choice 暂停/恢复、KB upsert、模块沉淀与 CanvasFlow 校验、shell/MCP 工具、权限拒绝、路径穿越拒绝、执行钩子伪执行、collab 离线失败。
5. TypeScript 前端：`bash scripts/build-mindmap-ts.sh`、`node --check frontend/app.19.mindmap.js`、事件门禁、bundle 测试。
6. 文档：`docs/API_ROUTES.md`（重新生成）、`docs/api-reference.md` 追加导图章节、`docs/ARCHITECTURE.md` / `README.md` / `CHANGELOG.md` 增补 5.7.0、`docs/spec/_facts.md`、`docs/LAYERING.md` 刷新。
7. 版本 5.7.0 全量同步（根包 `runtime_globals.go`、版本断言测试、`mobile/ohos-core-go`、Android gradle/UA/心跳、HarmonyOS app/ohos/TsgProtocol/TsgHttp/CollabNode/EntryAbility/Index）。
8. 全量门禁 `bash scripts/check.sh --attacks`；随后 git commit、bundle 传 Windows、推送 GitHub main。
9. Windows 本机：clone/更新源码，`go build` 生成 `D:\TSG-Build\ui-v5.7.0\TarsSecureGuard.exe`，备份 live 旧 exe 后部署，启动并用 headless/Chrome 打开 `/`，切到 3D 思维导图页面验证渲染、CSRF/key 输入、模板交互；保留回滚脚本。

## 11. 完成定义（DoD）

- `go test -count=1 ./...` 全绿；`bash scripts/check.sh --attacks` ALL PASS；`node --check` 与 TS 构建通过；事件门禁通过；路由/API 文档同步；工作树干净并已推送。
- GitHub main 指向本次提交；Windows 本机生成并部署 v5.7.0 EXE，实际 UI 验证通过，旧版本 EXE 回滚备份仍在。
- 回复中报告真实执行结果；未验证项如实标注，不伪造构建或编译成功。