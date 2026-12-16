# 文档索引（哪些是权威，哪些只是历史）

这份文件解决的问题：仓库里有 50 多份文档，标题看起来都很"正式"，但它们的**效力完全不同**。把归档的设计稿当现行口径读，会得出错误结论；反过来，漏读矩阵文档又会重复发明规则。

读任何文档前先在这里定位它的档位。

## 一、权威（改代码必须同步改这里，测试会检查）

| 文档 | 管什么 | 谁在检查 |
|---|---|---|
| `DEFAULT_SECURE_MATRIX.md` | 21 项默认安全矩阵 + 五层归位 + **请求链 18 阶段顺序** | `stages_order_test.go`（阶段 ID、层定义缺一项就红） |
| `configuration.md` | 配置项语义，含「数值字段 0 = 默认」清单 | `config_effective_test.go`（缺一项就红） |
| `AUDIT_CHAIN_SPEC.md` | 审计链格式、锚点与 MAC、验签规则 | `audit_*_test.go` |
| `API_ROUTES.md` | 路由注册清单（172 条，含 `requireRole(...)` 包装原文） | **自动生成**：`python3 scripts/gen-route-index.py --check`，与 `routes.go` 不一致就红 |
| `api-reference.md` | 对外 API 口径（叙述版） | 手工维护；与路由表交叉校验，见下一行 |
| `API_COVERAGE.md` | 172 条路由的"已叙述/未叙述"逐条台账 | **自动生成**：`python3 scripts/check-api-docs.py --write` |
| `spec/api-docs-uncovered.baseline` | 未叙述路由数上限（当前 0，只许降） | `check.sh` 3.7 步比对；幽灵路由直接红 |
| `LAYERING.md` | 根包结构账本：结构快照、`init()` 副作用、跨文件共享状态、逐文件画像 | **自动生成**：`python3 scripts/gen-layer-map.py --check`（`check.sh` 3.9 步），结构三项（文件 / 顶层 var / init）与代码不一致就红 |
| `CODE_STANDARD.md` | 命名、错误形状、注释语言 | `scripts/style-check.py` |
| `spec/_facts.md` | 仓库事实（文件数、行数、接口数） | `scripts/spec-facts.sh`（与工作树不一致就红） |
| `frontend/`（入口 + `app.css` + `app.1…8`） | 事件只能走 `data-tsg-*` 委派（不许内联 `on…=`），动态实参必须过 `escHtml`；入口不许再出现内联 `<style>`/`<script>` | `scripts/check-html-events.py`（含 `--self-test`，扫整包），`check.sh` 3.8 步；`TestFrontendBundleIsSplit`（Go 测试） |
| `adr/` | 架构决策记录：为什么这么选，改主意要新写一篇 | 人工评审 |

## 二、参考（读懂系统用，不强制同步）

`architecture.md`、`COMPONENTS.md`、`data-persistence.md`、`deployment.md`、`enterprise-interop.md`、`AGENT_COLLAB.md`、`AUTO_LOOP.md`、`COMPATIBILITY.md`、`AV_COMPAT.md`（杀软误报：成因、排除项路径、误报申诉、残余风险）、`auto-update.md`、`BARRIER_PLAN.md`、`environment-issue.md`、`MESH_DESIGN.md`（组网：能力卡/信封/Hub/DRF 与 Rust sidecar 的边界）、`plugin-research-2026-12-16.md`（插件功能候选池 60 项 + 优化方向 36 项）。

这些是"当时的说明"，代码演进后可能落后半步。发现与代码不符时，以代码 + 权威文档为准，并顺手修文档。

## 三、历史（不要当现状读）

`archive/`、`audit/`、`security-audit/`、`AUDIT_2026_11_30.md`，以及 `v*.md` 形式的版本记录。

它们记录的是"当时发生了什么"，包括已经修掉的漏洞、已经推翻的方案。**不要把里面的结论当作现在的行为**——这也正是 `CHANGELOG.md` 只追加不改写的原因。

## 四、跨仓 / 外部

`crownext/`（独立 module，实验线）、`src-tauri/`（桌面壳，与 Web 面是两套 UI，改动要两边同步）。

## 待办

- ~~路由表与文档漂移~~：v5.5.63 已加 `scripts/gen-route-index.py`，直接扫描 `routes.go` 生成 `docs/API_ROUTES.md`（172 条，含包装表达式），`check.sh` 每次校验一致性。**仍未做**的是给 172 条逐条写人话描述——机制已就位，剩下的是纯写作量。v5.5.65 把这条待办做成了可追踪的账：`scripts/check-api-docs.py` 交叉比对两份文档，**写了代码里不存在的接口直接红（幽灵路由）**，未叙述数记基线（120，只许降），并生成 `API_COVERAGE.md` 逐条列出缺口。这一版补了 Mesh / 知识库 / 首启引导 / 审计链 / 观测面状态共 28 条叙述。**v5.5.68 补齐剩余 120 条**：`api-reference.md` 新增第 15–26 节，按注册分组逐条写方法、角色下限、参数与"能做什么/不能做什么"；未叙述数从 120 降到 **0**，基线文件写 0，此后再加路由不写文档会直接红。同时修了门禁两处覆盖盲区：根路径 `/` 与 `/v1`、`/v1beta/`、`/oauth/`、`/mcp`、`/metrics` 这类非 `/api` 前缀此前永远算"未叙述"。
- 组网（Mesh）现在只到"身份与准入"：`/api/mesh/card|join|task|members` 默认关闭，`handleMeshTask` 只验签准入、不执行 payload；数据面 `mesh/tsg-meshd`（Rust/QUIC/SWIM-lite）需 `bash scripts/build.sh --with-mesh` 显式构建，缺 cargo 时 SKIP 且不影响主二进制。真正的跨机任务下发仍是下一期的事。
- ~~前端 `index.html` 单文件~~：v5.5.67 做转义收口（79 处内联事件改 `data-tsg-*` 委派、`escHtml` 五字符全转、新增事件门禁）；v5.5.68 做拆分——样式独立成 `frontend/app.css`，脚本按原有分节切成 `app.1.core` … `app.8.data-init` 共 8 个文件（顺序加载、共享全局脚本作用域、去掉 IIFE 外壳但每文件显式 `'use strict'`），入口只剩 166 行骨架。`go:embed frontend/*` 与单二进制交付不变；`/app.css`、`/app.N.name.js` 由 `frontendAsset()` 出站（正则钉死形状，`/loading.html` 这类桌面壳专用文件不外露），并与入口同属公共路由。门禁加三处：`check-html-events.py` 改扫整包 + 新增"入口无内联 style/script"、`TestFrontendBundleIsSplit`（顺序 + 每文件 ≤800 行 + `'use strict'`）、`TestV420EmbedCompleteness` 改按目录枚举。
- 实测发现（未修，记录在此）：管理面接口被限流返回 429 时，`initPersona` 的 `Promise.all` 整体 reject 且没有 catch 复位，职业页会永久停在「正在读取职业配置…」。属前端失败态健壮性缺口，与授权/事件无关，留待单独一轮。
- ~~杀软误报（卡巴斯基把 tsg.exe 判恶意）~~：v5.5.82 拆掉误报根因——v4.7.0 的兼容层启动即用 PowerShell 调 Defender 排除接口、再写 HKCU 信任键，且全部隐藏窗口执行，四步组合正好命中 T1562.001。现改为只读：`tasklist` 探测（含卡巴 `avp`/`avpui`/`kavfs`）+ 标准库 `debug/pe` 读自身证书表 + `manualSteps` 把菜单路径交给用户；交叉编译产物里 `Add-MpPreference`/`Set-MpPreference` 归零。门禁：`scripts/check-av-heuristics.py`（`check.sh` 3.85，含 `--self-test`）+ `av_compat_test.go` 五条。**未做**：代码签名（无证书，残余误报主因）、Windows 版本资源（本机无 `rc.exe`/`windres`，生成不了 `.syso`）、更新器「落盘 ps1 + 绕过策略执行」改造（动更新链路，需真机验证）。细节见 `AV_COMPAT.md`。
- ~~三条授权轨（requireRole / rbacCheck / policyDecideHTTP）~~：v5.5.66 已合并为单一函数 `authzDecide`（`authz_decide.go`），矩阵 → 路由角色下限 → 结论；11 条带角色下限的路由改由 `guardRoles(路径, handler, 角色…)` 注册，下限同时进中间件与 handler。**未合并**的是身份解析：中间件认 OAuth 会话（`identityFromRequest`），`requireRole` 仍只认 API Key（`userFromRequest`），合并会放宽会话角色在 agent 类路由上的可达面，属改默认安全姿态，须真机验证后再动。
- **根包 god package 三层拆（执行中：刀 1、刀 2 前四刀、刀 3 已到 v5.5.81）**：v5.5.69 立账——`docs/LAYERING.md`（自动生成）+ `scripts/gen-layer-map.py` + `check.sh` 3.9 步门禁。v5.5.70 搬完**刀 1（适配器层无状态叶子）**：`PhysicalMemoryGB` / `ApplyHiddenWindow` / `Tier1ExecCmd` 进 `internal/platform`，根包 **159→152 文件、39,224→38,913 行、398→391 顶层 var**；顺手去掉 darwin 内存探测对 `runCmd` 的依赖，并把 Windows Job Object 的两份副本合成 `platform.AttachKillTree`。刀 2 前四刀（v5.5.71–74）搬完 syslog/文件日志、Rust 守卫传输、磁盘与窗口属性、SSRF 判定。刀 3 按 `docs/adr/0013-shared-state-ownership.md` 走 A 案：v5.5.75–77 配置类型/快照/发布纪律（`check.sh` 3.55、3.56 两步门禁），v5.5.78–79 读取点收口（无锁热路径读 24→5，5 个均为启动期并锁进基线），v5.5.80 审计入口族（`Event`/`Fanout`），v5.5.81 审计哈希链本体（`Entry`/`Chain`/`SeedFor`/`Reset`）进 `internal/core/audit`，根包只剩策略与 HTTP 面。**刀 3 剩余：知识库族（3 文件 1,097 行）、租户/认证族（`tenant.go` 962 行 + `auth.go`/`authz_decide.go`）**；刀 4（`routes.go`/`handlers.go` → `internal/httpapi`）未开始，需等刀 3 搬完再动。
