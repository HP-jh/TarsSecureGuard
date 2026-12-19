# 优化账本（滚动更新）

> 这不是路线图，是账本。每条都带能复现的证据；状态只有四种：
> `done`（已进 main 且门禁全绿）/ `doing` / `todo` / `blocked`（缺外部资源）。
>
> **写 `done` 的前提**：`bash scripts/check.sh` 全绿，并且改动已经在 main 上。
> 只改了代码没跑门禁的，一律写 `doing`。

最后更新：2026-12-16（v5.5.96 Tars 生态互通契约、MCP Registry 扩展与 Sidecar 转发稳定性）

---

## 一、本轮已收口

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 1 | `go.mod` 删除 `require` / `replace tarssecureguard-v41/crownext` | 主模块 `go list -m all` 只剩 `github.com/HP-jh/TarsSecureGuard` | `go install github.com/HP-jh/TarsSecureGuard@latest` 在干净机器可解析（远程模块 zip 不再引用本地目录） |
| 2 | 实验线 4 个 demo 迁入 `crownext/cmd/` | `cmd/` 只剩 `tsg-audit-verify`、`tsg-hostguard`、`tsg-sign` | `go build ./...` 绿；`cd crownext && go build ./...` 绿 |
| 3 | 工具链统一到 Go 1.25 | `go.mod`（主 + crownext）、`ci.yml`、`release.yml`、README badge 全部 1.25 | `go build ./...` / `go vet ./...` / `go test ./...` 在 1.25.0 下全绿 |
| 4 | 修 Go 1.25 新增 vet 检查 | `capability_test.go` 的 `t.Fatalf(err.Error())` 改为 `t.Fatal(err)` | `go vet ./...` 零输出 |
| 5 | 删孤儿测试 `TestV464SecurityEngineVersionSync` | 它测的是 `crownext/security` 的引擎，主包从未引用该包；版本同步无从谈起 | `go test .` 绿；主包不再 import crownext |
| 6 | CI 增加 race job | `.github/workflows/ci.yml` 的 `race` job，`CGO_ENABLED=1`，只跑根包 | 本地 `go test -race .` 29s 全绿 |
| 7 | CI 增加 windows job | 同文件 `windows` job：`go build ./...` + `go vet ./...` | 覆盖 Linux vet 看不到的 windows build tag 代码 |
| 8 | 夜间攻击回归 | `.github/workflows/nightly.yml`，每天 UTC 18:00 跑 45 条 | 本地 `bash tests/attacks/suite.sh` 结果 `PASS=45 FAIL=0` |
| 9 | Release 加 `-trimpath` | `release.yml` 三处构建（Go 六目标 / Tauri sidecar / Android） | 同 commit 两次构建产物应逐字节一致（下一步进 CI 比对） |
| 10 | README 安装路径改写 | 离线包 + SHA256 校验为主，`curl \| sh` / `irm \| iex` 降级为可选 | 企业环境可按 README 三步装完，不执行远程文本 |
| 11 | README 补 `go install` | 第 2 项修完后该命令才成立 | 干净机器实测 |
| 12 | 路由口径写清 | README：172 条 `/api` 业务路由，`mux.HandleFunc` 注册 192（全仓 214） | `docs/spec/_facts.md` 与 `docs/API_ROUTES.md` 对得上 |
| 13 | 事实表重新生成 | `449` 文件 / `79,898` 行 / `32` 包 / `917` 测试 / `192` 路由注册 | `bash scripts/spec-facts.sh` 与 `_facts.md` diff 为空 |
| 14 | `check.sh` 头注释纠正 | “跑完八项” → 17 项并逐项列出 | 注释与脚本实际 FAIL 点数量一致 |
| 15 | 修掉事实表漂移 | 原 `_facts.md` 写 `http.Error` 41 处，工作树实际 33 处；重新生成后 `check.sh` 第 6 步恢复 PASS | `bash scripts/spec-facts.sh` 与 `_facts.md` diff 为空 |
| 16 | 新增 `scripts/check-modules.sh` | 25 个包逐个 `go build` + `go test -c`；pkg→internal 白名单；9 个重要模块存在性。本机 `25 个模块可独立编译` / `依赖边界` / `清单齐全` 三项全 PASS（冷缓存 1m40s） | `bash scripts/check-modules.sh` 退出码 0 |
| 17 | 新增 `scripts/check-repro.sh` | 两路径各编一次比 SHA256。对照组（无 `-trimpath`）`a145ff0b…` vs `3dd86132…` 不同；实验组 `3fc4f882…` 两次相同 | `bash scripts/check-repro.sh` 输出 PASS |
| 18 | 构建入口统一参数 | `build.sh` 补 `-trimpath -buildvcs=false` + 版本注入（`VERSION` 环境变量 > git describe > 源码常量）；新增 `build.ps1`（CGO=0，Windows 无 gcc 也能编） | 两条入口与 `release.yml` 同参；README「从源码构建」段改指向脚本 |
| 19 | `check.sh` 第 18 项 + CI `modules` job | `check.sh` 调模块门禁；`ci.yml` 新增 `modules`：ubuntu 跑 check-modules + check-repro | push/PR 自动执行 |
| 20 | 新增 `docs/BUILD.md` | 三条入口、四个固定参数的理由表、9 个重要模块表、pkg 白名单、可复现实测、6 类常见失败 | README 文档区链接可点 |

> 规模变化：主树 453→449 文件、80,886→79,898 行、36→32 包、918→917 测试。
> 减少的部分全部是搬进 `crownext/` 的实验线 demo 与那条孤儿测试，没有删生产代码。
>
> 第 16–20 条已在本机验证（Go 1.25.0 / linux-amd64），代码在当前本地 commit 里；
> 按本文开头口径，**推上 main 且 CI 跑绿之后才算 `done`**，现在状态是"已验证待推送"。

### v5.5.85 后量子与工具链收口（云端 linux-amd64，Go 1.27.0）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 21 | 密钥容器 v2 | `internal/keyfile` 固定 28 字节头 + 8 字节校验和；审计钥、mesh 钥落盘改容器，读取先新后旧 | 容器往返/截断/校验和/版本/错 alg 测试；攻击集独立验签 CLI 读容器通过 |
| 22 | 双签信封 | `pkg/pqsign` 的 Ed25519 身份绑定 + ML-DSA 证明；update / mesh / collab / hostguard / community 全部接入，旧 Ed25519 验签保留 | 各面双签、缺证明、篡改、异身份、白名单测试 |
| 23 | 工具链 Go 1.27 | `go.mod` `go 1.27.0`；CI/nightly/release 9 处 `go-version`；README/BUILD/check.ps1 同步 | `CGO_ENABLED=0 go build/vet` 全绿；六目标交叉编译通过 |
| 24 | 发布签名 | `release.yml` 支持 `TSG_SIGN_PQ_KEY_B64`，生成 `.sig.pq`；`tsg-sign` keygen/sign/verify 支持 PQ | `tsg-sign` 双签端到端 `DUAL_OK`；hostguard 报告 `INTACT（双签一致）` |
| 25 | 全量门禁 | `bash scripts/check.sh` 19 项 + 攻击集 + 根包 race | `ALL PASS`；攻击集 `PASS=45 FAIL=0`；`CGO_ENABLED=1 go test -race .` 30.4s 通过 |

### v5.5.86 维护轮（云端 linux-amd64，Go 1.27.0）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 26 | 密钥容器 keyid 校验 | `internal/keyfile.Decode` 与 `cmd/tsg-audit-verify.loadKey` 都比对头 `[8:16]` 与 `sha256(payload)[:8]`；第一版误用整体校验和，被黄金交叉测试打回 | 头部改 keyid + 重算校验和必须拒收；规范编码器产物必须能读 |
| 27 | 出站边界 | update 下载 512MB 上限 + 失败清理；community 下载 30s 超时 + 溢出检测；本地模型探测 3s 超时 | 超限/超时测试；`go test ./pkg/update ./pkg/mcp/community` 绿 |
| 28 | 审计锚点写错误可见 | `auditV3Checkpoint` 的目录/打开/写入/关闭错误都落 `[AUDIT-V3]` 日志 | 失败不再静默；可用性口径（不阻断审计）不变 |
| 29 | 文档对齐 | `AUDIT_CHAIN_SPEC` / `RELEASE_SIGNING` / `MESH_DESIGN` / `HOST_GUARD` / `AGENT_COLLAB` / `configuration` / `auto-update` 同步容器 v2 与 PQ 双签；`COMPATIBILITY` 标旧口径警告 | 文档不再把 32 字节裸钥/单 Ed25519 当当前事实 |
| 30 | 门禁扩面 | 覆盖率基线加 `internal/keyfile` 78%、`pkg/pqsign` 72%；CI race 加根包外四个密码/签名包；`set-version.sh` 支持无 git 副本 | `check-coverage.sh` 5 包全 PASS；race 命令可在 CI 执行 |

> 规模：v5.5.85 主树 470 文件 / 82,482 行 / 34 包 / 974 测试；v5.5.86 主树 473 文件 / 82,714 行 / 34 包 / 981 测试；v5.5.87 主树 478 文件 / 83,771 行 / 34 包 / 990 测试（`scripts/spec-facts.sh` 实测）。
> `go.sum` 仍 0 字节。仍未做：真正的发布私钥与 `TSG_SIGN_PQ_KEY_B64` 由外部保管；`go test -race` 需 CI 或带 gcc 的环境。

### v5.5.87 小白化与多设备互联（云端 linux-amd64，Go 1.27.0）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 31 | 侧栏与命名收敛 | `frontend/app.1.core.js` 的 `NAV_SECTIONS` 8 项 + "全部功能"；`PAGE_META`、`app.6.chrome.js` 技术标签改白话 | 前端事件门禁 11 文件；根包 `TestFrontend*` 通过 |
| 32 | 我的设备页 | 新增 `frontend/app.9.network.js`；附近/已连接/信任三态；离开页清轮询 | `renderNetwork` 不再输出原始 JSON；`innerHTML` 106 ≤ 107 |
| 33 | 局域网自动发现 | `internal/mesh/discovery.go` UDP 18891 签名卡信标；`mesh_discovery.go` worker；`mesh_discover_http.go` 三个端点 | `mesh` 包测试通过；根包 `TestMesh*` 通过 |
| 34 | 信任准入 | `/api/mesh/trust` 验签/过期/本机/指纹去重/128 上限；信任落盘 `mesh.trustedFingerprints` | 篡改卡 403、过期 403、本机 400、同指纹只写一次 |
| 35 | Tauri 发布链 | 版本 5.5.87；`includeRelease: false`；关于页下载入口；托盘文案与动作对齐 | 本机无 Rust，未编译；下个 tag 核对 Release 资产 |

### v5.5.88 职业系统与团队组网（云端 linux-amd64，Go 1.27.0）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 36 | 职业回主线 | `frontend/app.9.network.js` 的“我的职业”卡；侧栏“职业模板”；`/api/admin/v38/personas` 复用 | 团队页显示当前职业并可切换；`TestFrontend*` 通过 |
| 37 | 团队身份 | `internal/mesh/profile.go` 签名 Profile；发现包带 `profile`；`/api/mesh/profile` | Profile 篡改/冒充测试；发现列表显示昵称/角色 |
| 38 | 访问密钥 | `POST /api/mesh/access-key`；`mesh.accessKeyHash` 只存散列；trust 必须带对 | 正确钥通过、错误钥 403；明文只返回一次 |
| 39 | 老板通知 | `mesh_team.go` 签名消息 + `TSG-TEAM/1` UDP；收件箱落盘；前端轮询/通知 | 验签/篡改/重复/UDP 端到端测试；单机发送无对端返回明确提示 |
| 40 | 发现端口修正 | worker 显式 `Port: mesh.DiscoveryPort` | 实测 `addr=0.0.0.0:18891`，不再随机端口 |
| 41 | 老板指纹自动钉扎 | 员工首次信任 owner 设备时自动写 `mesh.ownerFingerprint`；已信任设备不受轮换影响 | 信任测试 + 篡改角色不改变钉扎 |

### v5.5.89 派工单与验收闭环（云端 linux-amd64，Go 1.27.0）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 42 | 派工单协议 | `internal/mesh/discovery.go` 新增 `TSG-TASK/1`、`SendTask`、`OnTask`，与 `TSG-TEAM/1` 分开 | UDP 端到端测试；公网目标拒绝 |
| 43 | 编号与状态机 | `mesh_task.go` 01–99 编号 + assigned/running/waiting/done/rejected | 编号推进与状态推进测试 |
| 44 | 回执与验收 | `/api/mesh/tasks/receipt`、`/api/mesh/tasks/verdict`，一张单一个目标 | 回执推进、退回后可再交 |
| 45 | 只提醒要拍板的 | 团队页“N 张待验收”，数量增加才弹通知 | 前端事件门禁；浏览器实测 |
| 46 | 工单准入 | 验签 + 已信任卡 + `toFingerprint` 本机 + 老板钉扎 + ±10 分钟 | 伪造/过期/越权 6 条测试 |

### v5.5.90 代码质量：长函数拆分（云端 linux-amd64，Go 1.27.0，行为不变）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 47 | 工具注册表拆组 | `tools.go` 799→192 行；`initTools` 398→10 行、`registerV322Tools` 239→8 行；声明按基础/模型/文件/网络/智能体/治理分到 `tools_registry.go` | `go build ./...`、`go test .` 通过；工具列表数量与名称不变 |
| 48 | 消除重复声明 | 删除 34 处与 map 键重复的 `Name: "tars_..."`，`mergeTools` 单点写回；`emptyObjectSchema()` 收敛 11 处空 schema | 新增 `TestToolRegistryInvariants`：键=Name、描述/Handler 非空、数量下限 |
| 49 | 防护面板拆层 | `defense_ladder.go` 的 `defenseControls` 339 行拆成快照 + L1–L5 五个函数，单函数最长 85 行；33 个控制点顺序/文案不变 | `TestDefenseLadder*` 全过；`/api/admin/defense/ladder` 返回不变 |

### 夜间 N1：拆 waf.go（2026-12-15，云端 linux-amd64，Go 1.27.0）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 50 | WAF 规则/匹配原语拆到 `waf_rules.go` | `waf.go` 1,075→276 行；规则表、合并正则、URL/字段窗口匹配、编码绕过检测独立 | 拆分前后 `func` 35/35、顶层 `var` 15/15、`type` 1/1 完全一致 |
| 51 | WAF 字段/请求体扫描拆到 `waf_scan.go` | `waf_scan.go` 432 行；字段扫描、请求头扫描、`wafCheckURL`/`wafScanBody` 独立 | `TestWAF*`、`TestStage*` 通过；`check.sh --attacks` ALL PASS、攻击集 45/45 |

### 夜间 N2：拆 tenant.go（2026-12-15，云端 linux-amd64，Go 1.27.0）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 52 | 身份解析与 RBAC 拆到 `tenant_identity.go` | 197 行；`Identity`、`identityFromRequest`、`routeClass`、`rbacMatrix`、`rbacCheck` 独立 | 拆分前后顶层声明 48/48、函数体 AST 文本完全一致 |
| 53 | 租户配置与运行态拆到 `tenant_config.go` | 408 行；schema 校验、`applyTenantsConfig`、级联收紧、路由偏好独立 | `TestValidateTenantsCfg*`、`TestRBAC*` 通过；cfg-publish 0 违规、无锁读 5（基线 5） |
| 54 | 三层配额拆到 `tenant_quota.go` | 178 行；检查、记账、合并落盘、启动恢复独立 | `TestQuotaEngine` 通过 |
| 55 | 审计视图与 HTTP 拆到 `tenant_audit_view.go`、`tenant_http.go` | 198 + 72 行；租户/组过滤、状态视图、三个 handler 独立 | `go test ./...`、`check.sh --attacks` ALL PASS、根包 race 通过 |

### 夜间 N3：拆 adapters.go（2026-12-15，云端 linux-amd64，Go 1.27.0）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 56 | 请求构建拆到 `adapters_request.go` | 234 行；`buildRequestBody`、OpenAI/Anthropic/Gemini 请求体、多模态 content、custom 模板展开独立 | 拆分前后顶层声明 44/44、声明体 AST 文本完全一致 |
| 57 | 响应解析拆到 `adapters_response.go` | 186 行；四类内容解析、usage、tool_calls、JSONPath 取值独立 | `TestV330ParseOpenAIFull`、`TestV32AdapterBodies` 通过 |
| 58 | 两级缓存拆到 `adapters_cache.go` | 271 行；协议适配 LRU、响应缓存 16 分片、TTL/容量、失效与指标独立 | `TestV323RespCacheShardedBehavior`、`TestV32RespCacheTenantIsolation`、`TestV32RespCacheTTLExpiry` 通过 |
| 59 | provider 调用拆到 `adapters_provider.go` | 241 行；熔断、缓存检查、HTTP 出站、响应归一、custom provider 独立；`adapters.go` 只留 26 行索引 | `TestV32CallProviderChatOpenAICompat`、`TestV330CustomProviderEndToEnd` 通过；`go test ./...` 与攻击集全过 |

### 夜间 N4：拆 sidecar_hub.go（2026-12-15，云端 linux-amd64，Go 1.27.0）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 60 | supervisor 生命周期拆到 `sidecar_lifecycle.go` | 282 行；拉起、健康监管、退避重启、失败停用、优雅停机、进程树清理独立 | 拆分前后顶层声明 39/39、声明体 AST 文本完全一致；拉起顺序仍为端点→进程→health→init→start，停机顺序不变 |
| 61 | 传输层拆到 `sidecar_transport.go` | 112 行；Unix socket / 回环地址、HTTP 客户端、生命周期调用、最小环境独立 | `TestSidecarReject*`、`go test ./...` 全过；未改 token 注入与环境白名单 |
| 62 | HTTP 面拆到 `sidecar_http.go` | 219 行；反向代理、状态快照、管理员重载、schema 脱敏独立；`sidecar_hub.go` 保留 346 行 manifest/注册表/扫描 | `check.sh --attacks` ALL PASS（45/45）；`go test -race . ./internal/mesh` 通过 |

---

## 二、P0：推广前必须解决

### P0-1 Windows Authenticode 签名 — `blocked`

- **现状**：`release.yml` 只对 `SHA256SUMS` 做 Ed25519（可选 ML-DSA）清单签名，PE 本身没有 Authenticode 签名。卡巴斯基的启发式拦截根因在这里；v5.5.82 删掉的“改 Defender 排除”只是加重情节。
- **改法**：Azure Trusted Signing（个人可申请）或 Certum 开源代码签名，签 `tsg.exe` 与 Tauri 的 `.exe` / `.msi`。
- **验收**：卡巴斯基与 SmartScreen 在干净 Windows 上不再报 HEUR:Trojan；`signtool verify /pa` 通过。
- **卡点**：需要证书与身份审核，纯代码解决不了。

### P0-2 README 首屏没有运行证据 — `todo`

- **现状**：README 只有 badge，没有任何截图或 GIF。
- **改法**：20 秒录屏：启动 → 面板 → 一条被 WAF 拦的请求 → `/api/admin/audit/verify` 返回 `intact:true`。
- **验收**：README 首屏能看到动图，文件 < 5 MB。

### P0-3 更新器落 ps1 再执行 — `doing`（v5.5.84 去脚本文件）

- **现状**：更新链路把 PowerShell 脚本写到磁盘再执行，仍是杀软高危模式。
- **v5.5.84 已做**：`pkg/update/restart.go` 不再写 `.ps1`，改走 `-EncodedCommand`（不落盘、无 `-ExecutionPolicy Bypass`）；库内 `os.Exit` 移到 `RestartAndExit`；新增源码级测试 `TestRestartWritesNoScriptFile` / `TestRestartScriptHasNoSecurityChanges`，`check-av-heuristics.py` 新增 `.go` 内联 Bypass 规则。
- **剩余**：Apply 仍是"下载到版本目录 + 切 current"，未改成单文件原子替换；`check.sh` 全绿后再算 `done`。
- **验收**：`python3 scripts/check-av-heuristics.py` 0 处；`go test ./pkg/update` 绿。

---

## 三、P1：结构与正确性

### P1-1 拆超长文件 — `done`（`waf.go` / `tenant.go` / `adapters.go` / `sidecar_hub.go` 已拆完）

- **现状**：根包已无 800 行以上文件，最大为 `model_lib.go` 760 行（`docs/spec/_facts.md`）。
- **已做**：只移动代码不改行为；N1–N4 均用 AST 声明比对证明拆分前后一致。
- **剩余**：后续新增文件按 800 行上限控制，超过时拆职责而不是拆行号。
- **验收**：拆分前后 `check.sh --attacks` 结果一致；`gen-layer-map.py` 账本已刷新。

### P1-2 错误链：`fmt.Errorf` 389 处，`spec-check` 口径 275 处未包装 — `doing`（鉴权路径已收口）

- **现状**：事实表 `fmt.Errorf` 389 处、带 `%w` 114 处；`spec-check` 的 ERR-WRAP 基线已从 279 下调到 275。
- **已做（N5）**：`oauth.go` 的 discovery / JWKS / token endpoint / 签名校验四处 `%v` 改 `%w`；新增 `oauth_error_chain_test.go` 四个用例，其中三处用 `errors.Is(err, context.Canceled)` 断言底层原因仍在链上。
- **WAF/审计为什么没改**：WAF 判定链（`wafCheck` / `wafScanBody` / `wafScanField`）返回的是拦截原因字符串，不是 `error`；审计锚点与密钥路径已经是 `%w`（`auditAnchorLoadLocked`、`auditDecodeKey`），没有可补的吞错点。按“不为了数字硬包”原则，没有把字符串硬改成 error。
- **剩余**：其余安全相关包按需逐个补；`spec-check.py` 的安全包比例基线已有（`scripts/spec-baseline.txt`），只许降不许升。

### P1-3 请求上下文没贯通 — `doing`（v5.5.84 主聊天链路已贯通）

- **现状**：事实表 `r.Context()` 21 处、`context.Background()` 36 处（上限 37）。
- **已做**：`ChatOpts.Ctx` 贯通 openai-compat / ollama / custom / Anthropic / Gemini 出站；HTTP 入口传 `r.Context()`；`TestChatOptsContextCancelsOutbound` 证明取消后 2 秒内返回。
- **剩余**：`web.go` 搜索、sidecar 传输层（`sidecar_transport.go`）、`custom_tools.go` 等出站仍未接 ctx；后台巡检保留 `Background` 但需逐一注明生命周期。
- **验收**：客户端断开 2 秒内 goroutine 归零的端到端测试（本轮只有单请求取消测试）。

### P1-4 响应出口三种写法 — `todo`

- **现状**：`WriteJSONStatus` 246 处，裸 `w.WriteHeader` 38 处，`http.Error` 33 处。
- **改法**：`style-check.py` 把后两者列为 ERROR，先清零 71 处。
- **验收**：`check.sh` 第 3.5 步不再出现这两类违规。

### P1-5 覆盖率与性能没有门禁 — `done`（v5.5.86 覆盖 5 个安全/密码包，N6 补 WAF/字段扫描 bench）

- **现状**：1010 个主树测试函数（`docs/spec/_facts.md`）；`check.sh` 仍没有 `-cover`，由 `check-coverage.sh` 独立门禁负责覆盖率。
- **已做（覆盖率）**：`scripts/check-coverage.sh` + `docs/spec/coverage-baseline.txt`（defense 90% / policy 83% / core-audit 52% / keyfile 78% / pqsign 72%），CI `coverage` job；实测 92.3 / 85.8 / 54.6 / 81.0 / 75.3 全 PASS。
- **已做（性能，N6）**：`scripts/check-bench.sh` + `docs/spec/bench-baseline.txt` + `waf_bench_test.go`（`BenchmarkWAFScanBodyStrict`、`BenchmarkWAFScanBodyChat`、`BenchmarkWAFScanJSONFields`、`BenchmarkWAFScanFormFields`、`BenchmarkWAFCheckURL`，另有独立标尺 `BenchmarkWAFCalib`）；`check.sh` 第 6.7 步默认执行，退化 >10% 报红。
- **抗抖动口径**：`-cpu=1`、`-benchtime=500ms -count=5` 取中位数，先按独立标准库标尺归一化再比；首轮超阈值自动复测一轮并合并两轮样本取中位数再判定。allocs/op 只展示不判定（采样有 ±1 波动）。
- **验收**：覆盖率低于阈值 CI 红（已满足）；bench 退化 >10% 报红（已满足，负容差自测确认会复测并 FAIL）。

---

## 四、P2：把可能的打脸提前变成诚实

### P2-1 哈希链没有外部锚点 — `blocked`

- **现状**：README 边界表已承认“有写权限的人可整链重算”；锚点文件与审计同盘，只能证明“链内没断”，证明不了“本机没重算”。
- **为什么 blocked**：外发需要只追加的公开仓库 / 邮件列表 / 远端 syslog 的长期凭据与运维承诺，本地无此资源；不能拿一个假 URL 冒充已锚定。
- **改法（待外部条件）**：每日把链头哈希 POST 到只追加端点；网关只负责发，不负责存；失败时在 `/api/admin/audit/verify` 明示“未外锚”。
- **验收**：任意第三方能用公开记录比对某天的链头。

### P2-2 31 家 provider 只常测 5 家 — `doing`（v5.5.84 字段与 UI 已落地）

- **已做**：`providers/*.json` 增加 `verified`（OpenAI / Anthropic / DeepSeek / Ollama / HuggingFace = `2026-12-13`，其余 `unverified`）；`/api/admin/v32/providers` 返回该字段；设置页对 `unverified` 标灰并显示“未实测”；README 改为“31 份档案，5 份有自动化回归（mock 后端）”。
- **证据**：`TestProviderVerifiedField` / `TestProvidersAPIReturnsVerified` 通过；测试引用计数 openai 28 / ollama 15 / anthropic 11 / deepseek 4 / huggingface 2。
- **剩余**：真机联网实测（需要各家真实密钥）未做，字段不冒充联网验证。

### P2-3 发布矩阵暗示了不存在的质量 — `doing`（v5.5.84 资产名已标注）

- **现状**：一次出 6 个 Go 目标 + Android + 5 个 Tauri 包，但 ARM64 / Android 只到“能编能启”。
- **已做**：Go 的 `*arm64*` / `android*` 资产加 `-experimental` 后缀，Windows ARM64 Tauri 安装器加 `experimental-` 前缀；Release 说明单列“正经支持 / 实验构建”。
- **剩余**：CI 未实跑，资产名只在 workflow 里生效；下个 tag 出包时核对。

### P2-4 签名缺失不阻断发布 — `doing`（v5.5.84 缺密钥强制 draft）

- **现状**：`TSG_SIGN_KEY_B64` 未配置时只打 warning，`exit 0`，无签名资产照样公开发。
- **已做**：签名步骤输出 `signed=true/false`；Release 的 `draft` 绑定 `signed != 'true'`。缺密钥时构建仍完成，但 release 是草稿，必须人工确认才能公开。
- **剩余**：真正的长期签名密钥（含 `TSG_SIGN_PQ_KEY_B64` 的 ML-DSA 私钥）仍需要外部保管与轮换约定，本地无法代签。

### P2-5 体积口径 — `doing`（v5.5.84 改为约 10 MB）

- **现状**：README 原写 9.9 MB（v5.5.82 Release 实测）；Go 1.25 本地 `-s -w` 构建约 11 MB。
- **已做**：README 首屏、正文、页脚统一为“约 10 MB（以 Release 资产为准）”；v5.5.91 按云端交叉编译实测回填 Linux amd64 12.3 MB（Windows amd64 12.7 MB），文案中的“9.9 MB”已替换为实测值。
- **剩余**：下个 tag 的 CI Release 资产出包后再核对一次资产体积。

---

## 五、怎么用这份账本

1. 每周挑一条 `todo`，从 P0 往下拿；`blocked` 的不要碰，等外部条件。
2. 改完先跑 `bash scripts/check.sh`；带安全影响的再加 `--attacks`。
3. 门禁全绿、进 main 之后，把状态改成 `done`，并在“本轮已收口”表里补一行证据。
4. 新增条目必须带证据（文件、行数、命令输出），不接受“感觉这里可以优化”。

### 夜间 N5：OAuth 鉴权错误链（2026-12-16，云端 linux-amd64，Go 1.27.0）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 63 | OAuth 四处错误改用 `%w` | `oauth.go` 的 discovery 拉取、JWKS 拉取、token endpoint 请求、id_token 签名校验；错误文案不变，底层原因可 `errors.Is/As` | `spec-check` ERR-WRAP 279→275；`go test ./...` 全绿 |
| 64 | 新增错误链回归 | `oauth_error_chain_test.go`：4 个用例，自定义 `RoundTripper` 返回 `context.Canceled`，不联网 | discovery / JWKS / token 三处均 `errors.Is(err, context.Canceled)`；签名用例保留“RS256 签名不匹配”原始原因 |

### 夜间 N6：WAF/字段扫描 bench 门禁（2026-12-16，云端 linux-amd64，Go 1.27.0）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 65 | 新增 WAF/字段扫描基准 | `waf_bench_test.go`：`BenchmarkWAFScanBodyStrict`、`BenchmarkWAFScanBodyChat`、`BenchmarkWAFScanJSONFields`、`BenchmarkWAFScanFormFields`、`BenchmarkWAFCheckURL`，另设只用标准库 regexp 的标尺 `BenchmarkWAFCalib`；`TestWAFBenchInputsClean` 钉住输入是放行路径 | `go test -run TestWAFBenchInputsClean .` 通过；`go vet ./...` 零输出 |
| 66 | 新增 bench 门禁脚本与基线 | `scripts/check-bench.sh` + `docs/spec/bench-baseline.txt`（6 行基线）；`check.sh` 第 6.7 步默认执行（`--fast` 跳过） | 连跑多次 PASS；`BENCH_TOL=-100` 自测触发复测仍 FAIL、退出码 1；`check.sh --attacks` ALL PASS、攻击集 45/45 |

### 夜间 N7：收口与发布（2026-12-16，云端 linux-amd64，Go 1.27.0）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 67 | 版本号统一到 5.5.91 | `runtime_globals.go` 与版本断言测试由 `set-version.sh` 升级；Tauri `Cargo.toml` / `tauri.conf.json` 同步；`CHANGELOG.md` 增加 v5.5.91 节；README 版本徽章、更新表与体积口径同步 | 版本相关目标测试通过；`version` 输出 `TarsSecureGuard v5.5.91` |
| 68 | 全量门禁与云端交叉编译 | `go build ./...`、`go vet ./...`、`go test ./...`、`bash scripts/check.sh --attacks` ALL PASS（19 项，攻击集 45/45）；`CGO_ENABLED=1 go test -race -count=1 . ./internal/mesh` 通过；Windows amd64 12,754,944 字节 / Linux amd64 12,361,888 字节 | 两项 SHA256 与产物一致；N6 基准基线在同一提交复测偏慢后按当前宿主重采，10% 阈值未改 |
| 69 | 发布与文档收口 | 推送 GitHub main 并核实远端 SHA，临时工作流自删；飞书长期文档原地追加 v5.5.91 章节；D 盘留档因当前只有云端 Linux 环境、不可写本地 `D:\TSG-Docs`，如实记为受限（产物已留在云端工作目录） | 远端 SHA 与队列记录一致；飞书同一文档 revision 更新；受限项写明未完成原因 |

### 热路径压缩整合（v5.5.92，2026-12-16，云端 linux-amd64，Go 1.27.0）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 70 | 响应压缩池化与 PII 脱敏快路径 | `pii_response.go` 的 `gzip.Writer`/`bytes.Buffer` 改用 `sync.Pool` 复用并直接写出；`maskPII` 数字/`@` 快筛；`maskPIIJSON` 无候选零分配返回、按字节切片扫描并用栈缓冲查结构键 | `pii_response_perf_test.go` 往返/并发与等价测试通过；`BenchmarkPIIResponseWriterGzipWithMask` 约 651µs/906,185 B/108 allocs → 30µs/11,281 B/34 allocs；`BenchmarkMaskPIIJSONBenign` 约 310µs/85,116 B/76 allocs → 12.7µs/5,064 B/20 allocs |
| 71 | WAF 归一化与窗口扫描零分配快路径 | `foldFullWidth`/`stripZeroWidth` 先扫无命中原串返回；URL/字段窗口直接切片循环；无增补头时复用只读全局切片 | 攻击回归 45/45、WAF 5 项基准不退化；JSON/Form/URL 字段扫描 allocs 136→86、36→16、5→3 |
| 72 | 版本统一到 5.5.92 与门禁复跑 | `set-version.sh 5.5.92` 同步代码/配置/断言；`CHANGELOG.md` 增加 v5.5.92 节；README 与事实表同步；`docs/LAYERING.md` 重生成 | 版本目标测试、`go build ./...`、`go vet ./...`、`go test ./...`、`bash scripts/check.sh --attacks` 全绿 |

### 聊天入口安全收口与稳定性加固（v5.5.93，2026-12-16，云端 linux-amd64，Go 1.27.0）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 73 | 统一聊天入口安全链 | 新增 `chat_guard.go`；`/v1/chat/completions`、`/v1/messages`、`/v1beta` 接入 tripwire 入站、PII 脱敏、语义护栏与出站扫描，拦截按原协议回 403 | `TestChatV1SecurityParityBlocksPromptInjection`、`TestChatV1OutboundTripwireBlocks` 通过；攻击回归 45/45 |
| 74 | 流式显式拒绝与租户缓存隔离 | `ChatRequest.Stream` 三协议 `stream:true` 返回 501；`ChatOpts.Tenant` 贯通 `cloudBackend` 与 `routeChatEx` 到 `callProviderChatFull` | `TestChatV1StreamRejectedExplicitly`、`TestProtocolStreamRequestsRejectedExplicitly`、`TestRouteChatTenantIsolationThroughChatOpts` 通过 |
| 75 | 后端失败语义与响应读取上限 | 路由失败回 503 OpenAI 错误对象且不增成功计数；新增 `llm_io.go`，`readLLMResponse` 32MB 上限/读错误 `%w`，错误详情截断 512 字符；provider 读失败记熔断失败 | `TestReadLLMResponseBoundsAndErrors`、`TestChatV1BackendErrorReturns503AndNoSuccessBump` 通过 |
| 76 | 降载自愈 | `chain_opt.go` 新增 `recordOptSuccess`；失败窗口过期自动清零解除降载，修复永久 429 锁死 | `TestChainOptThrottleRecovers` 通过 |
| 77 | 热重载/退出/配额稳态 | `loadConfig` 局部解析后一次替换；`graceful.go` 先排空再停 worker/模型并无条件 `quotaPersist`；`quotaPersistMu` 串行化落盘 | 退出顺序相关测试与 `go test -race` 通过 |
| 78 | 热路径去锁与零分配 | `stageMark` 改 `atomic.Pointer` 无锁读；`obsTraceFinish` 原地移位 obsRing；`setSecurityHeaders` CSP 正常路径 RLock 快路径 | 全量测试通过，无新增分配/锁竞争失败 |
| 79 | 版本与文档收口 | `set-version.sh 5.5.93` 同步代码/配置/断言；`CHANGELOG.md` 增加 v5.5.93 节；README、事实表与 `docs/LAYERING.md` 同步 | 版本目标测试、`go build ./...`、`go vet ./...`、`go test ./...`、`bash scripts/check.sh --attacks` 全绿 |

### 模型库、协议执行与流式整合（v5.5.94，2026-12-16，云端 linux-amd64，Go 1.27.0）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 80 | 拆分全局互斥锁 | `runtime_globals.go` 拆为 `logMu`/`wafLogMu`/`statsMu`/`modelMu`，迁移日志、WAF、统计、模型状态读写点；`obsRing` 改固定环 + head 索引 O(1) 写入 | `CGO_ENABLED=1 go test -race -count=1 . ./internal/mesh` 通过 |
| 81 | 统一模型库与自动更新 | 新增 `model_library.go`（内置主流模型 + provider/本地 + HF 索引，缓存 `state/model-library-hf.json`，check 只算差异、refresh 才落盘，后台到期自动检查/刷新）；新增 `model_library_http.go` 与 5 条管理路由，接线 `modules.go`/`routes.go`/`build_profile.go`/`boot.go`/配置白名单 | `TestLibrarySnapshotAndFilter`、`TestLibraryHFCheckRefreshAndAutoDue`、`TestLibraryHTTPEndpoints` 通过；`docs/API_ROUTES.md` 189 条、接口文档覆盖 184/184 |
| 82 | 模型驱动运行策略 | 新增 `model_policy.go`：`speed`/`balanced`/`stability` 三档预设、模型画像微调（reasoning ×1.6、fast ×0.8、本地/HF ×1.3、上下文过半 ×1.4、稳定优先本地/HF 重试 +1）、超时钳制 5s–280s；`GatewayPolicyCfg` 接入配置与保存接口 | `TestGatewayPolicyEffectiveProfiles`、`TestGatewayPolicyHTTPValidationAndSave` 通过；非法参数 400 |
| 83 | 协议统一执行与真实 SSE 流式 | 新增 `chat_policy_exec.go`、`llm_stream.go`、`chat_stream_exec.go`、`protocol_exec.go`；`/v1/chat/completions`、`/v1/messages`、Gemini `:streamGenerateContent` 输出原生 SSE，统一熔断/重试/超时/缓存/兜底/观测/出站 tripwire；`protocol_translator.go` 移除 501 占位；修复 `gemini-*` 前缀回落 provider ID 与 smart route 传参问题 | `TestOpenAIStreamPolicyFallbackAndSSE`、`TestOpenAIStreamOutboundTripwireBlocks`、`TestAnthropicProtocolCacheFallbackAndStream`、`TestAnthropicCircuitBreakerOpens`、`TestGeminiProtocolCacheAndStream` 通过；旧流式 501 测试改为 503 无 provider 断言 |
| 84 | 安全链与生命周期遗留项 | `handleUrgent`/`handleAgent`/`agent_loop_http.go` 接入入站安全链与出站扫描（含 tool_calls 参数）；新增 `checkLoopOutbound`；`rate_limit.go`/`pool.go` 后台协程停止钩子接入 `graceful.go`；修复 `i18n_engine.go`/`models.go`/`web.go` 忽略错误读取；`routeChatSmartRich` 候选回退与 `state/router.json` 防抖持久化 | 全量 `go test ./...`、`go test -race` 通过；`spec-check` CTX-BG 37/37、ERR-WRAP 271/275 无回归 |
| 85 | 前端模型库与策略卡片 | `frontend/app.3.chat-models.js` 新增“网关运行策略（模型驱动）”与“统一模型库”卡片，模型库/策略逻辑拆到 `frontend/app.3b.models-policy.js`（207 行）使 app.3 保持 635 行；列表改用 DOM API 渲染保持 innerHTML 计数下降（107→106）；`app.1.core.js` 注册 5 个动作/变更事件；`index.html` 与 `frontend_bundle_test.go` 同步脚本清单 | `node --check` 三文件通过；`TestFrontendBundleIsSplit` 通过；`check-html-events.py` 通过（动作 60/60，innerHTML 106≤107） |
| 86 | 版本、文档与收口 | `set-version.sh 5.5.94` 同步代码/配置/断言；`CHANGELOG.md` v5.5.94 节；README 更新表/版本历史/规模口径；`docs/api-reference.md`、`docs/MODEL_LIBRARY.md` 更新；`docs/API_ROUTES.md` 重生成（189 条）、覆盖表 184/184；事实表 515 文件 / 91,599 行 / 1031 测试；`docs/LAYERING.md` 指纹 `784d92385b7f` | `gofmt`、`go build ./...`、`go vet ./...`、`go test ./...`、`go test -race`、`bash scripts/check.sh --attacks` 全绿（攻击集 45/45） |
| 87 | 待办：超长新文件拆分 | `model_library.go` 958 行、`chat.go` 823 行超过 800 行（门禁 FILE-800 2/4 未超限，README 已如实注明）；下一轮按纯移动重构候选拆出 `model_library_hf.go` 与聊天流式子模块 | 待办；拆分前后用 AST/顶层声明对比与全量测试证明行为一致 |

### 模块插件化与知识库 Markdown（v5.5.95，2026-12-16，云端 linux-amd64，Go 1.27.0）

| # | 改动 | 证据 | 验收方式 |
|---|---|---|---|
| 88 | 模块锁定与插件开关 | `modules.go` 锁定 `security-core`/`semanticGuard`/`chatApi`/`localModels`，拓扑回写保留 `plugin:<id>`；新增 `module_plugins.go` 插件清单/开关/设置校验与脱敏，接口 `POST /api/admin/modules/settings` | `TestImmutableModuleLockReason`、`TestPluginModuleListToggleAndSettings` 通过；设置越界/未知项 400 |
| 89 | 外部插件 schema 与热下发 | `sidecarManifest` 扩展 description/category/settings；`sidecarScan` 应用管理员开关并纳入变更指纹；`docs/PLUGIN_MODULES.md` 文档 | 插件设置写入 `sidecar.modules.<id>.config`，敏感项留空保持原值；`go test` 覆盖 |
| 90 | 知识库 Markdown / Obsidian / Notion | `knowledge_base.go` 条目字段 + `knowledge_markdown.go` 解析与 zip 导出；`POST /api/kb/markdown/import`、`POST /api/kb/markdown/export`；内置条目覆盖保护 409 | `TestKBMarkdownImportAndExport`、`TestKBIngestRejectsBuiltinEdit` 通过；Obsidian 含 `.obsidian/app.json` 与 frontmatter/wikilink，Notion 转换元数据与链接 |
| 91 | 前端设置页插件管理与知识库 UI | 新增 `frontend/app.10.extensions.js`（454 行，DOM API，无新增 innerHTML）；设置页“模块与插件”卡片自动渲染 schema 表单；知识库导入/导出/预览/编辑；`app.1.core.js`/`index.html`/`frontend_bundle_test.go` 同步 | `node --check`、`TestFrontendBundleIsSplit`、`check-html-events.py` 通过（innerHTML 106≤107） |
| 92 | 版本、文档与门禁收口 | `set-version.sh 5.5.95`；`CHANGELOG.md`/`docs/api-reference.md`/`docs/PLUGIN_MODULES.md` 更新；`gen-route-index.py`（192 条）、`check-api-docs.py --write`（187/187）、事实表与 `docs/LAYERING.md` 重生成 | `gofmt`、`go build ./...`、`go vet ./...`、`go test ./...`、`bash scripts/check.sh --attacks` 全绿 |

### 插件调研候选池（2026-12-16，文档调研）

- 新增 `docs/plugin-research-2026-12-16.md`：基于 v5.5.95 插件机制整理 60 项插件功能候选（安全合规、对话治理、Provider/模型库、知识库/RAG、工具连接器、运维与界面）和 36 项平台优化方向（插件运行时、性能并发、稳定性可观测、知识库/模型库、工程测试发布），含接入钩子规划、现状依据与建议落地顺序。
- 本项仅为调研文档，未改动运行时代码；后续按 P0 清单逐项落实并单独补测试、事实表和门禁记录。

---

## Tars 生态互通与 Sidecar 稳定性（v5.5.96，2026-12-16）

| # | 改动 | 证据 | 验收方式 | 状态 |
|---|------|------|----------|------|
| 93 | 插件 gateway 契约与校验 | `plugin_contract.go`：`sidecarGatewaySpec`、`validateSidecarGatewaySpec`、`pluginContractDoc`；`sidecar_hub.go` 加载 manifest 时拒绝非法 gateway | `go test ./...`（`TestEcosystem*`、`TestPluginGateway*`） | done |
| 94 | 生态契约与能力汇总路由 | `routes.go` 注册 `GET /api/admin/modules/contract`、`GET /api/v1/mcp/ecosystem`；`mesh_http.go` 的 `caps` 由 `ecosystemCapabilities()` 动态生成 | `TestPluginContract`、`TestEcosystemSummary` | done |
| 95 | MCP Registry 扩至 17 集成并生成清单 | `pkg/mcp/registry.go`、`pkg/mcp/registry_doc.go`、`docs/mcp-registry.json`；`manager.go` 按 `StdioArgs` 启动 | `TestEcosystemRegistryMatchesDocsAndRealTools` | done |
| 96 | Sidecar 代理与传输加固 | `sidecar_transport.go` 每请求独立超时/1 MiB 上限/连接池；`sidecar_http.go` 缓存 ReverseProxy 并剥离敏感头；`sidecar_lifecycle.go` 锁内初始化；`module_plugins.go` 透传 gateway 字段 | `TestSidecarCall*`、`TestSidecarProxy*` | done |
| 97 | 外部 MCP 最小环境 | `mcp.go` 的 `callExternalMCPOpt` 使用 `platform.MinimalEnv("TARS_MCP_MODE=stdio")` | `go build ./...`、`go vet ./...` | done |
| 98 | 版本与文档收口 | `set-version.sh 5.5.96`；`CHANGELOG.md`、`docs/API_ROUTES.md`（194 条）、`docs/API_COVERAGE.md`、`docs/spec/_facts.md` 刷新 | `gofmt`、`go build ./...`、`go vet ./...`、`go test ./...`、`bash scripts/check.sh --attacks` | done |

---

## 关键点编排与画布工作流（v5.5.97，2026-12-17）

| # | 改动 | 证据 | 验收方式 | 状态 |
|---|------|------|----------|------|
| 99 | 9 个关键点与安全锁定 | `keypoint_orchestration.go`、`keypoint_apply.go`、`internal/state/config_types.go`；锁定项不可关闭/后移，非法配置拒绝 | `TestKeypoint*` | done |
| 100 | 职业 × 模型库 × 策略真实联动 | `resolveKeypointPlanWith`、`model_policy.go` 的 `effectiveModelPolicyWithMode`；用户显式策略优先 | `TestKeypointPersonaModelPolicy`、`TestGatewayPolicyEffectiveProfiles` | done |
| 101 | 画布校验/编译/运行 | `canvas_flow.go`（节点/边/条件/环/可达性/模板路径）、`canvas_http.go`（CRUD/validate/activate/compile/run） | `TestCanvas*` | done |
| 102 | 聊天/智能体链路接入 | `chat.go`、`agent_loop_http.go`、`agent_plan_llm.go`、`agent_plan_plan.go`、`persona.go` | `TestAgentPlan*`、`TestKeypoint*` | done |
| 103 | 前端关键点与画布页 | `frontend/app.11.canvas.js`（760 行）、`frontend/app.12.canvas-panel.js`（442 行）、`frontend/app.css`、`app.1.core.js`、`app.5.settings-hub.js`、`index.html`；`frontend_assets.go` 正则支持多位数分节 | `node --check`、`TestFrontendBundleIsSplit`、`check-html-events.py` | done |
| 104 | 版本与门禁收口 | `set-version.sh 5.5.97`；`CHANGELOG.md`、路由索引（201 条）、API 文档覆盖、事实表、结构账本刷新 | `gofmt`、`go build ./...`、`go vet ./...`、`go test ./...`、`bash scripts/check.sh --attacks` | done |

---

## v5.5.98 收口（2026-12-19）：画布模块化/定时/跨端智能体协作

- 后端：`internal/collab/broker.go` 持久化跨客户端任务队列（令牌哈希落盘、心跳/原子领取/回传/吊销/等待终态/审计链持久化）；管理面与客户端面 HTTP 路由注册进 `routes.go`；画布新增 `module`/`plugin`/`collab` 节点类型、阶段流水线、cron/interval 定时调度器。
- 前端：`frontend/app.13.orchestration-extra.js` 增加定时执行与跨客户端智能体协作面板；`app.12.canvas-panel.js` 支持新节点属性编辑与阶段失败展示；`app.11.canvas.js` 接入节点类型、元数据与序列化。
- 验证：新增 `collab_broker_test.go`、`canvas_pipeline_test.go`（跨端 HTTP 全生命周期/重启恢复/令牌不落盘/画布模块与跨端阶段/cron 与调度 tick）；全量 `go build`/`go vet`/`go test`/`check.sh --attacks` 以本轮实际结果为准。
- 文档：`docs/AGENT_COLLAB.md` 增补 v5.5.98 调研与协议边界；`docs/api-reference.md` 补齐 8 条跨客户端路由叙述；路由索引/接口覆盖/事实表/分层账本已重新生成。
