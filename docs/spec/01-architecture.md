# 01 · 架构规范

## 分层

```
cmd/*                 进程入口（tsg、demo、android、assistant）
main 包               网关装配：main.go 入口 + boot/server/auth/middleware/path 等同包模块
internal/kernel       HTTP 响应、请求 ID、错误形状、通用中间件
internal/platform     OS 适配：进程、最小环境、采集、平台差异
internal/guard        语义/规则编排（无 HTTP 依赖）
internal/policy       授权决策
internal/sandbox      子进程资源边界
internal/agent        智能体循环
pkg/*                 可独立集成能力（mcp、kb、obsidian、update、data…）
crownext/*            实验线：agent mesh / MCP 服务端 / 威胁建模 / 保险库
frontend/             管理面板（无构建步骤，直接吃 index.html）
src-tauri/            桌面壳
```

## 语言边界（v5.4）

| 层 | 语言 | 边界 |
|---|---|---|
| 控制面 / 管理面 / 路由 | Go | 主二进制保持标准库 + 零第三方依赖；不得 cgo 引入 Rust |
| Mesh 数据面 / 组网 / 资源调度 | Rust（`tsg-meshd`） | 独立 sidecar；`quinn + rustls + SWIM`，不引 libp2p；依赖单独审计 |
| 可选扩展 | Python | 只做外部扩展/脚本，不进主链路关键路径 |
| 前端 | HTML/CSS/ES Modules | 无构建链；静态资源由 `go:embed` 提供 |
| C/C++ | 不新增 | 既有实验线不扩大；新能力不再引入 |

## main 包拆分口径（v5.4）

`main.go` ≤150 行、`main()` ≤60 行。入口只做子命令分发、stdio 分支与 `runGateway()`；
装配按职责落到同包文件：

- `boot.go`：启动阶段（配置、安全、注册中心、worker）
- `server.go`：HTTP server 组装、mTLS、监听
- `middleware_http.go`：WAF/鉴权/CORS/统计中间件
- `auth.go`、`rate_limit_global.go`、`path_guard.go`
- `configview.go`、`audit_log.go`、`runtime_globals.go`

拆分顺序：先同包搬家与阶段化，再下沉纯函数，最后按 obs/tenant/waf/chat 解环；不先按目录硬拆，避免 import cycle。

## Mesh 与调度（v5.4 规格）

- `docs/MESH_DESIGN.md` 是施工规格：SWIM 成员层、能力卡、批采样 + 晚绑定 + DRF、任务信封、本地六层闸门、种子锚。
- 默认不做中心调度、不默认 P2P；跨机调度必须过本地闸门后再出网。
- v5.4 已交付 `internal/mesh` 的签名能力卡、任务信封、单机 DRF 调度内核（`scheduler.go`）与 Rust `mesh/tsg-meshd`：后者是独立进程，已实现同口径 DRF、QUIC 成员 ping/pong 与 SWIM 风格 `Alive/Suspect/Dead` 故障检测（`quinn + rustls`，ALPN `tsg-mesh/1`，配置式种子周期探测），`cargo test` 7 项通过。
- Go 侧通过 `internal/mesh/rust.go` 定位 sidecar，并提供 `/api/mesh/status` 与 `/api/mesh/schedule`；sidecar 不在位或调用失败时回退 Go 单机 DRF，响应显式标注 `engine=rust|go`。gossip/反熵、incarnation、动态种子发现、跨机任务下发与 mTLS 轮换仍未实现。


## 依赖方向

- `main` 可以依赖所有内部包；内部包不得反向依赖 `main`。
- `internal/*` 不依赖 `pkg/*`，除非该能力本身就是 pkg 的适配（如 `pkg/mcp` 依赖 `internal/sandbox`）。
- `pkg/*` 之间尽量单向；`pkg/mcp` 可以依赖 `pkg/data`、`pkg/install`、`pkg/update`。
- `crownext` 是独立 module，主二进制不得 import；`go list -deps .` 中 crownext 包数必须为 0（见 `_facts.md`）。

## 构建边界（必须说人话）

主服务二进制 `go build .` 不依赖 crownext。从 go.mod 去掉 `replace ./crownext` 之后（下一次发版起），主模块里不再有指向 crownext 的依赖：`go build ./...` 只编译生产代码，远程 `go install` 才能解析。实验线的 demo（`tsg-android`、`tsg-assistant-server`、`tsg-assistant-smoke`、`tsg-v41-demo`）已经搬进 `crownext/cmd/`，跟着独立 module 走：`cd crownext && go build ./...`。

因此：

- 允许写“主二进制与实验线隔离”；
- 允许写“主模块的 `./...` 不含实验线”（v5.5.83 起成立）；
- 新增实验代码优先放 `crownext/`，不要放根包，也不要再往主模块的 `cmd/` 放会 import 实验线的 demo。

## 文件大小

- 单文件上限 800 行；当前 3 个超限文件（tenant/adapters/sidecarhub）登记在 `_facts.md`，只减不增。
- 超限文件拆分顺序：先抽纯函数/类型到同包新文件，再抽子领域到子包；不为了行数强行切断调用链。
- 新文件按“一个主题一个文件”命名，不用 `utils.go`、`helpers.go` 这类垃圾桶名。

## 扩展点

| 要加什么 | 放哪里 | 不允许做什么 |
|---|---|---|
| 云/本地模型供应商 | `providers/*.json` | 改核心路由代码 |
| 工具 | `tools.go` 注册 + 策略表 | 在 handler 里临时拼工具名 |
| 外置模块 | `modules.d/{id}.json` + sidecar 协议 | 让模块继承网关全量环境 |
| 桌面能力 | `src-tauri/` + sidecar | 在 Go 根包塞 GUI 逻辑 |
| 实验协议 | `crownext/` | 让主二进制 import |

## 跨层契约

- **请求上下文**：HTTP 链路必须传 `r.Context()` 到下游；只有后台任务、测试、进程启动允许 `context.Background()`。
- **子进程环境**：统一 `platform.MinimalEnv(extra...)`；白名单在 `internal/platform/env.go`，新增变量必须过“是否携带凭据”检查。
- **HTTP 错误**：根包 `kernel.WriteJSONStatus`；`pkg/` 独立边界用自己的 `writeJSONError`；禁止 `http.Error` 返回 JSON 字符串。
- **日志**：库代码不直接 `fmt.Print`；CLI 输出（doctor/update/genicons）例外，但必须写 stderr 或明确是用户界面。
- **运行态文件**：`config.json`、`state/*` 不入库；仓库只保留 `config.example.json`。

## 快速更新的判断线

新增一个能力时，按顺序问：

1. 它是数据（provider/module manifest）还是代码？
2. 它需要 OS 差异吗？需要就进 `internal/platform`。
3. 它需要 HTTP 吗？需要就用 kernel 的响应与中间件。
4. 它会成为实验线吗？会就进 `crownext`。
5. 它改变了事实表吗？改了就跑 `spec-facts.sh` 并提交 `_facts.md`。
