# TarsSecureGuard 全仓审计报告

- 日期：2026-11-29
- 范围：`/home/user/work/tsg` 主树 + `crownext/` 实验线；`main` 分支；本地 `ed3d26e`
- 方法：文件清单全量采集、静态模式扫描、关键链路逐段阅读、`go vet`、`go test -race`、门禁脚本
- 事实源：[`docs/spec/_facts.md`](../spec/_facts.md)（本文所有规模数字引用它）

## 一、结论

**没有发现新的“可远程直接拿密钥/执行代码”的 P0；但发现两条真实的高危链路缺陷，已在本轮修掉。**

- P0：MCP 子进程通过 `os.Environ()` 继承网关全部环境变量，第三方 MCP 程序可直接读走 provider key。
- P0：MCP 子进程 stdout/stderr 在日志文件打不开时继承网关终端，可能污染网关输出；stdin 也未显式接管。
- P1：MCP 日志句柄在每次重启后泄漏；看门狗每 30 秒请求 `127.0.0.1:0/health`，是必败的无效探测。
- P1：`pkg/mcp/marketplace.go` 用 `http.Error` 返回 JSON 字符串，Content-Type 是 `text/plain`。
- P1：语义引擎 HTTP 调用丢弃请求上下文，客户端断开后后台仍可能等满全局超时。
- P1：`config.json` 与 `state/tier1-cache.json` 被 git 跟踪，运行态文件入库。
- P1：README 的规模数字互相打架，且把“主二进制隔离 crownext”写成“整仓默认不参与构建”。

当前状态：上述 P0/P1 已修复或已落规范；竞态测试全绿；远程 `main` 已确认是 `ed3d26e`（v5.2），不再是 marker 提交。

## 二、范围与证据

### 已执行

```bash
git rev-parse HEAD
find . -name '*.go' -not -path './crownext/*'
go list ./...
go vet ./...
go test -count=1 ./...
go test -race -count=1 ./...
bash scripts/spec-facts.sh
python3 scripts/spec-check.py --baseline scripts/spec-baseline.txt
```

### 覆盖说明

- 279 个主树 Go 文件、338 个全仓 Go 文件全部进入静态扫描与规模统计。
- 逐段阅读集中在：`main.go`、`gatekeeper.go`、`dlp.go`、`guardevents.go`、`security360.go`、`mcp.go`、`mcpstdio.go`、`pkg/mcp/*`、`sidecarhub.go`、`semanticguard*.go`、`config.go`、`tenant.go`、`routes.go`、`scripts/check.sh`。
- 没有做到 279 个文件逐行人工阅读；剩余文件由模式扫描覆盖（`os.Environ`、`exec.Command`、`http.Error`、`fmt.Errorf`、`context.Background`、`panic`、`RemoveAll`、超 800 行文件）。这一限制写在这里，不冒充“逐行读完”。

## 三、P0（已修）

### P0-1 MCP 子进程继承全部环境变量

**证据（修复前）**：`pkg/mcp/manager.go:89`

```go
cmd.Env = append(os.Environ(), "TARS_MCP_MODE=stdio")
```

**影响**：任何通过 MCP marketplace 启用的第三方程序，都能读到网关进程里的 `OPENAI_API_KEY`、`AWS_SECRET_ACCESS_KEY`、`TSG_ADMIN_KEY` 等。只要用户装了一个恶意/被投毒的 MCP 包，密钥直接外泄。这比“模型被提示注入”更硬，因为它不需要模型配合。

**修复**：

- 新增 `internal/platform/env.go` 的 `platform.MinimalEnv(extra ...string)`，作为全仓子进程环境唯一入口。
- 白名单只保留 `PATH/HOME/TMP/TEMP/SystemRoot/ComSpec/PATHEXT/USERPROFILE/APPDATA/LOCALAPPDATA/LANG/TZ` 等定位系统资源所需变量。
- `pkg/mcp/manager.go` 改为 `platform.MinimalEnv("TARS_MCP_MODE=stdio")`。
- `sidecarhub.go` 的 `sidecarEnv` 改为复用同一入口，删掉自己维护的重复白名单。
- 新增 `internal/platform/env_test.go`：把 `AWS_SECRET_ACCESS_KEY/OPENAI_API_KEY/GITHUB_TOKEN/TSG_SIDECAR_TOKEN` 设成 canary，断言 `MinimalEnv` 不泄漏、显式 extra 能追加、`PATH` 不丢。

**验收**：`go test ./internal/platform -run TestMinimalEnv -v`；`spec-check.py` 的 `ENV-OS` 必须为 0。

### P0-2 MCP stdio 子进程的 stdin/stdout 未确定接管

**证据（修复前）**：`pkg/mcp/manager.go:88-94`

```go
logFile, _ := os.OpenFile(logPath, ...)
if logFile != nil {
    cmd.Stdout = logFile
    cmd.Stderr = logFile
}
```

日志文件打不开时，`cmd.Stdout/Stderr` 保持 nil，等于继承网关进程的 stdout/stderr；`Stdin` 也从未显式设置。对一个 `--stdio` 子进程，这会让它读到网关的 stdin、把输出写进网关终端，轻则日志污染，重则协议串线。

**修复**：

- 子进程 `Stdin` 显式设为 nil（空设备语义），`Stdout/Stderr` 在日志文件不可用时写 `io.Discard`。
- 日志文件句柄存入 `mcpProc.logFile`，`Stop` 时关闭，修掉重启路径的 fd 泄漏。
- 删除看门狗里对 `http://127.0.0.1:0/health` 的占位探测——端口 0 不是真实监听端口，这个请求每 30 秒必败，只会制造噪音和 goroutine。

**验收**：`go test ./pkg/mcp`；代码里不再出现 `os.Environ()`（`spec-check ENV-OS=0`）。

## 四、P1（已修）

### P1-1 marketplace 的 JSON 错误体 Content-Type 错误

**证据（修复前）**：`pkg/mcp/marketplace.go` 12 处 `http.Error(w, `{"error":"..."}`, status)`。

`http.Error` 强制 `Content-Type: text/plain; charset=utf-8`，body 却是 JSON。客户端按 JSON 解析会失败，错误处理路径变成“看不懂的 500”。

**修复**：新增 `pkg/mcp/httpjson.go` 的 `writeJSONError`，统一 `application/json; charset=utf-8`，用 `json.Encoder` 转义消息，替换 marketplace 全部错误出口；`http.Error` 从 86 降到 60。

### P1-2 语义引擎调用丢弃请求上下文

**证据（修复前）**：`semanticguard.go:266` 的 `sgClassify` 固定 `context.Background()`；`semanticguard_chain.go` 的 engine 阶段忽略传入 ctx；`sgEngineAsk` 用 `sgHTTPCli.Post`，没有请求级取消。

**影响**：客户端断开或上游超时后，语义引擎调用仍可能占着 goroutine 等全局客户端超时，灰区流量高时放大阻塞。

**修复**：

- 新增 `sgClassifyCtx(ctx, ...)`，`sgClassify` 保留为 Background 包装（测试/后台兼容）。
- `semanticGuardChat` 改用 `r.Context()`。
- chain 的 engine 阶段接收 ctx，`sgEngineAskCtx` 用 `http.NewRequestWithContext`。
- `sgEngineAsk` 保留旧签名，内部转调 ctx 版本。

**验收**：`go test ./... -run 'TestM2|TestV5|Semantic'`；`go vet` 无未使用 ctx。

### P1-3 运行态文件入库

**证据**：`git ls-files config.json state/tier1-cache.json` 均返回路径；`config.json` mode `100644`，内容含本机 MCP 绝对路径与占位管理密钥；`state/tier1-cache.json` 每次运行都会变。

**修复**：

- `git rm --cached config.json state/tier1-cache.json`，保留工作区文件，避免破坏本机运行。
- 新增脱敏 `config.example.json`（清空 provider key、清空 MCP 外部服务器、去掉本机路径）。
- `.gitignore` 已覆盖 `config.json` 与 `state/`；新克隆首启由程序生成配置。

**注意**：这是一次索引变更，不删除用户的本地配置。提交后 `git status` 不再因运行态文件变脏。

### P1-4 README 规模数字与构建边界失真

**证据**：README 同时出现 `5.6 万行 / 161 路由 / 612 测试 / 271 文件 / 500 funcs / 476 测试 / 4.3 万行`；并写“主构建 `go list ./...` 只剩 16 个包”“实验线不混进主构建”。

**实测**（`_facts.md`）：主树 279 文件、全仓 338 文件、全仓 65,054 行、主树 180 路由/全仓 194 路由、主树 479 测试/全仓 626 测试、31 provider、143 审计动作码、28 个包。`go list -deps .` 中 crownext 包数 0；`go list -deps ./...` 中 crownext 包数 5。

**修复**：

- README 不再手写行数/路由/测试/文件数，统一指向 `docs/spec/_facts.md`。
- 构建边界改成“主二进制不含 crownext；整仓 `go build ./...`、Android 与 demo 仍会编译实验线”。
- 徽章去掉 `500 funcs`，改为 `tests-check.sh / race green`。

### P1-5 事实与门禁没有单一源

**证据**：此前 README、Release、报告各写一套数字；`scripts/check.sh` 只有六项，不校验事实表与债务回归。

**修复**：

- `scripts/spec_lib.py`：唯一采集实现。
- `scripts/spec-facts.sh`：生成 `docs/spec/_facts.md` 或输出 JSON。
- `scripts/spec-check.py`：规则报告 + `--baseline` 阈值。
- `scripts/spec-baseline.txt`：当前债务上限，只减不增。
- `scripts/check.sh` 增加“事实表新鲜”“spec-check 无回归”两项。

## 五、P2（未修，已排批次）

| 项 | 实测 | 方案 | 批次 |
|---|---:|---|---|
| 超 800 行文件 | 4（`tenant.go` 950、`adapters.go` 930、`sidecarhub.go` 926、`main.go` 909） | 先抽纯函数/类型，再抽子领域 handler；每步跑全量测试 | X3 |
| `http.Error` 剩余 | 60 | 根包已统一走 `kernel.WriteJSONStatus`；`pkg/kb`、`pkg/obsidian`、`pkg/voicecorrection` 是独立 HTTP 边界，按公开契约决定 JSON 或 text，不搞一刀切 | X4 |
| `fmt.Errorf` 未 `%w` | 279 | 按调用链分批补 `%w`，让 `errors.Is/As` 可用；不为了数字机械替换 | X4 |
| `fmt.Print*` | 94 | 区分 CLI 正常输出（doctor/update/genicons）与库日志；库日志改审计/文件日志 | X4 |
| `context.Background()` | 37 | 逐个判定：后台任务/测试保留；HTTP 链路改 `r.Context()`；外部调用补超时 | X2 |
| 角色隐喻 | 36 | 新增文案/字段用中性词；历史注释与兼容字段不动，避免破坏 API | X5 |
| TestV/M 命名 | 192 | 历史保留；新测试用行为命名，不再堆版本号 | X6 |
| Tauri 更新器 | `active=false`，pubkey 占位 | 开启前换公钥、跑签名链、验证失败回滚 | 发布前 |

## 六、架构重构批次

| 批次 | 内容 | 验收 |
|---|---|---|
| X1 | 事实表 + 六份规范 + 门禁接入 | `check.sh` 九项全绿；README 无手写统计 |
| X2 | 子进程环境、上下文、HTTP 错误出口统一 | `ENV-OS=0`；核心 HTTP 链路无 Background；marketplace JSON 正确 |
| X3 | 四个超 800 行文件拆分 | 每个文件 ≤800；`go test ./...` / `-race` 全绿 |
| X4 | 错误包装、日志入口、剩余 `http.Error` 分契约处理 | `ERR-WRAP` 只降不升；库代码不直接 Print |
| X5 | 角色隐喻从新增文案/API 字段退场 | `ROLE-NAME` 只降不升；兼容字段保留 |
| X6 | 测试命名与覆盖补齐 | 新增安全/HTTP/子进程测试；无 flaky |
| X7 | 发布链路：版本四源同步、Tauri 更新器、Release/Pages | 版本一致；Release 可验证；回滚脚本可跑 |

本轮完成 **X1 + X2 的核心**，并把 X3–X7 写成可执行规范。没有把“拆四个大文件”硬塞进同一提交：那是行为无关的结构改动，应该单独提交、单独回滚。

## 七、验证结果

```text
gofmt -s -l .                 空
go vet ./...                  通过
go test -count=1 ./...        全绿（根包 13.985s）
go test -race -count=1 ./...  全绿（根包 16.462s）
scripts/spec-check.py         无回归
远程 main                     ed3d26e（v5.2）
```

## 八、残留与需要拍板

1. **X3 大文件拆分**：建议下一批单独做，先 `main.go`，再 `tenant.go`/`sidecarhub.go`/`adapters.go`；每次只拆一个文件，避免一次 diff 不可审。
2. **`pkg/kb`/`obsidian`/`voicecorrection` 的错误形态**：它们可能是给第三方独立集成的 API，改成 JSON 会破坏兼容；需要按公开契约决定，不能只看 `http.Error` 数量。
3. **角色隐喻迁移**：`锦衣卫/工部尚书` 已进入部分 JSON 字段或前端 key，直接改会破坏兼容；建议新增中性别名、旧字段保留一轮，再删。
4. **Tauri 更新器**：当前 `active=false`，pubkey 是占位。开启前必须完成签名链验证；否则不要打开自动更新。
5. **版本号**：代码四源仍是 `5.0.0`，提交已到 v5.2。是否升 `5.2.0` 并打 tag/Release，需要一次明确的发布动作；本轮不擅自改版本源。

## 九、复现

```bash
cd /home/user/work/tsg
bash scripts/spec-facts.sh
python3 scripts/spec-check.py --baseline scripts/spec-baseline.txt
go test -race -count=1 ./...
bash scripts/check.sh
```
