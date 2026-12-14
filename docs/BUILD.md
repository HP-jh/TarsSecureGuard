# 构建与编译契约（BUILD）

> 这一页解决三件事：**别人 clone 下来能不能一次编过**、**同一份源码能不能编出同一份二进制**、
> **每个模块能不能单独编**。三条都有脚本兜着，不靠自觉。

适用版本：v5.5.83 起。入口脚本在 `scripts/`，CI 与本地共用同一份命令。当前工具链以
`go.mod` 为准：v5.5.85 起为 `go 1.27.0`；下文 v5.5.83 的实测记录是 Go 1.25.0 时代的历史基线。

---

## 1. 三条入口，同一组参数

| 场景 | 命令 |
|---|---|
| Linux / macOS | `bash scripts/build.sh` |
| Windows（PowerShell 7） | `pwsh scripts/build.ps1` |
| 只要校验不落产物 | `bash scripts/build.sh --check` |
| 手动（等价写法） | `CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w" .` |

产物默认落在 `dist/`，命名 `tsg-<profile>-<os>-<arch>[.exe]`。
版本号优先取 `VERSION` 环境变量，其次 `git describe`，都没有则沿用源码常量。

三条入口内部固定同一组 flag，跟 `.github/workflows/release.yml` 一致：

```
CGO_ENABLED=0   -trimpath   -buildvcs=false   -ldflags "-s -w -X main.version=..."
```

## 2. 为什么是这几个参数

| 参数 | 不加会怎样 |
|---|---|
| `CGO_ENABLED=0` | Windows 上默认 `CGO_ENABLED=1`，没装 gcc / MinGW 时 `net`、`os/user` 走 cgo 路径直接报 `cgo: C compiler not found`。纯 Go 构建也意味着交叉编译不求人。 |
| `-trimpath` | 源码绝对路径会写进二进制。换台机器、换个目录，哈希就变；报错栈里还会泄露构建者的用户名与目录结构。 |
| `-buildvcs=false` | Go 1.18+ 默认把 git 提交号、dirty 状态塞进二进制，工作区一有未提交改动产物就变，无法复现。 |
| `-ldflags "-s -w"` | 保留符号表与调试信息，体积约翻 30%。要排查问题时单独构建带符号版本即可。 |

## 3. 三档档案

`build.sh` 用构建标签切三档，代码同源，靠 `tsg_full` / `tsg_node` / `tsg_sensor` 控制包含哪些能力：

| 档案 | 用途 | 去掉的东西 |
|---|---|---|
| `full` | 默认发布形态 | — |
| `node` | 网关节点 | 模型下载、自动拉起、扩展器、职业系统 |
| `sensor` | 传感器节点 | 只留安全判定与遥测 |

`BASH scripts/build.sh sensor` 只编一档；`--check` 会交叉编译四个主目标做体检。

## 4. 模块独立编译契约

主模块共 **27 个可独立编译的包**（17 个 `internal/*` + 10 个 `pkg/*`），
全部满足：单独 `go build` 通过、单独 `go test -c` 通过。门禁脚本：`scripts/check-modules.sh`。

### 九个重要模块（删了/搬了就算契约破坏）

| 模块 | 职责 | 规模（含测试） |
|---|---|---|
| `internal/defense` | 威胁判定与评分 | 205 行 / 2 文件 |
| `internal/policy` | 策略模型与匹配 | 822 行 / 5 文件 |
| `internal/secret` | 凭证读取与脱敏 | 341 行 / 3 文件 |
| `internal/sandbox` | 路径与命令沙箱 | 447 行 / 5 文件 |
| `internal/state` | 运行态存储 | 602 行 / 3 文件 |
| `internal/kernel` | 核心抽象（无外部依赖） | 59 行 / 2 文件 |
| `internal/guard` | 编排层 | 265 行 / 2 文件 |
| `internal/injection` | 注入检测 | 168 行 / 2 文件 |
| `internal/core/audit` | 审计事件模型 | 655 行 / 5 文件 |

其余内部包：`agent`(1832)、`agentbrowser`(897)、`collab`(984)、`hostguard`(1535)、
`keyfile`(218)、`mesh`(961)、`platform`(3476)、`shell`(1610)。

> 注意：`internal/core` 目录本身不是包（没有 `.go` 文件），单独编要指到子包
> `./internal/core/audit`。`go build ./internal/core` 报 `no Go files` 属正常。

### pkg → internal 依赖白名单

`pkg/*` 是给外部用的公开包，不允许被内部实现绑死。当前唯一的跨层依赖：

| 公开包 | 允许依赖的 internal | 规模 |
|---|---|---|
| `pkg/mcp` | `platform`、`sandbox` | 733 行 / 6 文件 |
| `pkg/obsidian` | `kernel` | 230 行 / 1 文件 |
| `pkg/voicecorrection` | `kernel` | 264 行 / 1 文件 |
| `pkg/data` / `install` / `interop` / `kb` / `update` / `mcp/community` / `pqsign` | 无 | 287 / 374 / 185 / 489 / 1340 / — / 308 |

新增依赖必须同时改 `check-modules.sh` 的白名单和这张表，否则门禁 FAIL。

### 单独编 / 单独测一个模块

```bash
go build ./internal/policy          # 只编这一个包（库包不落文件，编译校验）
go build -o /tmp/policy.a ./internal/policy   # 库包单独产出归档，v5.5.83 实测 157K
go test ./internal/policy           # 只跑这个包的测试
go test -c -o /dev/null ./pkg/mcp   # 只编译测试，不执行（CI 用的就是这条）
go list -deps ./pkg/mcp | grep internal/   # 看它到底依赖了哪些内部包
```

单独编不过，说明这个包偷偷依赖了根包里的符号——那是要修的结构问题，不是加个 flag 能绕过的。


## 5. 可复现校验

`bash scripts/check-repro.sh`：把同一份源码复制到两个不同路径，各构建一次比 SHA256。

- 对照组（不带 `-trimpath`）：两个哈希**应当不同**，证明路径确实会进产物；
- 实验组（带 `-trimpath -buildvcs=false`）：两个哈希**必须相同**。

v5.5.85 实测（Go 1.27.0 / linux-amd64）：

```
对照组  8b161181ad874faf  adfaf2886dc50421  不同（符合预期）
实验组  261b98976d3ca94c  261b98976d3ca94c  相同
```

v5.5.83 实测（Go 1.25.0 / linux-amd64）：

```
对照组  a145ff0b0eebd4fa  3dd86132c74c9d37  不同（符合预期）
实验组  3fc4f8828fb439b7  3fc4f8828fb439b7  相同
```

实验组不一致 = 存在新的非确定性来源（时间戳、map 遍历顺序、生成代码），要当场查。

## 6. 常见失败与处置

| 现象 | 原因 | 处置 |
|---|---|---|
| `cgo: C compiler not found` | 直接 `go build .` 且 `CGO_ENABLED=1` | 用 `build.sh` / `build.ps1`，或显式 `CGO_ENABLED=0` |
| `go: downloading go1.27.0` 卡住 / 失败 | `go.mod` 要求 1.27，本机版本更低且离线 | 预装 Go 1.27+；或 `GOTOOLCHAIN=local` 让版本不匹配直接报错而不是联网 |
| 第一次构建 100 秒以上 | 25 个包逐个编译，缓存冷 | 正常。缓存热后 `check-modules.sh` 约 10 秒 |
| 编译被 OOM kill | 16GB 内存机器上 `-p` 并发过高 | `JOBS=4 bash scripts/build.sh` |
| `go build ./internal/core` 报 no Go files | 该目录只是分组，没有包 | 编子包 `./internal/core/audit` |
| Windows 上产物带 `.exe` 但名字不对 | 手动构建没走脚本 | 用 `build.ps1`，命名与 Release 一致 |

## 7. 门禁里的位置

- `scripts/check.sh` 第 18 项：调 `check-modules.sh`，任何包编不过即整轮 FAIL；
- CI `modules` job：push / PR 时跑模块门禁 + 可复现校验；
- Release：三平台产物统一带 `-trimpath`，与本地脚本同参。

编译稳定性不是"这次编过了"，是"下次重构完还编得过"。这三条脚本就是那条底线。
