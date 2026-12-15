<!-- 由 scripts/spec-facts.sh 生成；不要手工编辑。改口径请改 scripts/spec_lib.py。 -->

# TSG 仓库事实表

所有数字都从当前工作树现场采集。README、发布说明、审计报告引用本表，不再手写统计。

## 规模与结构

| 指标 | 实测值 | 口径 |
|---|---:|---|
| Go 文件（全仓，含 crownext） | 550 | `*.go`，排除 `.git` / `target` / `node_modules` |
| Go 文件（主树，不含 crownext） | 487 | 同上 |
| Go 行数（全仓） | 95,471 | 物理行 |
| Go 行数（主树） | 86,051 | 物理行 |
| Go 包（`go list ./...`） | 34 | 含 `pkg/*` 与实验线 |
| 测试函数（主树） | 1005 | `func Test*`，不含 crownext |
| 测试函数（全仓） | 1152 | 含实验线 |
| TestV / TestM 命名测试 | 195 | 版本化/里程碑测试 |
| HTTP 路由注册（主树） | 204 | `mux.HandleFunc(` |
| HTTP 路由注册（全仓） | 226 | 含实验线 |
| 审计动作码（唯一） | 176 | `auditLog("UPPER_CASE")` 去重 |
| Provider 档案 | 31 | `providers/*.json` |
| 含中文的 Go 文件 | 456 | 主树 |

## 债务计数（用于回归门禁）

| 指标 | 实测值 | 说明 |
|---|---:|---|
| `WriteJSONStatus` | 269 | 统一 JSON 出口 |
| 裸 `w.WriteHeader(` | 38 | 手工状态码 |
| `http.Error(` | 33 | 文本错误响应 |
| `fmt.Errorf(` | 389 | 错误构造 |
| 其中带 `%w` | 110 | 可 `errors.Is/As` 的包装 |
| `fmt.Print*`（生产代码） | 50 | 含 CLI 正常输出 |
| `r.Context()` | 21 | 请求上下文使用 |
| `context.Background()` | 37 | 后台任务合理，HTTP 链路需审 |
| `os.Environ()`（生产代码） | 0 | 目标为 0；子进程走 `platform.MinimalEnv` |
| `MinimalEnv` 调用 | 4 | 子进程环境统一入口 |
| 角色隐喻（锦衣卫/工部尚书） | 4 | 界面文案待迁移 |

## 超 800 行文件

- `waf.go` — 1075 行
- `tenant.go` — 1029 行
- `adapters.go` — 937 行
- `sidecar_hub.go` — 926 行

## 最大文件

| 文件 | 行数 |
|---|---:|
| `waf.go` | 1075 |
| `tenant.go` | 1029 |
| `adapters.go` | 937 |
| `sidecar_hub.go` | 926 |
| `model_lib.go` | 760 |
| `chat.go` | 756 |
| `security_360.go` | 748 |
| `persona.go` | 732 |

## 构建边界

- `go list -deps ./...` 中 crownext 相关包数：**0**
- `go list -deps .`（主二进制）中 crownext 相关包数：**0**

结论：主服务二进制不依赖 crownext；但 `go build ./...` / Android / demo 命令会编译实验线。规范表述必须写清“主二进制隔离”，不能写“整仓默认不参与构建”。

## 复现

```bash
bash scripts/spec-facts.sh          # 重新生成 docs/spec/_facts.md
bash scripts/spec-facts.sh --json   # 机器可读
python3 scripts/spec-check.py       # 规则报告
```
