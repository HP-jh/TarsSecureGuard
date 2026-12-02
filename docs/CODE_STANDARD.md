# TarsSecureGuard 代码标准

> 这份文档是本仓库唯一有效的编码约定。它不是为了好看，是为了**让任何人打开一个文件就知道该往哪儿找、该照什么写**。
>
> 每条标准都标注了「当前违规量」和「检查方式」，可以随时用 `python3 scripts/style-check.py` 复核。
> 违规量不为零不代表标准失效，代表迁移还没做完——按第 11 节的批次推进。

---

## 1. 格式

| 项 | 标准 | 现状 |
|---|---|---|
| gofmt | 全仓 `gofmt -s -l .` 必须为空输出 | 0/354 文件不合规 |
| 缩进 | tab（gofmt 默认），不许混空格 | — |
| 行宽 | 软限制 120 列；超长行优先拆参数而不是缩进对齐 | — |
| import | 三组：标准库 / 第三方（本仓库应为空）/ 本地，组间空行 | — |

执行：`gofmt -s -w . && gofmt -s -l .`（第二条必须无输出）。

## 2. 命名

### 2.1 文件

- 一律 `snake_case.go`：`tripwire_bridge.go`、`chat_route.go`、`model_lib.go`。
- **禁止**：连字符（`oauth-jwt.go`）、版本号前缀（`v322perf_test.go`）、大小写混用（`ChatRoute.go`）、多词连写（`auditv2.go`、`avcompat.go`）。
- 多词文件名必须用 `_` 分隔；测试文件统一 `<领域>_test.go`，不再用版本号命名（v5.5.27 已把 30 个 `v3xx_test.go`/`m*_test.go` 改为领域名）。
- 例外（编译约束，保留）：Go 平台后缀 `_windows.go` / `_linux.go` / `_unix.go` / `_darwin.go`，测试后缀 `_test.go`。

| 现状 | 数量 |
|---|---|
| snake_case（含平台/测试后缀） | 375/375，100% |
| 需改名 | 0 |

**文档与脚本命名**（v5.5.27 定稿）：

| 类别 | 形态 | 例 |
|---|---|---|
| 指南/参考类文档 | kebab-case | `api-reference.md`、`performance-tuning.md` |
| 规范/基线/报告类文档 | UPPER_SNAKE（日期用 `_`） | `CODE_STANDARD.md`、`AUDIT_2026_11_30.md` |
| 版本发布记录 | `vX.Y.Z-kebab.md`（历史归档） | `v3.2.0-performance.md` |
| 可执行脚本 | kebab-case | `check.sh`、`style-check.py`、`hostguard-windows.ps1` |
| 被 import 的 Python 模块 | 小写单词（import 要求合法标识符） | `spec_lib.py`（唯一例外，不新增） |

文档文件名由 `scripts/style-check.py` 的「文档文件名」项机检，混用形态（如 `SECURITY-AUDITS.md`）直接判 ERROR。

### 2.2 函数与方法

| 角色 | 前缀 | 例 |
|---|---|---|
| HTTP handler | `handle` + 大驼峰 | `handleChatCompletion` |
| 构造/初始化 | `new` / `init` | `newQuotaEngine` |
| 布尔判断 | `is` / `has` / `can` + 大驼峰 | `isAdminRoute` |
| 纯读取 | `getXxx`，不写状态 | `getLocalModelList` |
| 会写状态 | 动词开头 | `recordChatQuota` |
| 测试 | `Test<领域>_<场景>` | `TestChatRoute_EmptyBody` |

禁止：`xxxHandler` 后缀（现状 1 处，改掉）、版本号进函数名（`TestV322...` 125 处，逐步改）。

### 2.3 变量

- 缩写只保留公认的：`req`/`resp`/`ctx`/`cfg`/`db`/`w`/`r`。
- 不许 `tmp`、`data1`、`aaa`。
- 包级可变变量必须集中在本文件顶部 `var (...)` 块内，且紧跟一行注释说明谁在写它。

## 3. HTTP 响应（本仓库最乱的地方）

现状（2026-11-29）：`WriteJSONStatus` 179 处、`http.Error` 73 处、裸 `WriteHeader` 33 处；405 响应体曾有 16 种拼法。

**规则：**

1. **JSON API 一律 `writeJSONStatus(w, code, body)`**，不许 `w.WriteHeader` + 手写 JSON，不许 `json.NewEncoder` 直接吐。
2. **错误体统一为：**
   ```json
   {"error": "<机器可读的短码>", "message": "<给人看的一句话>"}
   ```
   - `error` 用稳定短码：`unauthorized`、`invalid_json`、`method_not_allowed`、`not_found`、`rate_limited`、`internal`。
   - `message` 可中文、可英文，但同一端点必须前后一致。
   - 不再新增 `{"error":"一段自由中文"}` 这种把两者混在一个字段的形态。
3. **方法校验一律 `requireMethod(w, r, http.MethodX)`**，不许手写 `if r.Method != ...`（58 处已合并，新增一律走 helper）。
4. **OpenAI 兼容端点例外**：`/v1/chat/completions`、`/v1/messages`、`/v1beta/*` 的错误体必须保持上游规范格式（`{"error":{"message":...,"type":...}}`），因为客户端 SDK 按它解析。这类端点集中在 `chat.go` / `av_compat.go`，文件头要写明「本文件响应体受上游 spec 约束」。
   这类例外在方法校验处逐行标注 `// stylecheck:allow-method <原因>`，`style-check.py` 据此跳过；没有标注的 `if r.Method != ...` 一律 ERROR。
5. `http.Error` 只允许用于**非 JSON** 端点（静态页、健康探针），且必须标注原因。

## 4. 错误处理

现状：`fmt.Errorf` 183 处、其中带 `%w` 仅 7 处。

- 跨函数返回的错误必须 `%w` 包装并说明动作：`fmt.Errorf("load quota state: %w", err)`。
- 不跨层、只在本函数消费的错误可用 `errors.New`。
- 有意忽略必须显式：`_ = f.Close()`，不许静默 `f.Close()`。
- 面向用户返回的文案与内部错误分开：内部错误进日志，对外只给短码（防信息泄露）。

## 5. 日志

现状：库/服务端 `fmt.Print*` 已清零（v5.5.27）。CLI 入口（`cmd/`、`tools/`、`main.go`、`doctor.go`、`update_cli.go`）的 stdout 就是产品界面，允许 `fmt.Print*`，由 `style-check.py` 按路径豁免。

- 应用日志统一入口 `logf(level, format, args...)`（待建，见第 11 节批次 D），落盘走现有 `fileLog` 管线。
- 禁止在请求路径上新增 `fmt.Print*`；启动横幅这类一次性输出允许，但必须集中在 `main.go` 的 `banner()` 里。
- 每条日志带级别：`DEBUG/INFO/WARN/ERROR`，WAF 命中固定 `WARN`，审计固定 `INFO`。
- 日志里**禁止**输出密钥、完整 token、用户原文（只允许脱敏后片段）。

## 6. 注释与文档语言

- 代码注释、文档、commit message：**中文**。
- 标识符、JSON 字段名、日志级别：**英文**。
- 现状：注释 4174 行，中文 3690 / 英文 484。英文那部分不强制翻译，但新写的必须中文。

### 6.1 拟人化角色名

现状：`锦衣卫` 40 处、`工部尚书` 1 处出现在注释与文档里。

定调：**注释里不再使用角色名**。它们是早期写作风格的痕迹，对新读者是噪音（"锦衣卫"到底是哪个模块？）。迁移时用真实模块名替换：`锦衣卫` → `audit.go` 审计链 / `waf.go` 规则引擎，视上下文而定。
文档（docs/）里的角色署名保留为历史，但新文档不许再用。

## 7. 并发与全局状态

- 新增包级可变状态必须：① 声明在 `var (...)` 块；② 紧跟注释写清「谁写、谁读、用什么锁」；③ 提供 `resetXxx()` 供测试隔离。
- handler 内不许直接操作全局 map，必须过封装函数。
- 每加一个 `sync.Mutex`，必须问一句：能不能用 channel 或单写者模型替代。

## 8. context

现状：`r.Context()` 仅 9 处，`context.Background()` 12 处。

- 请求链路上的出站调用（上游模型、本地 Ollama、文件 IO）必须传 `r.Context()`，并带超时。
- `context.Background()` 只允许出现在 `main` 启动阶段与后台常驻任务。
- 禁止把 `context.Context` 存进 struct 字段。

## 9. 测试

- 命名 `Test<被测对象>_<场景>`，例：`TestRequireMethod_GetOnPostOnly`。
- 每个测试必须能单独跑通（`go test -run TestXxx`），不许依赖其它测试留下的全局状态。
- 表驱动优先；超过 3 个分支的断言必须用 `t.Run` 子测试。
- 不许在测试里 `time.Sleep` 等结果——用 channel 或可注入的时钟。
- 现状：476 个 Test 函数，125 个带 `V3xx` 版本前缀，迁移时去前缀。

## 10. 分层与文件归属

当前 354 个 `.go`（全仓）；主树仍有大量同包文件，但已开始按职责拆到 `boot/server/auth/middleware` 等同包模块。标准如下：

- **新文件按领域命名，一个文件一个领域**，不接受 `utils.go`、`helpers.go`、`common.go` 这类垃圾桶文件。
- 单文件超过 800 行视为拆分红线（现状：tenant.go 960、adapters.go 930、sidecarhub.go 926；main.go 已降到 37）。
- 计划中的目录分层（v5.4 后逐步执行，不一次性大改）：
  ```
  cmd/tars/          启动、参数解析、banner
  internal/waf/      规则引擎、影子扫描、蜜罐
  internal/route/    出站路由、后端注册表
  internal/audit/    审计链、审计查询
  internal/console/  管理面板 API
  internal/platform/ 租户、配额、RBAC、i18n
  ```

## 11. 迁移批次（按收益排序，不一次性大改）

| 批次 | 内容 | 影响面 | 验收 |
|---|---|---|---|
| **A（完成）** | 全仓 `gofmt -s` | 0 文件不合规 | `gofmt -l` 空 |
| **B（完成）** | `scripts/style-check.py` + `--strict` 进 `check.sh` | 新增 1 项门禁 | 门禁 `style-check 无 ERROR 级违规` |
| C | 错误体统一为 `{error,message}`，先改非 OpenAI 端点 | ~150 处 | 端点回归测试全绿 |
| D | 建 `logf`，迁移 34 处 `fmt.Print*` | 34 处 | 无 `fmt.Print`（`main.go` banner 除外） |
| E | 测试函数去 `V3xx` 前缀 | 487 个测试函数中带版本前缀者 | `grep -c 'func TestV'` 为 0 |
| F（完成 v5.5.27） | 文件名统一（123 个 `git mv`） | 纯重命名，零逻辑改动 | 375/375 snake_case，`git mv` 历史连续 |
| G | 错误 `%w` 包装补齐 | 183 处 | 跨层返回 100% 带 `%w` |
| H | 目录分层 | 大重构 | 独立版本，单独评审 |

每批一个 commit，改完跑 `go build ./... && go vet ./... && go test . -count=1`。

## 12. 一票否决项

以下情况在 code review 里直接打回，不看其它优点：

1. 新增 `fmt.Print*` 打日志。
2. 新增手写 `if r.Method != ...` 而不是 `requireMethod`。
3. 新增 JSON 响应不走 `writeJSONStatus`。
4. 密钥/明文 token 出现在日志或响应体。
5. 新增无锁的包级可变状态。
6. 注释里出现拟人化角色名。
7. 新增文件名不是 `snake_case`，或文档名混用命名形态（UPPER-kebab、camelCase、空格）。
