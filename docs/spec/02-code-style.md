# 02 · 代码规范

## 命名

- 导出标识符用 `CamelCase`，内部用 `camelCase`，缩写统一（`HTTP`、`URL`、`ID`、`IP`）。
- 测试函数必须能看出测什么：`TestV51...` / `TestM2...` 是版本/里程碑命名，新测试优先 `Test<行为>_<条件>`。
- 角色隐喻（锦衣卫、工部尚书、六部）只允许出现在**历史注释**和**兼容字段**；新增用户可见文案、API 字段、日志一律用中性词（安全审计、策略、模块）。
- 禁止 `utils.go`、`helpers.go`、`common.go` 这类无主题文件名。

## 错误

- 用 `fmt.Errorf("...: %w", err)` 包装可判定错误；只有明确的边界错误才 `errors.New`。
- 不吞错：`_ = f()` 只允许用于“失败不影响主流程且有日志/审计”的场景，旁边必须写原因。
- HTTP 错误体统一 JSON：

```go
kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "..."})
```

  `pkg/` 下独立 HTTP 边界用本地 `writeJSONError`，不得 `http.Error(w, `{"error":...}`, 400)`。
- 面向用户的错误写人话；内部原因放 `detail`，不要把堆栈/SQL/路径直接回给客户端。

## HTTP

- 方法不匹配统一由 `kernel.RequireMethod` 处理，禁止 handler 里裸写 405。
- 响应头 `Content-Type` 必须与 body 一致；JSON 必须 `application/json; charset=utf-8`。
- 长列表默认分页；管理面列表必须支持 `limit` 且设上限。
- SSE 必须 `Flush`；流式 handler 不得被全局超时中间件提前收口。

## 日志与审计

- 库代码不直接 `fmt.Print`；CLI 用户输出例外。
- 安全事件走审计账本（`auditLog` / `Audit`），不要只写普通日志。
- 审计 detail 不存密钥原文；只存指纹、长度、来源、动作。
- 子进程 stdout 不得继承网关 stdout；MCP stdio 模式尤其禁止。

## 上下文

- HTTP 链路：`r.Context()` 一路传下去。
- 后台任务/测试/进程启动：`context.Background()` 合理，但要有超时。
- 外部调用必须带超时；长任务用 `context.WithTimeout` 或客户端超时，不靠默认无限等待。

## 文件组织

- 单文件 ≤ 800 行；超限登记在 `_facts.md`，只减不增。
- 一个文件一个主题；同包拆分优先于新建子包。
- 大文件拆分顺序：纯函数 → 类型/常量 → 子领域 handler → 子包。

## 注释

- 注释解释“为什么”，不重复代码“做什么”。
- 安全决策必须写威胁模型和失败模式（fail-open / fail-close）。
- 历史版本说明放 `CHANGELOG.md`，不要在每个文件头堆版本日志。

## 提交前

```bash
gofmt -s -w .
go vet ./...
go test -count=1 ./...
bash scripts/check.sh
```

任何一条不过，不提交。
