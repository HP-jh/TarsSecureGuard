# 规范索引

六份规范 + 一份机器事实表。所有数字引用 `_facts.md`，所有门禁由 `scripts/spec-check.py` 执行。

| 文档 | 管什么 | 主要读者 |
|---|---|---|
| [01-architecture.md](01-architecture.md) | 分层、依赖方向、扩展点、构建边界 | 写代码的人 |
| [02-code-style.md](02-code-style.md) | 命名、错误、HTTP、日志、上下文、文件大小 | 提交前 |
| [03-security.md](03-security.md) | 威胁模型、密钥、子进程、MCP、披露 | 审计/安全 |
| [04-testing.md](04-testing.md) | 测试分层、命名、门禁、race/soak | 提交前/CI |
| [05-release.md](05-release.md) | 版本源、发布、产物、回滚 | 发版 |
| [06-audit.md](06-audit.md) | 审计报告格式、证据、整改闭环 | 外部审计 |

## 不可协商的五条

1. **事实只有一个源**：`scripts/spec-facts.sh` → `docs/spec/_facts.md`。README、Release、报告不得手写统计。
2. **门禁只有一条命令**：`bash scripts/check.sh`。本地与 CI 共用，`--fast` 只能本地迭代。
3. **子进程环境只走 `platform.MinimalEnv`**：生产代码 `os.Environ()` 必须为 0。
4. **HTTP 错误必须是 JSON**：根包走 `kernel.WriteJSONStatus`，`pkg/` 独立 HTTP 边界走各自的 JSON helper；禁止 `http.Error` 拼 JSON 字符串。
5. **只减不增**：`scripts/spec-baseline.txt` 里的债务计数是上限，修完一批就下调，不允许回涨。
