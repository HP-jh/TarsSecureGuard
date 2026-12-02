# TSG 自动迭代循环规范

适用：2026-11-29 至 2026-12-04 18:00 的三小时一轮小版本迭代。

## 版本纪律

- 只走 5.x，任何情况下不升 6.0.0。
- 每轮只做一个边界清晰的小项，不并行大改。
- 版本号、CHANGELOG、README 徽章、版本锁定测试必须同步更新。
- 大坑不硬啃，记录为下一轮候选。

## 每轮固定流程

1. 取最新 main，读 `CHANGELOG.md`、`docs/spec/_facts.md`、`scripts/check.sh`，确认上一轮做到哪。
2. 选一个单轮能完成的小项：安全加固、性能、可观测性、文档与门禁、测试覆盖。
3. 做 1-2 个来源的轻量调研，写清结论与链接，不堆材料。
4. 实现并补测试；`bash scripts/check.sh` 必须全 PASS；spec 指标只减不增。
   门禁含 `python3 scripts/style-check.py --strict`（命名/响应/日志/注释的 ERROR 级必须为 0）。
5. 命名一律照 `docs/CODE_STANDARD.md` §2.1：Go 文件 snake_case（平台/测试后缀除外），文档 kebab 或 UPPER_SNAKE 不混用，脚本 kebab；新文件不许版本号命名。
6. 改别人写的全局状态（`cfg` 之类）必须用 `resetConfigForTest(t)` 这类快照夹具，禁止把零值留给定后跑的用例。
7. 更新 CHANGELOG 与版本号，提交一个 commit。
8. 推送并验证远端 HEAD 等于本地 HEAD；未验证不算完成。
9. 输出 6-10 行小结：版本、改动、证据、commit、远端 HEAD、下一轮候选。

## 推送通道

现行：整树 `git bundle` → 人工/本机凭据直推 `main`（`--force-with-lease`），推送前后都用 `git ls-remote` 核对 HEAD。

**已废弃**：`bundle -> .sync/url.txt -> sync-bundle 工作流`。该工作流会 `reset --hard` 到 `.sync/url.txt` 指向的旧 bundle 再 `force push`，等于"推一次新代码，被旧包覆盖一次"——v5.5.9 首推后 main 就被昨天的包（d58f48a）覆写。文件已删，勿恢复。

降级：GitHub MCP `push_files`，只传本轮改动的文本文件，提交到 `main` 后 `git ls-remote` 验证；不能承载整树，不当主力。

## 硬约束

- 零第三方 Go 依赖，`go.sum` 为空；不引 cgo。
- 不改“一平台一适配器一仓库”的拆分。
- 不迁移豆包、微信、ClassIn、爱问云、Firefox、WPS；不做 C 盘迁移。
- 系统级不可逆操作先说明影响并留回滚。
- 敏感信息不入环境变量、日志、提交。
- 测试不过、推送未验证，如实报告阻塞，不伪造完成。
