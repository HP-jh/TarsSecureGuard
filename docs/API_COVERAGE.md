# API 覆盖表（自动生成，请勿手改）

> 由 `scripts/check-api-docs.py --write` 从 `docs/API_ROUTES.md` 与
> `docs/api-reference.md` 交叉比对生成。补文档请改 `api-reference.md`，
> 再跑一次本命令刷新本表与基线。

共 194 条路由（189 条唯一路径，重复项为多方法注册），已叙述 187 条，未叙述 **2** 条。

## 未叙述（按分组）

| 分组 | 路径 | 处理器 |
|---|---|---|
| registerAdminOpsRoutes | `/api/admin/modules/contract` | `handlePluginContract` |
| registerMarketRoutes | `/api/v1/mcp/ecosystem` | `handleMCPEcosystem` |
