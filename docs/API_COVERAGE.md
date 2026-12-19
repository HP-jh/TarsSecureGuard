# API 覆盖表（自动生成，请勿手改）

> 由 `scripts/check-api-docs.py --write` 从 `docs/API_ROUTES.md` 与
> `docs/api-reference.md` 交叉比对生成。补文档请改 `api-reference.md`，
> 再跑一次本命令刷新本表与基线。

共 209 条路由（204 条唯一路径，重复项为多方法注册），已叙述 195 条，未叙述 **9** 条。

## 未叙述（按分组）

| 分组 | 路径 | 处理器 |
|---|---|---|
| registerAdminOpsRoutes | `/api/admin/modules/contract` | `handlePluginContract` |
| registerMarketRoutes | `/api/v1/mcp/ecosystem` | `handleMCPEcosystem` |
| registerGovernanceRoutes | `/api/admin/keypoints` | `moduleRoute("keypointOrchestration", handleKeypoints)` |
| registerGovernanceRoutes | `/api/admin/canvas` | `moduleRoute("keypointOrchestration", handleCanvas)` |
| registerGovernanceRoutes | `/api/admin/canvas/validate` | `moduleRoute("keypointOrchestration", handleCanvasValidate)` |
| registerGovernanceRoutes | `/api/admin/canvas/activate` | `moduleRoute("keypointOrchestration", handleCanvasActivate)` |
| registerGovernanceRoutes | `/api/admin/canvas/delete` | `moduleRoute("keypointOrchestration", handleCanvasDelete)` |
| registerGovernanceRoutes | `/api/admin/canvas/compile` | `moduleRoute("keypointOrchestration", handleCanvasCompile)` |
| registerGovernanceRoutes | `/api/agent/canvas/run` | `guardRoles("/api/agent/canvas/run", moduleRoute("keypointOrchestration", handleCanvasRun), "agent", "verifier", "admin", "global_admin", "team_lead", "user")` |
