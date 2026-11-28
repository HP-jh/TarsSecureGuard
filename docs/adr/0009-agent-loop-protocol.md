# 0009 智能体循环自带协议，不复用聊天结构

- 状态：已采纳（v5.0.0）
- 日期：2026-11-28

## 背景

网关要在"模型 → 工具 → 模型"之间循环，但主程序的 `Message` 是面向聊天的（含多模态、附件、前端字段），
直接拿来做循环状态会把 UI 契约和调度契约绑死。

## 决策

`internal/agent/loop.go` 定义独立的最小协议（`Message / ToolDef / ToolCall / ChatReply`），
主程序通过 `agentloop_http.go` 里的两个适配器对接：

- `loopChatAdapter` → `routeChatSmartRich`（保留 usage 与 `tool_calls`）；
- `loopToolAdapter` → 内置 `executeToolAs` 或 MCP `mcp:<server>:<tool>`。

循环本身负责：白名单校验、单工具超时、结果 16KB 截断（UTF-8 安全）、
`<untrusted_tool_result>` 包裹回灌、每轮 checkpoint、预算停止（默认 6 轮 / 12 调用 / 200k token / 总 120s）。

## 后果

- 工具返回值一律视为不可信文本：即使工具被投毒，注入内容也只能落在"数据"位置。
- checkpoint 落 `state/plans/<id>.json`，原子写 + sha256，plan-id 做路径校验，防目录穿越。
- 代价：协议与聊天结构之间要维护一层转换；新增多模态工具时要同步扩协议。
- 回滚：删除三个 `/api/agent/*` 路由即可，`internal/agent` 不反向依赖主包。
