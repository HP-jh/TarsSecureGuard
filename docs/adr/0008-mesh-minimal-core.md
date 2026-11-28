# 0008 Mesh 先做身份与信封，不做传输

- 状态：已采纳（v5.0.0，最小内核）
- 日期：2026-11-28

## 背景

F 批次（去中心化组网）需要跨节点调度，但传输层选型（libp2p / QUIC / 自建）会长期锁死架构。
在选型之前先把**与传输无关的契约**钉死：谁在说话、说到什么程度、这条消息能不能重放。

## 决策

`internal/mesh` 只实现四件事：

1. **能力卡**：`Card{NodeID, AgentID, Level, Caps, Endpoint, PubKey, ExpiresAt, Sig}`，Ed25519 自签，
   签名覆盖除 `Sig` 外的全部字段（canonical JSON）。
2. **信封**：`Envelope{FromNode, ToNode, Level, PayloadHash, Deadline, Nonce, Sig}`，正文只传哈希，
   签名绑定来源与哈希。
3. **准入顺序**：信封字段 → 截止时间 → 发送方卡（验签/过期）→ 信封签名/正文哈希 → 目标等级 → nonce 重放。
   顺序固定，任一失败返回稳定错误码（`RejectError`）。
4. **Hub**：内存注册表 + 24h nonce 窗口；`/api/mesh/*` 四个端点默认关闭（`config.mesh.enabled=false`）。

传输与调度**不在本版范围**。`POST /api/mesh/task` 只做准入，不执行任务。

## 后果

- 代价：目前不能真的跨机派活；端点默认 404，避免半成品暴露面。
- 收益：传输层以后换任何实现，卡/信封/准入语义不变；审计与测试可以先落地。
- 回滚：`config.mesh.enabled=false` 即完全关闭；删除四个路由不触碰其他模块。
