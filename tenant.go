package main

// v3.0.4 多租户模型与 RBAC 扩展（安全评审裁定 TSG-ZT-2026-0929 第二/三/四节）。
//
// 红线落实：
//   [MT_AUDIT_ISOLATION]   审计日志按 tenant_id 行级过滤；查询必带租户；跨租户查询
//                           产生 AUDIT_CROSS_TENANT_ACCESS 事件
//   [MT_RL_ISOLATION]      限流令牌桶按 (tenant_id, endpoint, key_type) 三维隔离
//   [MT_QUOTA_HARD]        配额按租户硬隔离，超配 429；全局上限 = 各租户之和的硬上限
//   [MT_META_ISOLATION]    资源/角色绑定按租户命名空间；跨租户绑定拒绝（RBAC_TENANT_MISMATCH）
//   [MT_ADMIN_SCOPE]       admin 仅本租户；global_admin / global_auditor 独立角色标识
//   [RBAC_TEAM_LEAD]       team_lead 权限天花板由代码层矩阵硬约束，禁止自授权
//   [RBAC_AUDITOR_RO]      auditor 写请求在 handler 入口层（gatewayMiddleware）硬拒
//   [RBAC_NO_INHERIT]      角色零自动继承：矩阵逐格显式授予
//   [CFG_TEAM_SCHEMA]      team 配置 schema 校验（代码层），安全项全局优先不可覆盖
//   [CFG_RULES_ABCD]       冲突解决 A/B/C/D 规则代码层硬编码，禁止合并语义
//   [CFG_ATOMIC_SWAP]      校验通过 → 审计 → 原子替换；失败保持上一版本生效
//
// 夜间 N2 起按职责拆分，行为不变：
//   tenant_identity.go   身份解析、路由分类、RBAC 矩阵
//   tenant_config.go     配置校验、运行态替换、级联收紧、路由偏好
//   tenant_quota.go      三层配额检查/记账/落盘
//   tenant_audit_view.go 审计租户/组过滤、租户状态与组审计视图
//   tenant_http.go       租户状态、白名单状态、组审计摘要 handler
