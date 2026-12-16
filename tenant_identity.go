package main

// 身份解析与 RBAC 权限矩阵（原 tenant.go 第 1 块，纯移动）。

import (
	"net/http"
	"strings"
)

// 合法角色枚举（[RBAC_NO_INHERIT]：每个角色逐格显式授权，零继承）
var tenantRoles = map[string]bool{
	"admin": true, "user": true, "readonly": true, // v3.0.0 既有三角色按租户复用（裁定五-5）
	"team_lead": true, "auditor": true, // v3.0.4 新增
	"global_admin": true, "global_auditor": true, // 全局独立角色标识（裁定二-5）
}

// ===================== 身份解析 =====================

// Identity 请求身份（含租户上下文）
type Identity struct {
	Name    string
	Role    string
	Tenant  string   // 租户 ID；全局角色为 "*"
	Groups  []string // 所属组（组级配额/审计视图用）
	Global  bool     // global_admin / global_auditor
	IsUsers bool     // 是否来自 cfg.Users 多用户模式（false=单管理员回退）
}

const tenantDefault = "default"

// identityFromRequest 从请求解析身份（多用户优先，回退单管理员=global_admin，租户 "*"）
// v3.2.2：Bearer tsg_s_* 优先走 OAuth 会话（oauth.go）；API Key 通道原样保留。
func identityFromRequest(r *http.Request) (Identity, bool) {
	key := extractAPIKey(r)
	if key == "" {
		return Identity{}, false
	}
	// v3.2.2 OAuth 会话令牌：与 API Key 同权进入 RBAC 矩阵
	if strings.HasPrefix(key, oauthSessionTokenPrefix) {
		if id, ok := oauthSessionIdentity(key); ok {
			return id, true
		}
		return Identity{}, false
	}
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	for _, u := range cfg.Users {
		if u.Enabled && constantTimeEq(key, u.APIKey) {
			id := Identity{Name: u.Name, Role: u.Role, Groups: append([]string(nil), u.Groups...), IsUsers: true}
			switch u.Role {
			case "global_admin", "global_auditor":
				id.Global = true
				id.Tenant = "*"
			default:
				id.Tenant = u.Tenant
				if id.Tenant == "" {
					id.Tenant = tenantDefault
				}
			}
			return id, true
		}
	}
	// 回退单管理员模式：等价 global_admin（裁定五-5 备案：单机部署无租户语义）
	// 已在读锁内，必须用 locked 变体（v5.5.84：避免读锁重入）
	want := gatewayAPIKeyLocked(cfg.Security.APIKey)
	// [ZT_DEFAULT_DENY] 默认密钥通道须显式 defaultKeyAllowed=true，否则默认密钥不再鉴权
	if want != "" && want == apiKeyDefault && !(cfg.Security.DefaultKeyAllowed != nil && *cfg.Security.DefaultKeyAllowed) {
		return Identity{}, false
	}
	if want != "" && constantTimeEq(key, want) {
		return Identity{Name: "admin", Role: "global_admin", Tenant: "*", Global: true}, true
	}
	return Identity{}, false
}

func constantTimeEq(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := 0; i < len(a); i++ {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// ===================== RBAC 权限矩阵 =====================

// routeClass 路径 → 权限矩阵的端点类
func routeClass(path string) string {
	switch {
	case path == "/api/admin/audit-logs":
		return "audit"
	case path == "/api/admin/tenants/status":
		return "tenant.status"
	case strings.HasPrefix(path, "/api/admin/models/start"),
		strings.HasPrefix(path, "/api/admin/models/stop"),
		strings.HasPrefix(path, "/api/admin/model/download"),
		path == "/api/admin/config",
		path == "/api/admin/config/revert",
		strings.HasPrefix(path, "/api/admin/modules"),
		path == "/api/admin/sidecar/reload",
		path == "/api/admin/v32/pool/tune",
		path == "/api/admin/kb/backup/export",
		path == "/api/admin/v32/auto-discovery/scan",
		path == "/api/mesh/trust",
		path == "/api/mesh/discover/scan",
		path == "/api/mesh/profile",
		path == "/api/mesh/access-key",
		path == "/api/mesh/notify/send",
		path == "/api/mesh/inbox/read",
		path == "/api/mesh/tasks/dispatch",
		path == "/api/mesh/tasks/receipt",
		path == "/api/mesh/tasks/verdict",
		path == "/api/admin/v32/providers/probe":
		return "admin.write"
	// Obsidian 连接器接收任意本地路径并递归读取 .md：这是主机文件读取面，
	// 不能给普通 user/readonly/租户角色；只允许 global_admin。
	case strings.HasPrefix(path, "/api/obsidian"),
		strings.HasPrefix(path, "/api/v1/interop"):
		return "admin.write"
	case strings.HasPrefix(path, "/api/admin"):
		return "admin.read"
	case strings.HasPrefix(path, "/api/chat"), strings.HasPrefix(path, "/api/urgent"),
		strings.HasPrefix(path, "/api/agents"), strings.HasPrefix(path, "/api/feishu"),
		strings.HasPrefix(path, "/v1"):
		return "chat"
	case strings.HasPrefix(path, "/api/mesh"):
		return "admin.read"
	case strings.HasPrefix(path, "/api/agent/plan"), path == "/api/agent/loop", strings.HasPrefix(path, "/api/agent/plans"):
		return "agent.plan"
	case strings.HasPrefix(path, "/api/tools"), strings.HasPrefix(path, "/api/search"):
		return "tools"
	case strings.HasPrefix(path, "/api/ext"):
		return "ext"
	case strings.HasPrefix(path, "/mcp"):
		return "mcp"
	default:
		return "app"
	}
}

// 写方法判定（auditor 只读铁律与 readonly 写拒共用）
func isWriteMethod(m string) bool {
	return m != http.MethodGet && m != http.MethodOptions && m != http.MethodHead
}

// rbacMatrix 角色 × 端点类 allow/deny 矩阵（代码层硬编码 = 权限天花板，[RBAC_TEAM_LEAD]）
// 值：""=允许；非空=拒绝原因（记入审计）
var rbacMatrix = map[string]map[string]string{
	"global_admin":   {"app": "", "chat": "", "tools": "", "ext": "", "mcp": "", "admin.read": "", "admin.write": "", "audit": "", "tenant.status": "", "agent.plan": ""},
	"global_auditor": {"app": "", "chat": "global_auditor 仅只读审计", "tools": "global_auditor 仅只读审计", "ext": "global_auditor 仅只读审计", "mcp": "global_auditor 仅只读审计", "admin.read": "", "admin.write": "auditor 铁律：禁止任何写接口", "audit": "", "tenant.status": "", "agent.plan": "只读审计角色不驱动计划"},
	"admin":          {"app": "", "chat": "", "tools": "", "ext": "", "mcp": "", "admin.read": "", "admin.write": "admin.write 属全局安全项，须 global_admin（本租户运营项经 config.json tenants 段变更）", "audit": "", "tenant.status": "", "agent.plan": ""},
	"team_lead":      {"app": "", "chat": "", "tools": "", "ext": "team_lead 禁止调用 MCP 管理类工具 / sidecar 代理", "mcp": "team_lead 禁止调用 MCP 工具（含管理类）", "admin.read": "", "admin.write": "team_lead 无任何写权限（防自授权）", "audit": "", "tenant.status": "", "agent.plan": ""},
	"auditor":        {"app": "", "chat": "auditor 仅只读审计", "tools": "auditor 仅只读审计", "ext": "auditor 仅只读审计", "mcp": "auditor 仅只读审计", "admin.read": "", "admin.write": "auditor 铁律：禁止任何写接口", "audit": "", "tenant.status": "", "agent.plan": "只读审计角色不驱动计划"},
	"user":           {"app": "", "chat": "", "tools": "", "ext": "", "mcp": "", "admin.read": "admin 端点仅 admin/审计角色可读", "admin.write": "admin 端点仅 admin 可写", "audit": "审计日志仅 admin/team_lead/auditor 可读", "tenant.status": "租户状态仅管理角色可读", "agent.plan": ""},
	"readonly":       {"app": "", "chat": "", "tools": "", "ext": "", "mcp": "", "admin.read": "admin 端点仅 admin/审计角色可读", "admin.write": "admin 端点仅 admin 可写", "audit": "审计日志仅 admin/team_lead/auditor 可读", "tenant.status": "租户状态仅管理角色可读", "agent.plan": "readonly 禁止写操作"},
	// 机器角色（v5.0）：只允许受限 shell 与能力表，其他端点位一律写清拒绝原因。
	// agent = 产出侧（信任级 write）；verifier = 验证侧（信任级 observe，显式只读）。
	"agent":    {"app": "", "chat": "agent 角色仅限 /api/agent/* 受限接口", "tools": "agent 角色仅限 /api/agent/* 受限接口", "ext": "agent 角色仅限 /api/agent/* 受限接口", "mcp": "agent 角色仅限 /api/agent/* 受限接口", "admin.read": "agent 无管理面读取权限", "admin.write": "agent 禁止任何管理面写接口", "audit": "agent 不读审计（审计由验证者/审计角色读）", "tenant.status": "agent 无租户状态权限", "agent.plan": ""},
	"verifier": {"app": "", "chat": "verifier 仅做只读验证", "tools": "verifier 仅做只读验证", "ext": "verifier 仅做只读验证", "mcp": "verifier 仅做只读验证", "admin.read": "", "admin.write": "verifier 禁止任何写接口（含自授权）", "audit": "", "tenant.status": "verifier 无租户状态权限", "agent.plan": ""},
}

// rbacCheck 入口层权限判定（gatewayMiddleware 调用；返回 ok=false 时带拒绝原因）
func rbacCheck(id Identity, method, path string) (bool, string) {
	cls := routeClass(path)
	row, ok := rbacMatrix[id.Role]
	if !ok {
		return false, "未知角色 " + id.Role
	}
	if reason := row[cls]; reason != "" {
		return false, reason
	}
	// 写方法二次判定（auditor 铁律在 handler 入口层硬拒，[RBAC_AUDITOR_RO]）。
	// 管理面端点类（admin.read/admin.write/audit/tenant.status）：auditor/team_lead/readonly
	// 一律写拒；业务面端点类（chat/tools/ext/mcp/app）：POST 为协议常规用法，由矩阵逐格
	// 控制读写语义，不做方法级一刀切（否则 team_lead/readonly 的 chat POST 会被误杀），
	// 仅 readonly 维持 v3.0.0 全局写拒语义。
	if isWriteMethod(method) {
		switch cls {
		case "admin.read", "admin.write", "audit", "tenant.status":
			switch id.Role {
			case "global_auditor", "auditor":
				return false, "auditor 铁律：禁止任何写请求（handler 入口层拦截）"
			case "team_lead":
				return false, "team_lead 无管理面写权限（权限天花板，防自授权）"
			case "readonly":
				return false, "readonly 用户禁止写操作"
			}
		default:
			if id.Role == "readonly" {
				return false, "readonly 用户禁止写操作"
			}
		}
	}
	return true, ""
}
