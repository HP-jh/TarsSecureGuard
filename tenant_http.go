package main

// 租户与组审计 HTTP handler（原 tenant.go 第 5 块，纯移动）。

import (
	"fmt"
	"net/http"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

// ===================== v3.0.4 面板 Handler =====================

// handleTenantsStatus GET /api/admin/tenants/status
// 租户状态面板（矩阵类 tenant.status）：global_admin 看全部、admin/auditor/team_lead 仅本租户、
// user/readonly 无权（矩阵层已拒）。
func handleTenantsStatus(w http.ResponseWriter, r *http.Request) {
	id, ok := identityFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	kernel.WriteJSON(w, tenantsStatusView(id))
}

// handleWhitelistStatus GET /api/admin/whitelist/status
// 零信任白名单注册表（动态 kinds 完整性状态 + 静态清单），admin.read 类。
func handleWhitelistStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := identityFromRequest(r); !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	kernel.WriteJSON(w, wlRegistryView())
}

// handleAuditGroupSummary GET /api/admin/audit/group-summary[?tenant=x&group=y]
// 按组 audit 视图（task 交付项）：team_lead 自动限定本租户本组；global_admin 可指定
// tenant 查任意租户（跨租户查询记 AUDIT_CROSS_TENANT_ACCESS）。
func handleAuditGroupSummary(w http.ResponseWriter, r *http.Request) {
	id, ok := identityFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	qTenant := r.URL.Query().Get("tenant")
	qGroup := r.URL.Query().Get("group")
	tenant, groups, cross := auditTenantScope(id, qTenant, qGroup)
	if cross {
		auditLogT("AUDIT_CROSS_TENANT_ACCESS", tenant, qGroup, id.Name,
			fmt.Sprintf("global 角色跨租户查询组审计摘要 tenant=%s group=%s", tenant, qGroup))
	}
	if qGroup != "" {
		groups = []string{qGroup}
	}
	summary := groupAuditSummary(tenant, groups)
	if summary == nil {
		// 租户不存在或未配置（单管理员回退模式 = 无租户段）
		kernel.WriteJSON(w, map[string]interface{}{"tenant": tenant, "groups": map[string]int{}, "note": "租户未配置（config.json tenants 段为空）"})
		return
	}
	kernel.WriteJSON(w, map[string]interface{}{"tenant": tenant, "groups": summary, "generatedAt": time.Now().Format(time.RFC3339)})
}
