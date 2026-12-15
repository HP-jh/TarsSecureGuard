package main

// 审计租户/组过滤与状态视图（原 tenant.go 第 4 块，纯移动）。

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/platform"
)

// ===================== 审计租户过滤（[MT_AUDIT_ISOLATION]） =====================

// auditTenantScope 审计查询的租户过滤规则：
//   - global_admin / global_auditor：可查全部；显式指定非本租户 → AUDIT_CROSS_TENANT_ACCESS
//   - admin / auditor：强制本租户
//   - team_lead：强制本租户 + 限定本组（group 参数强制为本组之一）
func auditTenantScope(id Identity, qTenant, qGroup string) (tenant string, groups []string, crossTenant bool) {
	switch id.Role {
	case "global_admin", "global_auditor":
		if qTenant != "" && qTenant != "*" {
			return qTenant, nil, true
		}
		return "*", nil, false
	case "team_lead":
		return id.Tenant, id.Groups, false
	default: // admin / auditor
		return id.Tenant, nil, false
	}
}

// auditLineTenant 解析审计行的 TENANT= 字段（旧行无该字段 → "system"）
func auditLineTenant(line string) string {
	if i := strings.Index(line, "TENANT="); i >= 0 {
		rest := line[i+len("TENANT="):]
		if j := strings.IndexByte(rest, ' '); j >= 0 {
			return rest[:j]
		}
		return rest
	}
	return "system"
}

// auditLineGroup 解析审计行的 GROUP= 字段
func auditLineGroup(line string) string {
	if i := strings.Index(line, "GROUP="); i >= 0 {
		rest := line[i+len("GROUP="):]
		if j := strings.IndexByte(rest, ' '); j >= 0 {
			return rest[:j]
		}
		return rest
	}
	return ""
}

// filterAuditLines 按租户/组过滤审计行（行级强制过滤；空结果不泄露其他租户存在性）
//   - tenant=="*"：全量（仅全局角色可达此分支）
//   - groups 非空：行必须命中 GROUP= 集合之一（team_lead 按组视图）
//   - includeSystem：是否包含无租户字段的系统行（旧行/系统事件，仅全局角色可见）
func filterAuditLines(lines []string, tenant string, groups []string, includeSystem bool) []string {
	gset := map[string]bool{}
	for _, g := range groups {
		gset[g] = true
	}
	var out []string
	for _, l := range lines {
		t := auditLineTenant(l)
		if t == "system" {
			if includeSystem {
				out = append(out, l)
			}
			continue
		}
		if tenant != "*" && t != tenant {
			continue // 其他租户行一律不可见
		}
		if len(gset) > 0 {
			g := auditLineGroup(l)
			if !gset[g] { // 含空组行：team_lead 组外不可见
				continue
			}
		}
		out = append(out, l)
	}
	return out
}

// ===================== 租户状态视图 =====================

func tenantsStatusView(id Identity) map[string]interface{} {
	tc := tenantsConfig()
	type tview struct {
		ID        string      `json:"id"`
		Name      string      `json:"name"`
		Enabled   bool        `json:"enabled"`
		Quota     TenantQuota `json:"quota"`
		Router    []string    `json:"routerPreferredBackends"`
		Groups    int         `json:"groups"`
		UsedToday int64       `json:"usedToday"`
	}
	var list []tview
	day := time.Now().Format("2006-01-02")
	quotaMu.Lock()
	for i := range tc.Tenants {
		t := tc.Tenants[i]
		if !id.Global && t.ID != id.Tenant {
			continue // [MT_META_ISOLATION]：不跨租户枚举
		}
		enabled := t.Enabled == nil || *t.Enabled
		list = append(list, tview{
			ID: t.ID, Name: t.Name, Enabled: enabled, Quota: t.Quota,
			Router: t.Router.PreferredBackends, Groups: len(t.Groups),
			UsedToday: quotaUsed[quotaKey{day, t.ID, "tenant"}],
		})
	}
	quotaMu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	return map[string]interface{}{
		"globalTokenCapPerDay": tc.GlobalTokenCapPerDay,
		"viewer":               map[string]string{"role": id.Role, "tenant": id.Tenant},
		"tenants":              list,
	}
}

// ===================== 组级审计视图数据 =====================

// groupAuditSummary 按组聚合当日审计计数（team_lead 的按组 audit 视图数据源）
func groupAuditSummary(tenant string, groups []string) map[string]int {
	tc := tenantsConfig()
	t := tenantByID(tc, tenant)
	if t == nil {
		return nil
	}
	summary := map[string]int{}
	dir := platform.LogFileDir()
	if dir == "" {
		return summary
	}
	path := filepath.Join(dir, fmt.Sprintf("audit-%s.log", time.Now().Format("2006-01-02")))
	data, err := os.ReadFile(path)
	if err != nil {
		return summary
	}
	gset := map[string]bool{}
	for _, g := range groups {
		gset[g] = true
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if auditLineTenant(line) != tenant {
			continue
		}
		g := auditLineGroup(line)
		if g == "" {
			continue
		}
		if len(gset) > 0 && !gset[g] {
			continue
		}
		summary[g]++
	}
	return summary
}

// auditLogT 租户感知审计（[MT_AUDIT_ISOLATION]：审计行携带 TENANT=/GROUP= 字段）
func auditLogT(action, tenant, group, user, detail string) {
	cfgMu.RLock()
	enabled := cfg.Security.AuditLogEnabled
	cfgMu.RUnlock()
	if !enabled {
		return
	}
	if tenant == "" {
		tenant = "-"
	}
	if group == "" {
		group = "-"
	}
	action = kernel.SanitizeField(action)
	user = kernel.SanitizeField(user)
	tenant = kernel.SanitizeField(tenant)
	group = kernel.SanitizeField(group)
	detail = scrubSecretValues(kernel.SanitizeField(detail))
	line := fmt.Sprintf("[%s] ACTION=%s USER=%s TENANT=%s GROUP=%s IP=%s DETAIL=%s",
		time.Now().Format("2006-01-02 15:04:05"), action, user, tenant, group, "-", detail)
	fileLog("audit", line)
	logMsg("[AUDIT] " + line)
	// v3.2.2 审计升级：同步落结构化 JSONL 哈希链条目（哈希链防篡改，见 auditv2.go）
	auditV2Write(action, tenant, group, user, "", detail, "")
	syslogWrapAudit(action, user, detail)
}
