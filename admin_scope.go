package main

// admin_scope.go —— v5.5.59：管理面细分为 9 个子面（只标注，不改判定）。
//
// 为什么只标注：tenant.go 的 rbacMatrix 是安全红线（auditor 只读、team_lead
// 防自授权、admin 不碰全局安全项）。把 admin.write 拆成可独立放行的权限，
// 等于动矩阵语义，必须单独评审。本文件先做三件事：
//   - 让审计能说清"他动的是模型，还是安全配置"（permSub 字段）；
//   - 给每个子面标一个档位（看 / 动 / 管），与 permTier 共用一套口径；
//   - 给前端策略页提供"各子面谁能做"的真实数据，不再靠猜。
//
// 判定结果与 v5.5.58 完全一致：这里不返回 allow/deny，只返回分类。

import (
	"strings"

	"github.com/HP-jh/TarsSecureGuard/internal/policy"
)

// adminScope 一个管理子面的分类结果。
type adminScope struct {
	Sub  string      // admin.observe / admin.audit / ... 空 = 不属管理面细分
	Tier policy.Tier // 该子面的后果档
}

// routeSubClass 把请求路径归到管理子面。只对 admin.read/admin.write/audit/
// tenant.status 四类有意，其它端点类返回空（不参与细分）。
func routeSubClass(path string) adminScope {
	switch {
	// ---- 读类 ----
	case path == "/api/admin/audit-logs", strings.HasPrefix(path, "/api/admin/audit/"):
		return adminScope{Sub: "admin.audit", Tier: policy.TierObserve}
	case path == "/api/admin/tenants/status":
		return adminScope{Sub: "admin.tenant", Tier: policy.TierObserve}

	// ---- 写类（原 admin.write 一锅，按后果拆开）----
	case path == "/api/admin/config", path == "/api/admin/config/revert":
		return adminScope{Sub: "admin.config", Tier: policy.TierAdmin}
	case strings.HasPrefix(path, "/api/admin/kb/backup/export"):
		return adminScope{Sub: "admin.export", Tier: policy.TierAdmin}
	case strings.HasPrefix(path, "/api/obsidian"), strings.HasPrefix(path, "/api/v1/interop"):
		return adminScope{Sub: "admin.host", Tier: policy.TierAdmin}
	case strings.HasPrefix(path, "/api/admin/model-library"),
		strings.HasPrefix(path, "/api/admin/gateway-policy"):
		return adminScope{Sub: "admin.models", Tier: policy.TierOperate}
	case strings.HasPrefix(path, "/api/admin/models/start"),
		strings.HasPrefix(path, "/api/admin/models/stop"),
		strings.HasPrefix(path, "/api/admin/model/download"),
		strings.HasPrefix(path, "/api/admin/models/open"):
		return adminScope{Sub: "admin.models", Tier: policy.TierOperate}
	case strings.HasPrefix(path, "/api/admin/modules"),
		strings.HasPrefix(path, "/api/admin/sidecar/reload"),
		strings.HasPrefix(path, "/api/admin/v32/auto-discovery"),
		strings.HasPrefix(path, "/api/admin/v32/providers/probe"):
		return adminScope{Sub: "admin.modules", Tier: policy.TierOperate}
	case strings.HasPrefix(path, "/api/admin/v32/pool"):
		return adminScope{Sub: "admin.pool", Tier: policy.TierOperate}
	case strings.HasPrefix(path, "/api/admin"):
		// 其余管理面：默认按读档给 L1，写方法由 routeSubClassFor 抬到 L2。
		// 不猜成 L3（会把正常读操作吓成拒绝），也不放成 L2（读不该要写权限）。
		return adminScope{Sub: "admin.observe", Tier: policy.TierObserve}
	}
	return adminScope{}
}

// routeSubClassFor 带请求方法的版本：同一路径读/写可能落在不同档
// （如 /api/admin/tenants 读是 L1、写是 L2）。
func routeSubClassFor(method, path string) adminScope {
	s := routeSubClass(path)
	if s.Sub == "" {
		return s
	}
	if isWriteMethod(method) && s.Tier < policy.TierOperate {
		s.Tier = policy.TierOperate
	}
	return s
}

// adminScopeSummary 9 个子面的静态说明（策略页展示用；不读取任何用户配置）。
// 顺序固定，便于前端和测试对齐。
func adminScopeSummary() []map[string]interface{} {
	rows := []struct {
		sub, label, what, tier string
	}{
		{"admin.observe", "观测", "状态、设备、安全总览、WAF 日志", "L1"},
		{"admin.audit", "审计", "审计日志与验签", "L1"},
		{"admin.tenant", "租户", "租户状态与成员", "L1/L2"},
		{"admin.models", "模型", "模型启停、下载、打开目录", "L2"},
		{"admin.modules", "模块", "模块开关、sidecar 重载、探测", "L2"},
		{"admin.pool", "资源池", "v3.2 池调优", "L2"},
		{"admin.export", "导出", "知识库全量导出（数据外带）", "L3"},
		{"admin.config", "安全配置", "config 写入与回滚", "L3"},
		{"admin.host", "主机面", "Obsidian 路径读取、interop", "L3"},
	}
	out := make([]map[string]interface{}, 0, len(rows))
	for _, r := range rows {
		out = append(out, map[string]interface{}{
			"sub": r.sub, "label": r.label, "what": r.what, "tier": r.tier,
		})
	}
	return out
}
