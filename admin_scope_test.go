package main

// admin_scope_test.go —— v5.5.59 管理面细分：只标注不改判定的红线测试。
// 关键断言：
//   - 9 个子面全覆盖，且档位与文档一致（config/export/host = L3）；
//   - 写方法在读档子面上会被抬到 L2（tenant 读 L1、写 L2）；
//   - 细分不改变 rbacCheck 结果（126 格矩阵语义不动）。

import (
	"testing"

	"github.com/HP-jh/TarsSecureGuard/internal/policy"
)

func TestRouteSubClassMapping(t *testing.T) {
	cases := []struct {
		method, path string
		sub          string
		tier         policy.Tier
	}{
		{"GET", "/api/admin/audit-logs", "admin.audit", policy.TierObserve},
		{"GET", "/api/admin/audit/verify", "admin.audit", policy.TierObserve},
		{"GET", "/api/admin/tenants/status", "admin.tenant", policy.TierObserve},
		{"GET", "/api/admin/mesh/nodes", "admin.observe", policy.TierObserve},
		{"POST", "/api/admin/mesh/nodes", "admin.observe", policy.TierOperate},
		{"POST", "/api/admin/config", "admin.config", policy.TierAdmin},
		{"POST", "/api/admin/config/revert", "admin.config", policy.TierAdmin},
		{"POST", "/api/admin/kb/backup/export", "admin.export", policy.TierAdmin},
		{"GET", "/api/obsidian/vault", "admin.host", policy.TierAdmin},
		{"POST", "/api/v1/interop", "admin.host", policy.TierAdmin},
		{"POST", "/api/admin/models/start", "admin.models", policy.TierOperate},
		{"POST", "/api/admin/model/download", "admin.models", policy.TierOperate},
		{"POST", "/api/admin/modules", "admin.modules", policy.TierOperate},
		{"POST", "/api/admin/sidecar/reload", "admin.modules", policy.TierOperate},
		{"POST", "/api/admin/v32/auto-discovery/scan", "admin.modules", policy.TierOperate},
		{"POST", "/api/admin/v32/pool/tune", "admin.pool", policy.TierOperate},
		// 非管理面不参与细分
		{"GET", "/api/status", "", policy.TierNone},
		{"POST", "/api/chat/completions", "", policy.TierNone},
		{"POST", "/mcp", "", policy.TierNone},
	}
	for _, c := range cases {
		got := routeSubClassFor(c.method, c.path)
		if got.Sub != c.sub || got.Tier != c.tier {
			t.Errorf("%s %s → %s/%s, want %s/%s", c.method, c.path, got.Sub, got.Tier, c.sub, c.tier)
		}
	}
}

func TestAdminScopeSummaryCoversNine(t *testing.T) {
	rows := adminScopeSummary()
	if len(rows) != 9 {
		t.Fatalf("子面数 = %d, want 9", len(rows))
	}
	got := map[string]string{}
	for _, r := range rows {
		got[r["sub"].(string)] = r["tier"].(string)
	}
	for _, sub := range []string{"admin.observe", "admin.audit", "admin.tenant",
		"admin.models", "admin.modules", "admin.pool",
		"admin.export", "admin.config", "admin.host"} {
		if _, ok := got[sub]; !ok {
			t.Errorf("缺子面 %s", sub)
		}
	}
	// 三个 L3 子面必须是这三个，写死防止被悄悄降档
	for _, sub := range []string{"admin.export", "admin.config", "admin.host"} {
		if got[sub] != "L3" {
			t.Errorf("%s 档位 = %s, want L3", sub, got[sub])
		}
	}
}

// TestAdminScopeDoesNotChangeRBAC 细分是标注层，不得改变矩阵判定。
func TestAdminScopeDoesNotChangeRBAC(t *testing.T) {
	cases := []struct {
		role, method, path string
		wantAllow          bool
	}{
		{"admin", "POST", "/api/admin/config", false},
		{"global_admin", "POST", "/api/admin/config", true},
		// 现状：admin 连模型启停也写不了（admin.write 一锅全拒）。细分只标注，
		// 没有偷偷放开它——要放开得单独改矩阵，那是红线评审。
		{"admin", "POST", "/api/admin/models/start", false},
		{"team_lead", "POST", "/api/admin/models/start", false},
		{"auditor", "GET", "/api/admin/audit-logs", true},
		{"user", "GET", "/api/admin/audit-logs", false},
	}
	for _, c := range cases {
		ok, why := rbacCheck(Identity{Name: "x", Role: c.role}, c.method, c.path)
		if ok != c.wantAllow {
			t.Errorf("%s %s %s allow=%v want %v (why=%s)", c.role, c.method, c.path, ok, c.wantAllow, why)
			continue
		}
		// 子面标注必须与矩阵结论无冲突（不因细分而多拒/多放）
		sc := routeSubClassFor(c.method, c.path)
		if sc.Sub == "" {
			t.Errorf("%s 应归到管理子面", c.path)
		}
	}
}
