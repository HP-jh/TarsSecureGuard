package main

// tenant_snapshot_test.go —— v5.5.84：租户快照"只读"契约的回归测试。
//
// tenantsConfig() 返回结构体副本，但切片与 tenantsRT 共享底层数组。此前的
// cascadeClampTenants 直接在这个返回值上原地改配额，等于在锁外修改生效配置：
// 并发读（rate_limit / quota 每请求都读）会看到改到一半的值，race detector
// 也可能抓不到（写发生在同一个 goroutine，读在另一个）。
//
// 这条测试不依赖 -race：它检查"拿到手的旧快照在级联收紧后是否被改动"。

import "testing"

func TestCascadeClampDoesNotMutateSnapshot(t *testing.T) {
	on := true
	tenantsMu.Lock()
	saved := tenantsRT
	tenantsRT = TenantsCfg{
		GlobalTokenCapPerDay: 100,
		Tenants: []TenantCfg{
			{ID: "t1", Enabled: &on, Quota: TenantQuota{TokensPerDay: 80}},
			{ID: "t2", Enabled: &on, Quota: TenantQuota{TokensPerDay: 80}},
		},
	}
	tenantsMu.Unlock()
	defer func() {
		tenantsMu.Lock()
		tenantsRT = saved
		tenantsMu.Unlock()
	}()

	before := tenantsConfig() // 与 tenantsRT 共享底层数组
	cascadeClampTenants()

	if before.Tenants[0].Quota.TokensPerDay != 80 || before.Tenants[1].Quota.TokensPerDay != 80 {
		t.Fatalf("级联收紧改写了已发出的快照：before=%d/%d，快照必须只读",
			before.Tenants[0].Quota.TokensPerDay, before.Tenants[1].Quota.TokensPerDay)
	}

	after := tenantsConfig()
	sum := after.Tenants[0].Quota.TokensPerDay + after.Tenants[1].Quota.TokensPerDay
	if sum > after.GlobalTokenCapPerDay {
		t.Fatalf("级联收紧后总配额 %d 仍超上限 %d", sum, after.GlobalTokenCapPerDay)
	}
}
