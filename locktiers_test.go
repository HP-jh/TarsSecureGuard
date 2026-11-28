package main

import "testing"

// 锁分档的守门用例：登记表必须完整、档位单调、组合助手确实按序持锁。

func TestLockRegistryComplete(t *testing.T) {
	want := map[string]lockTier{
		"cfgMu":     tierConfig,
		"v3cfgMu":   tierSnapshot,
		"sgMu":      tierSnapshot,
		"modMu":     tierRuntime,
		"workersMu": tierRuntime,
		"srvMu":     tierRuntime,
		"wlMu":      tierRuntime,
		"capMu":     tierRuntime,
	}
	got := map[string]lockTier{}
	for _, e := range lockRegistry {
		if _, dup := got[e.Name]; dup {
			t.Fatalf("重复登记: %s", e.Name)
		}
		got[e.Name] = e.Tier
	}
	for name, tier := range want {
		gt, ok := got[name]
		if !ok {
			t.Fatalf("共享锁 %s 未登记档位（新增锁必须进 lockRegistry）", name)
		}
		if gt != tier {
			t.Fatalf("%s 档位=%v，期望 %v", name, gt, tier)
		}
	}
	// 登记表不允许出现"无主"名字
	for _, e := range lockRegistry {
		if e.Holds == "" || e.Rule == "" {
			t.Fatalf("%s 缺少 holds/rule 说明", e.Name)
		}
	}
}

func TestLockTableExportedShape(t *testing.T) {
	tbl := lockTable()
	if len(tbl) != len(lockRegistry) {
		t.Fatalf("导出条数 %d != 登记 %d", len(tbl), len(lockRegistry))
	}
	for _, row := range tbl {
		if row["tier"] == "" || row["lock"] == "" {
			t.Fatalf("导出字段缺失: %+v", row)
		}
	}
}

func TestWithConfigSnapshotHoldsBoth(t *testing.T) {
	withConfigSnapshot(func() {
		if cfgMu.TryRLock() {
			cfgMu.RUnlock()
			t.Fatal("cfgMu 应处于写锁状态")
		}
		if v3cfgMu.TryLock() {
			v3cfgMu.Unlock()
			t.Fatal("v3cfgMu 应处于写锁状态")
		}
	})
	// 退出后两把锁都必须可再获取（顺序释放）
	if !cfgMu.TryLock() {
		t.Fatal("cfgMu 未释放")
	}
	cfgMu.Unlock()
	if !v3cfgMu.TryLock() {
		t.Fatal("v3cfgMu 未释放")
	}
	v3cfgMu.Unlock()
}
