package main

import "testing"

// TestPublishCfgMatchesGlobal 发布后的快照必须等于当时的 cfg（关键字段）。
func TestPublishCfgMatchesGlobal(t *testing.T) {
	resetConfigForTest(t)

	cfgMu.Lock()
	cfg.SchemaVersion = 42
	cfg.Security.Mode = "strict"
	cfg.Security.APIKey = "snap-key"
	cfgMu.Unlock()

	publishCfg()

	snap := cfgSnapshot()
	if snap.SchemaVersion != 42 || snap.Security.Mode != "strict" || snap.Security.APIKey != "snap-key" {
		t.Fatalf("快照与 cfg 不一致：%+v", snap.Security)
	}
}

// TestSnapshotIndependentOfLaterWrites 发布后再改 cfg，快照不受影响。
// 这是"热路径可以无锁长期持有快照"的前提。
func TestSnapshotIndependentOfLaterWrites(t *testing.T) {
	resetConfigForTest(t)

	cfgMu.Lock()
	cfg.Security.Mode = "before"
	cfgMu.Unlock()
	publishCfg()

	held := cfgSnapshot()

	cfgMu.Lock()
	cfg.Security.Mode = "after"
	cfg.Security.APIKey = "after-key"
	cfgMu.Unlock()

	if held.Security.Mode != "before" {
		t.Fatalf("已发布的快照被后续写入污染：Mode=%q", held.Security.Mode)
	}
	// 未重新发布前，快照仍是旧值——这正是"改完必须 publishCfg"的语义，
	// 也是下一版要把运行期写入点统一改成 cfgMutate 的原因。
	if got := cfgSnapshot(); got.Security.Mode != "before" {
		t.Fatalf("未发布时快照不应变化：Mode=%q", got.Security.Mode)
	}

	publishCfg()
	if got := cfgSnapshot(); got.Security.Mode != "after" || got.Security.APIKey != "after-key" {
		t.Fatalf("发布后快照未更新：Mode=%q", got.Security.Mode)
	}
}

// TestLoadConfigPublishesSnapshot 真实加载路径（无配置文件也能跑）必须发布快照。
func TestLoadConfigPublishesSnapshot(t *testing.T) {
	resetConfigForTest(t)

	loadConfig()

	if !cfgStore.Published() {
		t.Fatal("loadConfig 结束后必须已发布快照")
	}
	snap := cfgSnapshot()
	// 无配置文件时 loadConfig 会给这些字段补默认值，快照要能看到
	if !snap.Security.AuditLogEnabled || !snap.Security.WAFEnabled {
		t.Fatalf("快照缺少 loadConfig 补齐的默认值：audit=%v waf=%v",
			snap.Security.AuditLogEnabled, snap.Security.WAFEnabled)
	}
}
