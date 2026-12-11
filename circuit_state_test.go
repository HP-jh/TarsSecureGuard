package main

// 熔断器状态机测试（v5.5.77）。
//
// 熔断器此前覆盖 35.2%。它不影响安全判定，但影响"出站是否可用"：
// 三态迁移写错会导致两种坏局——该熔断时不熔断（把故障 provider 打死），
// 或者该放行时永久 open（用户以为网关坏了）。这里把三态和边界都钉住。

import (
	"testing"
	"time"
)

// setCircuitCfgLocked 在已持锁时改熔断参数（匿名结构体不能整体替换）。
func setCircuitCfgLocked(th, open, probe int) {
	cfg.V32Config.Circuit.FailureThreshold = th
	cfg.V32Config.Circuit.OpenSeconds = open
	cfg.V32Config.Circuit.ProbeIntervalSec = probe
}

// setCircuitCfg 加锁改熔断参数，供测试直接调档。
func setCircuitCfg(th, open, probe int) {
	cfgMu.Lock()
	setCircuitCfgLocked(th, open, probe)
	cfgMu.Unlock()
}

func resetCircuit(t *testing.T) {
	t.Helper()
	cbMu.Lock()
	cbTable = map[string]*breaker{}
	cbMu.Unlock()
	cfgMu.Lock()
	oldTh, oldOpen, oldProbe := cfg.V32Config.Circuit.FailureThreshold, cfg.V32Config.Circuit.OpenSeconds, cfg.V32Config.Circuit.ProbeIntervalSec
	setCircuitCfgLocked(3, 30, 60)
	cfgMu.Unlock()
	t.Cleanup(func() {
		cfgMu.Lock()
		setCircuitCfgLocked(oldTh, oldOpen, oldProbe)
		cfgMu.Unlock()
		cbMu.Lock()
		cbTable = map[string]*breaker{}
		cbMu.Unlock()
	})
}

// backdate 把 openedAt 往前拨，绕过真实冷却等待（避免测试睡 30 秒）。
func backdate(id string, d time.Duration) {
	cbMu.Lock()
	if b, ok := cbTable[id]; ok {
		b.openedAt = b.openedAt.Add(-d)
	}
	cbMu.Unlock()
}

func TestCircuitUnknownProviderAllowed(t *testing.T) {
	resetCircuit(t)
	if !cbAllow("never-seen") {
		t.Fatal("没见过的 provider 应放行（默认 closed）")
	}
}

func TestCircuitOpensAfterThreshold(t *testing.T) {
	resetCircuit(t)
	const id = "p1"
	for i := 0; i < 2; i++ {
		cbRecord(id, false)
		if !cbAllow(id) {
			t.Fatalf("失败 %d 次就熔断（阈值 3）", i+1)
		}
	}
	cbRecord(id, false) // 第 3 次
	if cbAllow(id) {
		t.Fatal("连续 3 次失败后仍放行（熔断未生效）")
	}
	if got := cbStates()[id]; got != "open" {
		t.Fatalf("状态快照 = %q，应为 open", got)
	}
}

// 成功要能把 closed 态下的失败计数清零，否则"偶发失败"会累积成熔断。
func TestCircuitSuccessResetsFailures(t *testing.T) {
	resetCircuit(t)
	const id = "p2"
	cbRecord(id, false)
	cbRecord(id, false)
	cbRecord(id, true)
	cbRecord(id, false)
	cbRecord(id, false)
	if !cbAllow(id) {
		t.Fatal("成功一次后失败计数未清零（2+2 次不该达到阈值 3）")
	}
}

// open → 冷却期满 → half-open 只放一个探测，其余继续拒绝。
func TestCircuitHalfOpenReleasesOneProbe(t *testing.T) {
	resetCircuit(t)
	const id = "p3"
	for i := 0; i < 3; i++ {
		cbRecord(id, false)
	}
	if cbAllow(id) {
		t.Fatal("刚熔断就放行")
	}
	backdate(id, 31*time.Second)
	if !cbAllow(id) {
		t.Fatal("冷却期满应放一个探测请求")
	}
	if cbAllow(id) {
		t.Fatal("half-open 态放行了第二个请求（探测必须独占）")
	}
	if got := cbStates()[id]; got != "half-open" {
		t.Fatalf("状态快照 = %q，应为 half-open", got)
	}
}

// half-open 探测成功 → 复位 closed。
func TestCircuitHalfOpenSuccessCloses(t *testing.T) {
	resetCircuit(t)
	const id = "p4"
	for i := 0; i < 3; i++ {
		cbRecord(id, false)
	}
	backdate(id, 31*time.Second)
	cbAllow(id) // 放行探测
	cbRecord(id, true)
	if !cbAllow(id) {
		t.Fatal("探测成功后应恢复放行")
	}
	if got := cbStates()[id]; got != "closed" {
		t.Fatalf("状态快照 = %q，应为 closed", got)
	}
}

// half-open 探测失败 → 重新 open 并重新计时（不能立刻再放）。
func TestCircuitHalfOpenFailureReopens(t *testing.T) {
	resetCircuit(t)
	const id = "p5"
	for i := 0; i < 3; i++ {
		cbRecord(id, false)
	}
	backdate(id, 31*time.Second)
	cbAllow(id)
	cbRecord(id, false)
	if cbAllow(id) {
		t.Fatal("探测失败后仍放行（应立即回到 open）")
	}
	if got := cbStates()[id]; got != "open" {
		t.Fatalf("状态快照 = %q，应为 open", got)
	}
	// 重复记录不应把刚重置的计时再往前推，避免"永远半开"
	cbRecord(id, false)
	if cbAllow(id) {
		t.Fatal("open 态重复失败记录后放行")
	}
}

// open 态下的重复失败不应该叠计数，也不应该刷新 openedAt（否则永远等不到探测）。
func TestCircuitOpenKeepsCooldownClock(t *testing.T) {
	resetCircuit(t)
	const id = "p6"
	for i := 0; i < 3; i++ {
		cbRecord(id, false)
	}
	cbMu.Lock()
	first := cbTable[id].openedAt
	cbMu.Unlock()
	cbRecord(id, false)
	cbMu.Lock()
	second := cbTable[id].openedAt
	cbMu.Unlock()
	if !first.Equal(second) {
		t.Fatal("open 态重复失败刷新了冷却起点（熔断永远不会结束）")
	}
}

// 配置覆盖必须生效：阈值 1 时首次失败即熔断。
func TestCircuitConfigThresholdHonored(t *testing.T) {
	resetCircuit(t)
	setCircuitCfg(1, 5, 10)
	if th, open, probe := v32CircuitDefaults(); th != 1 || open != 5 || probe != 10 {
		t.Fatalf("配置未生效：%d/%d/%d", th, open, probe)
	}
	cbRecord("p7", false)
	if cbAllow("p7") {
		t.Fatal("阈值 1 时首次失败就该熔断")
	}
}

// 0 值回落默认，而不是"阈值为 0 立刻熔断"。
func TestCircuitZeroConfigFallsBackToDefaults(t *testing.T) {
	resetCircuit(t)
	setCircuitCfg(0, 0, 0)
	th, open, probe := v32CircuitDefaults()
	if th != 5 || open != 30 || probe != 60 {
		t.Fatalf("0 值未回落默认：%d/%d/%d（期望 5/30/60）", th, open, probe)
	}
}
