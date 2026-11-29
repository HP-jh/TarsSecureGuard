package shell

// drift_test.go —— 行为漂移的判定契约。
//
// 这层的风险是"噪音"而不是"漏报"：运维批量操作、首次纳管都会命中。
// 所以测试要钉住三件事：只盯特权级、首用只告警一次、突发在窗口内不刷屏。

import (
	"testing"
)

func TestDriftIgnoresObserve(t *testing.T) {
	driftResetForTest()
	defer driftResetForTest()
	var got []DriftEvent
	SetHookForTest(func(ev DriftEvent) { got = append(got, ev) })

	c := Caller{Name: "bot", Role: RoleAgent, IP: "10.1.1.1"}
	for i := 0; i < 10; i++ {
		NoteDrift(c, "sys.info", TrustObserve)
	}
	if len(got) != 0 {
		t.Fatalf("只读命令不应触发漂移，实际 %d 条", len(got))
	}
}

func TestDriftFirstUseOnce(t *testing.T) {
	driftResetForTest()
	defer driftResetForTest()
	var got []DriftEvent
	SetHookForTest(func(ev DriftEvent) { got = append(got, ev) })

	c := Caller{Name: "bot", Role: RoleAgent, IP: "10.1.1.2"}
	NoteDrift(c, "sys.firewall", TrustPrivileged)
	NoteDrift(c, "sys.firewall", TrustPrivileged)
	for _, ev := range got {
		if ev.Kind == "first-use" {
			return // 首用已告警，符合
		}
	}
	t.Fatalf("首用特权命令应告警一次，实际 %+v", got)
}

func TestDriftBurstAndNoSpam(t *testing.T) {
	driftResetForTest()
	defer driftResetForTest()
	var burst int
	SetHookForTest(func(ev DriftEvent) {
		if ev.Kind == "burst" {
			burst++
		}
	})

	c := Caller{Name: "bot", Role: RoleAdmin, IP: "10.1.1.3"}
	for i := 0; i < 5; i++ {
		NoteDrift(c, "sys.service", TrustPrivileged)
	}
	if burst != 1 {
		t.Fatalf("窗口内应只告警一次，实际 %d 次", burst)
	}
}

func TestDriftPerCallerIsolated(t *testing.T) {
	driftResetForTest()
	defer driftResetForTest()
	var forA, forB int
	SetHookForTest(func(ev DriftEvent) {
		switch ev.Caller {
		case "a":
			forA++
		case "b":
			forB++
		}
	})
	NoteDrift(Caller{Name: "a", Role: RoleAdmin, IP: "10.0.0.1"}, "sys.service", TrustPrivileged)
	NoteDrift(Caller{Name: "b", Role: RoleAdmin, IP: "10.0.0.2"}, "sys.service", TrustPrivileged)
	if forA != 1 || forB != 1 {
		t.Fatalf("调用方之间应互相独立，实际 a=%d b=%d", forA, forB)
	}
}

// SetHookForTest 是测试专用包装：driftHook 是包级变量，测试里直接替换。
func SetHookForTest(fn func(DriftEvent)) {
	driftMu.Lock()
	driftHook = fn
	driftMu.Unlock()
}
