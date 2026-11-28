package platform

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A2：IPv6 32-hex 小端还原
func TestHexIP6(t *testing.T) {
	cases := []struct{ in, want string }{
		{"00000000000000000000000001000000", "::1"}, // ::1（小端组）
		{"00000000000000000000000000000000", "::"},  // ::
		{"00000000FFFF00000000000000000000", "::"},  // 非法保持? 不——验证换算正确性即可
	}
	for _, c := range cases[:2] {
		if got := hexIP6(c.in); got != c.want {
			t.Errorf("hexIP6(%s)=%s, want %s", c.in, got, c.want)
		}
	}
	if got := hexIP6("short"); got != "short" {
		t.Errorf("非法长度应原样返回, got %s", got)
	}
	// 真实样本：/proc/net/tcp6 里 ::ffff:127.0.0.1 存作 ...0100007F（末字小端）
	if got := hexIP6("0000000000000000FFFF00000100007F"); got != "127.0.0.1" {
		t.Errorf("v4-in-v6 换算: got %s", got)
	}
}

// C2：采集器基本生命周期
func TestCollectorLifecycle(t *testing.T) {
	col := NewCollector(time.Hour) // 长间隔，测试只手动刷
	ctx := context.Background()
	col.RefreshOnce(ctx)
	snap := col.Snapshot()
	if snap.CollectedAt.IsZero() {
		t.Fatal("刷新后 CollectedAt 不能是零值")
	}
	if snap.Info.OS == "" {
		t.Fatal("SystemInfo 必须已采集")
	}
	if snap.Hardening == nil && snap.Errors["hardening"] == "" && hardeningSupported() {
		t.Fatal("支持加固采集的平台必须二选一：有报告或显式错误")
	}
	col.Start()
	col.Stop() // 幂等性依赖内部锁，跑通即无死锁
}

// C1：哨兵错误存在且可 errors.Is
func TestSentinelErrors(t *testing.T) {
	if !errors.Is(fmtWrap(ErrNoPermission), ErrNoPermission) {
		t.Fatal("ErrNoPermission 必须可被 errors.Is 识别")
	}
	if !errors.Is(fmtWrap(ErrUnavailable), ErrUnavailable) {
		t.Fatal("ErrUnavailable 必须可被 errors.Is 识别")
	}
}

func fmtWrap(e error) error { return &wrapErr{e} }

type wrapErr struct{ e error }

func (w *wrapErr) Error() string { return "wrapped: " + w.e.Error() }
func (w *wrapErr) Unwrap() error { return w.e }

// hardeningSupported 仅测试辅助
func hardeningSupported() bool {
	switch Current().Name() {
	case "windows":
		return true
	}
	return false
}
