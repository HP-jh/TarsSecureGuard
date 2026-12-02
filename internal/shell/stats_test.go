// stats_test.go —— v5.5.28：把"超时后仍在后台跑"变成可观测计数。
//
// v5.5.26 的取舍是明确的：进程内命令没有 context，到点只能不再等，goroutine
// 会继续跑到自己返回。但这条取舍此前没有任何计数，运维看不到"现在漏了几条"。
// 这里钉住计数语义：执行/超时各自累加，detached 在超时瞬间 +1、命令真正返回后 -1，
// inflight 全程归零，被闸门拒绝的调用不计入。
package shell

import (
	"testing"
	"time"
)

// waitStats 轮询等待计数达到期望值，超时即失败。避免在测试里 Sleep 猜时长。
func waitStats(t *testing.T, sh *Shell, cond func(Stats) bool, what string) Stats {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		st := sh.Stats()
		if cond(st) {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待 %s 超时，当前 stats=%+v", what, st)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestShellStatsCountsSuccess(t *testing.T) {
	sh := demoShell("fast.demo", func(*Shell, Caller, []string) (interface{}, error) {
		return "ok", nil
	})
	if _, err := sh.Execute(Caller{Name: "alice", Role: RoleAgent}, "fast.demo", nil, Decision{Allowed: true}); err != nil {
		t.Fatalf("快命令应成功: %v", err)
	}
	st := waitStats(t, sh, func(s Stats) bool { return s.InFlight == 0 }, "inflight 归零")
	if st.Exec != 1 || st.Timeout != 0 || st.Detached != 0 {
		t.Fatalf("成功调用计数错误: %+v", st)
	}
}

func TestShellStatsTracksDetachedOnTimeout(t *testing.T) {
	release := make(chan struct{})
	sh := demoShell("slow.demo", func(*Shell, Caller, []string) (interface{}, error) {
		<-release
		return "ok", nil
	})
	if _, err := sh.ExecuteWithin(Caller{Name: "alice", Role: RoleAgent}, "slow.demo", nil,
		Decision{Allowed: true}, 15*time.Millisecond); err == nil {
		t.Fatal("应返回超时")
	}
	// 超时瞬间：detached=1、inflight=1（命令还在后台等 release）
	st := waitStats(t, sh, func(s Stats) bool { return s.Detached == 1 }, "detached=1")
	if st.Timeout != 1 || st.InFlight != 1 || st.Exec != 1 {
		t.Fatalf("超时计数错误: %+v", st)
	}
	close(release)
	// 命令真正返回后：detached 与 inflight 都回到 0
	st = waitStats(t, sh, func(s Stats) bool { return s.Detached == 0 && s.InFlight == 0 }, "后台命令收尾")
	if st.Timeout != 1 || st.Exec != 1 {
		t.Fatalf("收尾后累计计数不应回退: %+v", st)
	}
}

func TestShellStatsIgnoresDenied(t *testing.T) {
	sh := demoShell("fast.demo", func(*Shell, Caller, []string) (interface{}, error) {
		return "ok", nil
	})
	if _, err := sh.Execute(Caller{Name: "alice", Role: RoleAgent}, "fast.demo", nil,
		Decision{Allowed: false, Reason: "测试拒绝"}); err == nil {
		t.Fatal("未放行必须被拒")
	}
	if _, err := sh.Execute(Caller{Name: "alice", Role: RoleAgent}, "no.such", nil, Decision{Allowed: true}); err == nil {
		t.Fatal("未知命令必须被拒")
	}
	if st := sh.Stats(); st.Exec != 0 || st.Timeout != 0 || st.Detached != 0 || st.InFlight != 0 {
		t.Fatalf("被拒调用不应计数: %+v", st)
	}
}
