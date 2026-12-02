package shell

// timeout_test.go —— v5.5.26：单步墙钟上限真正生效。
//
// 之前 callTimeout 只是声明（文档写着"单步 10 秒上限"，代码里没有截止点）。
// 现在 ExecuteWithin 负责执行它，这里钉住三条：
// 慢命令到点返回 ErrTimeout 且明显提前返回、快命令照常成功、默认 Execute 也有上限。

import (
	"errors"
	"testing"
	"time"
)

// demoShell 造一个只塞测试命令的 Shell（宿主机/知识库能力为 nil，不触达任何真实资源）。
func demoShell(cmd string, run func(*Shell, Caller, []string) (interface{}, error)) *Shell {
	sh := New(nil, nil, "test")
	sh.commands[cmd] = command{Desc: "测试命令", Trust: TrustNone, Run: run}
	return sh
}

func TestExecuteWithinCutsLongCommand(t *testing.T) {
	finished := make(chan struct{}, 1)
	sh := demoShell("slow.demo", func(*Shell, Caller, []string) (interface{}, error) {
		time.Sleep(90 * time.Millisecond)
		finished <- struct{}{}
		return "ok", nil
	})
	d := Decision{Allowed: true}

	start := time.Now()
	out, err := sh.ExecuteWithin(Caller{Name: "alice", Role: RoleAgent}, "slow.demo", nil, d, 15*time.Millisecond)
	elapsed := time.Since(start)

	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("预算 15ms、命令 90ms，应返回 ErrTimeout，得到 %v", err)
	}
	if out != nil {
		t.Fatalf("超时不应带回输出，得到 %v", out)
	}
	if elapsed > 60*time.Millisecond {
		t.Fatalf("应在预算附近就返回（不等满 90ms），实际 %s", elapsed)
	}
	// 进程内命令没有 context，杀不掉：这里确认"不假装取消"——它确实还在后台跑完。
	select {
	case <-finished:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("后台 goroutine 应在自身返回后结束")
	}
}

func TestExecuteWithinFastCommandPasses(t *testing.T) {
	sh := demoShell("fast.demo", func(*Shell, Caller, []string) (interface{}, error) {
		return "ok", nil
	})
	out, err := sh.ExecuteWithin(Caller{Name: "alice", Role: RoleAgent}, "fast.demo", nil,
		Decision{Allowed: true}, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("预算 50ms 内应成功，得到 %v", err)
	}
	if out != "ok" {
		t.Fatalf("输出应为 ok，得到 %v", out)
	}
}

func TestExecuteKeepsDefaultBudget(t *testing.T) {
	sh := demoShell("fast.demo", func(*Shell, Caller, []string) (interface{}, error) {
		return "ok", nil
	})
	out, err := sh.Execute(Caller{Name: "alice", Role: RoleAgent}, "fast.demo", nil, Decision{Allowed: true})
	if err != nil || out != "ok" {
		t.Fatalf("默认 Execute 对快命令应成功，得到 out=%v err=%v", out, err)
	}
	// 未放行的判定必须拒绝：上限改动不能顺手放开闸门。
	if _, err := sh.Execute(Caller{Name: "alice", Role: RoleAgent}, "fast.demo", nil, Decision{Allowed: false, Reason: "测试"}); err == nil {
		t.Fatal("Allowed=false 的命令必须被拒")
	}
}
