package agent

// plan_timeout_test.go —— v5.5.24：计划级墙钟上限。
//
// 单步 shell 有自己的 10 秒上限，但 16 步串起来最坏 160 秒；检查器
// （整日审计链重算之类）也不受单步预算约束。没有计划级上限时，
// 一个请求可以长期占住连接与执行槽。这里钉住三条：
// 到点后剩余步骤不再执行、结果里能分清"超时"和"被拒绝"、默认上限不误伤正常计划。

import (
	"testing"
	"time"
)

// slowCheck 每次检查都耗时，用来把"计划级预算"跑超。
type slowCheck struct {
	delay time.Duration
	ran   int
}

func (s *slowCheck) Run(name string) (string, error) {
	s.ran++
	time.Sleep(s.delay)
	return "detail:" + name, nil
}

// slowExec 在记录令牌之外再加一段耗时。
type slowExec struct {
	tokenRecExec
	delay time.Duration
}

func (f *slowExec) Execute(s Step, user, role, tok string) (string, error) {
	time.Sleep(f.delay)
	return f.tokenRecExec.Execute(s, user, role, tok)
}

func TestPlanTimeoutSkipsRemaining(t *testing.T) {
	checks := &slowCheck{delay: 3 * time.Millisecond}
	r := &Runner{Checks: checks, Audit: &fakeAudit{}, MaxDuration: time.Millisecond}
	p := &Plan{ID: "p1", Goal: "三步巡检", Planner: "template:health.daily", Steps: []Step{
		{ID: "s1", Kind: KindCheck, Check: "platform.resources"},
		{ID: "s2", Kind: KindCheck, Check: "modules.state"},
		{ID: "s3", Kind: KindCheck, Check: "guards.state"},
	}}
	rep := r.Run(p, "alice", "agent", "")
	if !rep.TimedOut {
		t.Fatalf("超出预算应标记 timed_out")
	}
	if rep.Passed {
		t.Fatalf("有步骤没执行不应判通过: %+v", rep.Items)
	}
	if len(rep.Items) != 3 {
		t.Fatalf("剩余步骤也要出现在报告里，得到 %d 项", len(rep.Items))
	}
	if !rep.Items[0].OK {
		t.Fatalf("第 1 步应在预算内完成: %+v", rep.Items[0])
	}
	for _, it := range rep.Items[1:] {
		if it.OK || it.Layer != PlanTimeoutLayer {
			t.Fatalf("超时步骤应标 %s 且未执行: %+v", PlanTimeoutLayer, it)
		}
	}
	if checks.ran != 1 {
		t.Fatalf("超时后不应再调用检查器，实际调用 %d 次", checks.ran)
	}
	if rep.Denied != 0 {
		t.Fatalf("超时不是拒绝，denied 应为 0，得到 %d", rep.Denied)
	}
}

func TestPlanTimeoutDefaultKeepsNormalPlan(t *testing.T) {
	r := &Runner{Checks: fakeChecks{}, Audit: &fakeAudit{}}
	p := &Plan{ID: "p2", Goal: "两步巡检", Planner: "manual", Steps: []Step{
		{ID: "s1", Kind: KindCheck, Check: "modules.state"},
		{ID: "s2", Kind: KindNote, Title: "汇总"},
	}}
	rep := r.Run(p, "alice", "agent", "")
	if rep.TimedOut || !rep.Passed {
		t.Fatalf("默认上限不应误伤正常计划: timedout=%v passed=%v", rep.TimedOut, rep.Passed)
	}
}

func TestPlanTimeoutMarksPartialWhenShellDone(t *testing.T) {
	exec := &slowExec{tokenRecExec: tokenRecExec{}, delay: 3 * time.Millisecond}
	r := &Runner{Exec: exec, Audit: &fakeAudit{}, Tokens: map[string]string{"s1": "tok"}, MaxDuration: time.Millisecond}
	p := &Plan{ID: "p3", Goal: "先写后查", Planner: "manual", Steps: []Step{
		{ID: "s1", Kind: KindShell, Command: "kb.list", Intent: "列知识库"},
		{ID: "s2", Kind: KindCheck, Check: "audit.chain"},
	}}
	rep := r.Run(p, "alice", "agent", "tok")
	if rep.Passed {
		t.Fatalf("整体不应通过: %+v", rep.Items)
	}
	if !rep.TimedOut || !rep.Partial {
		t.Fatalf("已落地 shell 步后超时应判部分完成: partial=%v timedout=%v", rep.Partial, rep.TimedOut)
	}
	if len(rep.CompletedShell) != 1 || rep.CompletedShell[0] != "s1" {
		t.Fatalf("已完成 shell 步应被列出: %v", rep.CompletedShell)
	}
}
