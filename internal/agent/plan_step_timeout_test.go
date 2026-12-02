package agent

// plan_step_timeout_test.go —— v5.5.26：计划剩余预算交给执行器硬切。
//
// 上一版只做到"到点不再开始新步骤"，正在跑的那一步仍靠执行器自己不设限。
// 现在 Runner 把 budget - 已用 传给实现了 BudgetExecutor 的执行器；
// 执行器回报 ErrStepTimeout 时，报告标 step_timeout，且不混进 denied。

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// budgetExec 记录拿到的预算；预算低于 minBudget 就按超时回报（模拟执行器硬切）。
type budgetExec struct {
	seen      []time.Duration
	minBudget time.Duration
}

func (f *budgetExec) Preflight(s Step, user, role string) (bool, string, string) {
	return true, "", ""
}

func (f *budgetExec) Execute(s Step, user, role, tok string) (string, error) {
	return "ok-legacy", nil
}

func (f *budgetExec) ExecuteWithin(s Step, user, role, tok string, budget time.Duration) (string, error) {
	f.seen = append(f.seen, budget)
	if f.minBudget > 0 && budget < f.minBudget {
		return "", fmt.Errorf("%w：剩余预算 %s 不足 %s", ErrStepTimeout, budget, f.minBudget)
	}
	return "ok:" + s.ID, nil
}

func TestPlanStepTimeoutMarksLayer(t *testing.T) {
	r := &Runner{
		Exec:        &budgetExec{minBudget: 40 * time.Millisecond},
		Audit:       &fakeAudit{},
		MaxDuration: 20 * time.Millisecond,
	}
	p := &Plan{ID: "p-steptimeout", Goal: "单步超时", Steps: []Step{
		{ID: "s1", Kind: KindShell, Command: "kb.list", Intent: "列出知识库"},
	}}
	rep := r.Run(p, "alice", "viewer", "tok")
	if rep.Passed {
		t.Fatalf("单步超时应判不通过，得到 %+v", rep.Items)
	}
	if rep.Denied != 0 {
		t.Fatalf("单步超时是资源预算，不该计入 denied，得到 %d", rep.Denied)
	}
	if rep.Items[0].Layer != StepTimeoutLayer {
		t.Fatalf("应标 %s，得到 %q", StepTimeoutLayer, rep.Items[0].Layer)
	}
	if !strings.Contains(rep.Items[0].Detail, "执行超时") {
		t.Fatalf("报告应说明是执行超时，得到 %q", rep.Items[0].Detail)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("计划本身合法，不应报结构错误：%v", err)
	}
}

func TestPlanPassesRemainingBudget(t *testing.T) {
	ex := &budgetExec{}
	r := &Runner{Exec: ex, Audit: &fakeAudit{}, MaxDuration: 2 * time.Second}
	p := &Plan{ID: "p-budget", Goal: "预算透传", Steps: []Step{
		{ID: "s1", Kind: KindShell, Command: "kb.list", Intent: "列出知识库"},
	}}
	rep := r.Run(p, "alice", "viewer", "tok")
	if !rep.Passed {
		t.Fatalf("预算充足应通过，得到 %+v", rep.Items)
	}
	if len(ex.seen) != 1 {
		t.Fatalf("应调用 BudgetExecutor 一次，得到 %d 次", len(ex.seen))
	}
	if ex.seen[0] <= 1900*time.Millisecond || ex.seen[0] > 2*time.Second {
		t.Fatalf("首步预算应≈2s（budget 减已用），得到 %s", ex.seen[0])
	}
	// 没实现 BudgetExecutor 的执行器必须继续可用（回落 Execute）。
	r2 := &Runner{Exec: &tokenRecExec{}, Audit: &fakeAudit{}}
	if rep2 := r2.Run(p, "alice", "viewer", "tok"); !rep2.Passed {
		t.Fatalf("旧执行器应回落 Execute 且通过，得到 %+v", rep2.Items)
	}
	if errors.Is(nil, ErrStepTimeout) {
		t.Fatal("哨兵不应与 nil 匹配")
	}
}
