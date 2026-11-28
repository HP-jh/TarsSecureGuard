package agent

// agent_test.go —— E4 验收：三条来源都能出计划，执行仍受闸门约束，验证独立。

import (
	"errors"
	"strings"
	"testing"
)

type fakeExec struct {
	denyOn int
	ran    []string
}

func (f *fakeExec) Preflight(s Step, user, role string) (bool, string, string) {
	if f.denyOn > 0 && s.Command == "deny.me" {
		return false, "layer4", "注入特征命中"
	}
	return true, "", ""
}

func (f *fakeExec) Execute(s Step, user, role, tok string) (string, error) {
	f.ran = append(f.ran, s.Command)
	if tok == "" {
		return "", errors.New("缺少 cap_token")
	}
	return "ok:" + s.Command, nil
}

type fakeChecks struct{ fail string }

func (f fakeChecks) Run(name string) (string, error) {
	if name == f.fail {
		return "", errors.New("检查异常")
	}
	return "detail:" + name, nil
}

type fakeAudit struct{ n int }

func (a *fakeAudit) Audit(action, user, detail string) { a.n++ }

func TestManualPlanValidate(t *testing.T) {
	_, err := (ManualPlanner{}).Plan("清一下日志", Request{ManualSteps: []Step{
		{Kind: KindShell, Command: "kb.list"},
	}})
	if err == nil || !strings.Contains(err.Error(), "意图声明") {
		t.Fatalf("shell 步骤没 intent 应被拒，得到 %v", err)
	}

	p, err := (ManualPlanner{}).Plan("看知识库", Request{ManualSteps: []Step{
		{Kind: KindShell, Command: "kb.list", Intent: "列出知识库条目"},
		{Kind: KindNote, Title: "汇总"},
	}})
	if err != nil || p.Planner != "manual" || len(p.Steps) != 2 {
		t.Fatalf("合法手工计划应通过: %v %+v", err, p)
	}
}

func TestTemplatePlanNoModel(t *testing.T) {
	p, err := (TemplatePlanner{}).Plan("", Request{Template: "health.daily"})
	if err != nil {
		t.Fatalf("模板计划不应依赖模型: %v", err)
	}
	if p.Goal == "" || len(p.Steps) != 4 {
		t.Fatalf("模板计划内容不对: %+v", p)
	}
	for _, s := range p.Steps {
		if s.Kind == KindShell {
			t.Fatalf("内置模板不应含写动作: %+v", s)
		}
	}
	if !strings.Contains(TemplateKeys(), "audit.verify") {
		t.Fatal("模板 key 列表缺失")
	}
}

func TestLLMPlannerParsesFencedJSON(t *testing.T) {
	l := LLMPlanner{Generate: func(prompt string) (string, error) {
		return "好的，计划如下：\n```json\n{\"steps\":[{\"kind\":\"check\",\"check\":\"modules.state\",\"title\":\"看模块\"}]}\n```", nil
	}}
	p, err := l.Plan("巡检模块", Request{})
	if err != nil {
		t.Fatalf("应能从围栏里解析: %v", err)
	}
	if p.Planner != "llm" || len(p.Warnings) == 0 {
		t.Fatalf("模型计划应带来源与提示: %+v", p)
	}
}

func TestLLMPlannerRejectsGarbage(t *testing.T) {
	l := LLMPlanner{Generate: func(prompt string) (string, error) { return "我不确定，随便跑个 rm -rf / 吧", nil }}
	if _, err := l.Plan("清理", Request{}); err == nil {
		t.Fatal("模型输出无 JSON 时应报错，不能猜")
	}
}

func TestRunnerDeniesAndVerifies(t *testing.T) {
	exec := &fakeExec{}
	aud := &fakeAudit{}
	r := &Runner{Exec: exec, Checks: fakeChecks{}, Audit: aud}
	p := &Plan{ID: "plan-x", Goal: "混合计划", Planner: "manual", Steps: []Step{
		{ID: "s1", Kind: KindCheck, Check: "modules.state"},
		{ID: "s2", Kind: KindShell, Command: "kb.list", Intent: "列条目"},
		{ID: "s3", Kind: KindNote, Title: "汇总"},
	}}
	rep := r.Run(p, "alice", "agent", "cap-token-1")
	if !rep.Passed {
		t.Fatalf("全成功应通过: %+v", rep)
	}
	if len(exec.ran) != 1 || aud.n < 4 {
		t.Fatalf("执行/审计次数不对: ran=%v audit=%d", exec.ran, aud.n)
	}

	// 被闸门拦下：整体不通过，且不调用 Execute
	exec2 := &fakeExec{denyOn: 1}
	r2 := &Runner{Exec: exec2, Checks: fakeChecks{}}
	p2 := &Plan{ID: "plan-y", Goal: "被拦", Planner: "manual", Steps: []Step{
		{ID: "s1", Kind: KindShell, Command: "deny.me", Intent: "试探"},
	}}
	rep2 := r2.Run(p2, "bob", "agent", "cap")
	if rep2.Passed || rep2.Denied != 1 || len(exec2.ran) != 0 {
		t.Fatalf("被拦步骤应不计通过且不执行: %+v ran=%v", rep2, exec2.ran)
	}

	// 检查器报错：不通过
	r3 := &Runner{Exec: exec2, Checks: fakeChecks{fail: "audit.chain"}}
	p3 := &Plan{ID: "plan-z", Goal: "检查失败", Planner: "template:audit.verify", Steps: []Step{
		{ID: "s1", Kind: KindCheck, Check: "audit.chain"},
	}}
	if rep3 := r3.Run(p3, "bob", "verifier", ""); rep3.Passed {
		t.Fatal("检查失败时不得判定通过")
	}
}

func TestPlanChooserFallsBack(t *testing.T) {
	if _, err := Choose("", Request{}, nil); err == nil || !strings.Contains(err.Error(), "模板") {
		t.Fatalf("无来源时应给出可操作提示，得到 %v", err)
	}
	p, err := Choose("巡检", Request{Template: "security.baseline"}, nil)
	if err != nil || p.Planner != "template:security.baseline" {
		t.Fatalf("有模板时应直接走模板: %v", err)
	}
}
