package agent

// step_tokens_test.go —— v5.5.23：多步 shell 计划按 step_id 分配能力令牌。
//
// 令牌绑定 用户+角色+命令+意图，一个令牌只对得上一条 shell 命令；
// 旧接口只能传一个 cap_token，第二步必然被判"不匹配"，错误信息还落在执行阶段，
// 看起来像闸门故障。这里钉住三条行为：按步路由、回落默认、缺令牌 fail-closed。

import (
	"strings"
	"testing"
)

// tokenRecExec 记录每步实际拿到的令牌。
type tokenRecExec struct {
	step, tok []string
}

func (f *tokenRecExec) Preflight(s Step, user, role string) (bool, string, string) {
	return true, "", ""
}

func (f *tokenRecExec) Execute(s Step, user, role, tok string) (string, error) {
	f.step = append(f.step, s.ID)
	f.tok = append(f.tok, tok)
	return "ok:" + tok, nil
}

func TestStepTokensRoutePerStep(t *testing.T) {
	exec := &tokenRecExec{}
	r := &Runner{
		Exec:   exec,
		Audit:  &fakeAudit{},
		Tokens: map[string]string{"s1": "tok-a", "s2": "tok-b"},
	}
	p := &Plan{ID: "p1", Goal: "两步", Planner: "manual", Steps: []Step{
		{ID: "s1", Kind: KindShell, Command: "kb.list", Intent: "列知识库"},
		{ID: "s2", Kind: KindShell, Command: "kb.search", Args: []string{"x"}, Intent: "搜一条"},
	}}
	rep := r.Run(p, "alice", "agent", "")
	if !rep.Passed {
		t.Fatalf("两步各自带令牌应通过: %+v", rep.Items)
	}
	if want := []string{"s1", "s2"}; len(exec.step) != 2 || exec.step[0] != want[0] || exec.step[1] != want[1] {
		t.Fatalf("执行顺序不对: %v", exec.step)
	}
	if exec.tok[0] != "tok-a" || exec.tok[1] != "tok-b" {
		t.Fatalf("令牌未按步路由: %v", exec.tok)
	}
}

func TestStepTokensFallbackToDefault(t *testing.T) {
	exec := &tokenRecExec{}
	r := &Runner{Exec: exec, Audit: &fakeAudit{}, Tokens: map[string]string{"s1": "tok-a"}}
	p := &Plan{ID: "p2", Goal: "回落", Planner: "manual", Steps: []Step{
		{ID: "s1", Kind: KindShell, Command: "a", Intent: "甲"},
		{ID: "s2", Kind: KindShell, Command: "b", Intent: "乙"},
	}}
	rep := r.Run(p, "alice", "agent", "default-tok")
	if !rep.Passed {
		t.Fatalf("未单列的步骤应回落到默认令牌: %+v", rep.Items)
	}
	if exec.tok[0] != "tok-a" || exec.tok[1] != "default-tok" {
		t.Fatalf("回落规则不对: %v", exec.tok)
	}
}

func TestStepTokensMissingFailsClosed(t *testing.T) {
	exec := &tokenRecExec{}
	r := &Runner{Exec: exec, Audit: &fakeAudit{}, Tokens: map[string]string{"s1": "  "}}
	p := &Plan{ID: "p3", Goal: "缺令牌", Planner: "manual", Steps: []Step{
		{ID: "s1", Kind: KindShell, Command: "help", Intent: "看看命令"},
	}}
	rep := r.Run(p, "alice", "agent", "")
	if rep.Passed {
		t.Fatalf("没有令牌的 shell 步不应执行: %+v", rep.Items)
	}
	if len(exec.step) != 0 {
		t.Fatalf("缺令牌时不应调用执行器: %v", exec.step)
	}
	if len(rep.Items) != 1 || rep.Items[0].Layer != "cap_token" {
		t.Fatalf("失败原因应落在 cap_token 层: %+v", rep.Items)
	}
	if !strings.Contains(rep.Items[0].Detail, "cap_tokens") {
		t.Fatalf("提示应指向 cap_tokens: %q", rep.Items[0].Detail)
	}
	if rep.Denied != 1 {
		t.Fatalf("缺令牌应计为一次拒绝，得到 denied=%d", rep.Denied)
	}
}
