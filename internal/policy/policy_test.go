package policy

import "testing"

func allow(Input) *Decision { return &Decision{Verdict: Allow, Code: CodeAllow} }
func deny(code, reason string) *Decision {
	return &Decision{Verdict: Deny, Code: code, Reason: reason}
}
func confirm(reason string) *Decision {
	return &Decision{Verdict: NeedConfirm, Code: CodeConfirmRequired, Reason: reason}
}

func TestDenyShortCircuits(t *testing.T) {
	called := false
	e := New(
		Stage{Name: "rbac", Fn: func(Input) *Decision { return deny(CodeRoleDenied, "角色不足") }},
		Stage{Name: "later", Fn: func(Input) *Decision { called = true; return allow(Input{}) }},
	)
	d := e.Decide(Input{Action: ActionHTTP})
	if d.Verdict != Deny || d.Layer != "rbac" || d.Code != CodeRoleDenied {
		t.Fatalf("unexpected: %#v", d)
	}
	if called {
		t.Fatal("deny 后不应继续执行后续层")
	}
	if len(d.Trail) != 1 {
		t.Fatalf("trail=%#v", d.Trail)
	}
}

func TestConfirmThenDenyStillDenies(t *testing.T) {
	e := New(
		Stage{Name: "gate", Fn: func(Input) *Decision { return confirm("需要确认") }},
		Stage{Name: "rbac", Fn: func(Input) *Decision { return deny(CodeWriteDenied, "读only") }},
	)
	d := e.Decide(Input{Action: ActionTool})
	if d.Verdict != Deny || d.Layer != "rbac" {
		t.Fatalf("deny 必须压过 confirm: %#v", d)
	}
}

func TestConfirmFinal(t *testing.T) {
	e := New(
		Stage{Name: "rbac", Fn: func(Input) *Decision { return allow(Input{}) }},
		Stage{Name: "gate", Fn: func(Input) *Decision { return confirm("高风险动作") }},
	)
	d := e.Decide(Input{Action: ActionTool, Tool: "tars_config_set"})
	if d.Verdict != NeedConfirm || d.Layer != "gate" || d.Code != CodeConfirmRequired {
		t.Fatalf("unexpected: %#v", d)
	}
	if len(d.Trail) != 2 {
		t.Fatalf("trail 应保留两层: %#v", d.Trail)
	}
}

func TestNilStageAndEmpty(t *testing.T) {
	e := New(Stage{Name: "skip", Fn: nil}, Stage{Name: "ok", Fn: allow})
	if got := e.Stages(); len(got) != 1 || got[0] != "ok" {
		t.Fatalf("stages=%v", got)
	}
	if d := e.Decide(Input{}); d.Verdict != Allow {
		t.Fatalf("unexpected: %#v", d)
	}
	var nilEngine *Engine
	if d := nilEngine.Decide(Input{}); d.Code != CodeUnknownAction {
		t.Fatalf("nil engine should report unknown: %#v", d)
	}
}
