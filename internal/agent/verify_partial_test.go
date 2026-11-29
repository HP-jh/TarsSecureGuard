package agent

import "testing"

// 部分失败的语义：不自动回滚，但必须明确"哪些已落地"。
func TestVerifyPartialFailure(t *testing.T) {
	p := &Plan{ID: "p1", Goal: "g", Steps: []Step{
		{ID: "s1", Kind: KindShell}, {ID: "s2", Kind: KindShell}, {ID: "s3", Kind: KindCheck},
	}}
	items := []Item{
		{StepID: "s1", Kind: KindShell, OK: true},
		{StepID: "s2", Kind: KindShell, OK: false, Layer: "policy"},
		{StepID: "s3", Kind: KindCheck, OK: true},
	}
	rep := Verify(p, items)
	if rep.Passed {
		t.Fatal("有失败步骤时不应通过")
	}
	if !rep.Partial || len(rep.CompletedShell) != 1 || rep.CompletedShell[0] != "s1" {
		t.Fatalf("应标记部分完成且列出 s1，实际 %+v", rep)
	}
	if rep.RollbackHint == "" {
		t.Fatal("部分完成必须给出回滚提示")
	}
}

func TestVerifyCleanFailureNotPartial(t *testing.T) {
	p := &Plan{ID: "p2", Goal: "g", Steps: []Step{{ID: "s1", Kind: KindShell}}}
	rep := Verify(p, []Item{{StepID: "s1", Kind: KindShell, OK: false}})
	if rep.Passed || rep.Partial || len(rep.CompletedShell) != 0 {
		t.Fatalf("首步就失败不应算部分完成，实际 %+v", rep)
	}
}
