package guard

import (
	"context"
	"testing"
)

func TestTightenOnlyGrows(t *testing.T) {
	cases := [][3]Level{
		{Allow, Block, Block},
		{Gray, Allow, Gray},
		{Block, Allow, Block},
		{Allow, Allow, Allow},
	}
	for _, c := range cases {
		if got := Tighten(c[0], c[1]); got != c[2] {
			t.Fatalf("Tighten(%v,%v)=%v want %v", c[0], c[1], got, c[2])
		}
	}
}

func TestChainShortCircuits(t *testing.T) {
	var order []string
	ch := NewChain("t").
		AddStage(Stage{Name: "a", Eval: func(context.Context, Input) (Decision, bool) {
			order = append(order, "a")
			return Decision{Level: Block, Reason: "hard", Source: "a"}, true
		}}).
		AddStage(Stage{Name: "b", Eval: func(context.Context, Input) (Decision, bool) {
			order = append(order, "b")
			return Decision{Level: Allow}, true
		}})
	d := ch.Run(context.Background(), Input{Text: "x"}, nil)
	if d.Level != Block || d.Source != "a" {
		t.Fatalf("got %+v", d)
	}
	if len(order) != 1 {
		t.Fatalf("later stage must not run: %v", order)
	}
}

func TestChainMergesNonTerminalStrictest(t *testing.T) {
	ch := NewChain("t").
		AddStage(Stage{Name: "weak", Eval: func(context.Context, Input) (Decision, bool) {
			return Decision{Level: Allow, Reason: "ok", Source: "weak"}, false
		}}).
		AddStage(Stage{Name: "mid", Eval: func(context.Context, Input) (Decision, bool) {
			return Decision{Level: Gray, Reason: "gray", Source: "mid"}, false
		}})
	d := ch.Run(context.Background(), Input{}, nil)
	if d.Level != Gray {
		t.Fatalf("merged level = %v, want gray", d.Level)
	}
	if d.Reason != "ok" {
		t.Fatalf("first reason should be kept as primary: %q", d.Reason)
	}
}

// 短路环节的结论是权威结论：上游 gray 信号不能把下游 allow 抬成 gray。
func TestChainTerminalNotOverriddenByUpstreamSignal(t *testing.T) {
	ch := NewChain("t").
		AddStage(Stage{Name: "classify", Eval: func(context.Context, Input) (Decision, bool) {
			return Decision{Level: Gray, Source: "classify"}, false
		}}).
		AddStage(Stage{Name: "decide", Eval: func(context.Context, Input) (Decision, bool) {
			return Decision{Level: Allow, Source: "decide", Reason: "benign"}, true
		}})
	d := ch.Run(context.Background(), Input{}, nil)
	if d.Level != Allow || d.Source != "decide" {
		t.Fatalf("terminal decision must be authoritative: %+v", d)
	}
}

func TestChainTrace(t *testing.T) {
	var entries []TraceEntry
	ch := NewChain("t").
		AddStage(Stage{Name: "s1", Eval: func(context.Context, Input) (Decision, bool) {
			return Decision{Level: Gray}, false
		}}).
		AddStage(Stage{Name: "s2", Eval: func(context.Context, Input) (Decision, bool) {
			return Decision{Level: Block}, true
		}})
	ch.Run(context.Background(), Input{}, func(e TraceEntry) { entries = append(entries, e) })
	if len(entries) != 2 || entries[1].Stage != "s2" || !entries[1].Terminal {
		t.Fatalf("trace = %+v", entries)
	}
}

func TestParseLevelFailsClosed(t *testing.T) {
	if ParseLevel("nonsense") != Block {
		t.Fatal("unknown level must map to block")
	}
	if ParseLevel("allow") != Allow || ParseLevel("gray") != Gray {
		t.Fatal("known levels broken")
	}
}

func TestStageNamesSnapshot(t *testing.T) {
	ch := NewChain("t").AddStage(Stage{Name: "a"}).AddStage(Stage{Name: "b"})
	names := ch.StageNames()
	if len(names) != 2 || names[1] != "b" {
		t.Fatalf("names = %v", names)
	}
}
