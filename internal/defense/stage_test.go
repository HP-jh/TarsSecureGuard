package defense

import "testing"

// 阶段表是安全语义的一部分，这里把"表本身的自洽性"钉住：
// 层号必须存在、ID 必须唯一、每个阶段都要有可执行的失败语义。

func TestLayersComplete(t *testing.T) {
	want := []string{"L1", "L2", "L3", "L4", "L5"}
	if len(Layers) != len(want) {
		t.Fatalf("层数 = %d，应为 %d", len(Layers), len(want))
	}
	for i, id := range want {
		if Layers[i].ID != id {
			t.Errorf("第 %d 层 ID = %q，应为 %q（顺序即依赖顺序）", i, Layers[i].ID, id)
		}
		if Layers[i].Name == "" || Layers[i].Scope == "" || Layers[i].Cost == "" {
			t.Errorf("%s 缺少 Name/Scope/Cost，面板会显示空话", id)
		}
	}
}

func TestStagePlanValid(t *testing.T) {
	seen := map[string]bool{}
	gates := map[string]bool{"block": true, "observe": true, "pass": true, "shortcut": true}
	for _, s := range StagePlan {
		if seen[s.ID] {
			t.Errorf("阶段 ID 重复：%s（重复会让顺序断言失去意义）", s.ID)
		}
		seen[s.ID] = true
		if _, ok := LayerByID(s.Layer); !ok {
			t.Errorf("阶段 %s 的层号 %q 不存在于 Layers", s.ID, s.Layer)
		}
		if s.Title == "" {
			t.Errorf("阶段 %s 缺少标题", s.ID)
		}
		if !gates[s.Gate] {
			t.Errorf("阶段 %s 的失败语义 %q 非法（只允许 block/observe/pass/shortcut）", s.ID, s.Gate)
		}
	}
}

// 每个阶段必须至少有一个"真正能断"的卡口，否则这条链只是装饰。
func TestStagePlanHasBlockingGates(t *testing.T) {
	n := 0
	for _, s := range StagePlan {
		if s.Gate == "block" {
			n++
		}
	}
	if n < 8 {
		t.Fatalf("阻断型阶段只有 %d 个，防护链可能被削薄", n)
	}
}

func TestStageIDsReturnsCopy(t *testing.T) {
	ids := StageIDs()
	ids[0] = "tampered"
	if StagePlan[0].ID == "tampered" {
		t.Fatal("StageIDs 返回了底层切片，调用方可以改坏权威表")
	}
}

func TestStagesOfLayer(t *testing.T) {
	// L4（执行）刻意没有 HTTP 阶段：它的卡口在工具真正执行的那一刻
	// （gatekeeper / 能力令牌 / 语义护栏），而不是请求进来的路上。
	// 这不是漏了，是分层事实——把它硬塞进中间件链反而会让"请求通过=工具可执行"的错觉成立。
	for _, l := range Layers {
		got := StagesOfLayer(l.ID)
		if l.ID == "L4" {
			if len(got) != 0 {
				t.Errorf("L4 不应有 HTTP 阶段（它的卡口在执行器内部），实际 %d 个", len(got))
			}
			continue
		}
		if len(got) == 0 {
			t.Errorf("%s 没有任何阶段，层定义是空的", l.ID)
		}
		for _, s := range got {
			if s.Layer != l.ID {
				t.Errorf("StagesOfLayer(%s) 混入了 %s", l.ID, s.ID)
			}
		}
	}
	if len(StagesOfLayer("L9")) != 0 {
		t.Error("不存在的层不应返回阶段")
	}
}
