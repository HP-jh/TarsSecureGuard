package main

// defense_ladder_test.go —— v5.5.80 防护五层登记表的自洽性
//
// 这组测试守的不是"功能对不对"，而是"登记表有没有撒谎"：
//   - 层不能缺、控制点不能重复、状态必须是四种合法值之一；
//   - 面板计数必须和逐条状态对得上（不能 on=3 但列表里 4 个 on）；
//   - 缺口只能来自 off + 非 info，info 级可选项不许混进"问题"里；
//   - 状态读取必须能在未初始化的干净进程里跑完（dyna/守卫都没起时不能 panic）。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDefenseLadderRegistryComplete(t *testing.T) {
	cs := defenseControls()
	if len(cs) < 30 {
		t.Fatalf("控制点太少（%d）：五层应有 30 件以上，登记表被删空了", len(cs))
	}
	layers := map[string]int{}
	seen := map[string]bool{}
	for _, c := range cs {
		if c.ID == "" || c.Name == "" || c.Does == "" || c.Switch == "" {
			t.Errorf("控制点 %q 缺少说明字段（ID/Name/Does/Switch 都必须写）", c.ID)
		}
		if seen[c.ID] {
			t.Errorf("控制点 ID 重复：%s", c.ID)
		}
		seen[c.ID] = true
		switch c.State {
		case "on", "observe", "off", "always":
		default:
			t.Errorf("%s 状态非法：%q", c.ID, c.State)
		}
		if c.State == "off" && c.Severity == "" {
			t.Errorf("%s 关了却没定级：缺口会静默消失", c.ID)
		}
		layers[c.Layer]++
	}
	for _, l := range defenseLayerDefs {
		if layers[l.ID] < 4 {
			t.Errorf("%s「%s」只有 %d 件，一层少于 4 件说明分层是摆设", l.ID, l.Name, layers[l.ID])
		}
	}
	if len(layers) != len(defenseLayerDefs) {
		t.Errorf("出现了未登记的层：%v（已登记 %d 层）", layers, len(defenseLayerDefs))
	}
}

func TestDefenseLadderCountsMatch(t *testing.T) {
	p := defenseLadderPayload()
	cs := defenseControls()

	// 逐层计数必须等于逐条统计
	lsum, onsum, obssum, offsum := 0, 0, 0, 0
	for _, raw := range p["layers"].([]map[string]interface{}) {
		list := raw["controls"].([]defenseControl)
		on, obs, off := 0, 0, 0
		for _, c := range list {
			switch c.State {
			case "on", "always":
				on++
			case "observe":
				obs++
			case "off":
				off++
			}
		}
		if raw["on"].(int) != on || raw["observe"].(int) != obs || raw["off"].(int) != off {
			t.Errorf("%v 层计数与明细不符：声明 on=%d obs=%d off=%d，实际 %d/%d/%d",
				raw["id"], raw["on"], raw["observe"], raw["off"], on, obs, off)
		}
		if raw["total"].(int) != len(list) {
			t.Errorf("%v 层 total=%d 但 controls 有 %d 条", raw["id"], raw["total"], len(list))
		}
		lsum += raw["total"].(int)
		onsum += on
		obssum += obs
		offsum += off
	}
	counts := p["counts"].(map[string]int)
	if counts["total"] != len(cs) || counts["total"] != lsum {
		t.Errorf("总数不一致：controls=%d 汇总=%d 层和=%d", len(cs), counts["total"], lsum)
	}
	if counts["on"] != onsum || counts["observe"] != obssum || counts["off"] != offsum {
		t.Errorf("分档计数不一致：%v vs on=%d obs=%d off=%d", counts, onsum, obssum, offsum)
	}
}

func TestDefenseLadderGapsOnlyFromOff(t *testing.T) {
	cs := defenseControls()
	gaps := defenseGaps(cs)
	byID := map[string]defenseControl{}
	for _, c := range cs {
		byID[c.ID] = c
	}
	allowed := map[string]bool{}
	for _, c := range cs {
		if c.State == "off" && c.Severity != "" && c.Severity != "info" {
			allowed[c.ID] = true
		}
	}
	for _, g := range gaps {
		if !allowed[g.ID] {
			t.Errorf("缺口 %s 不是 off+非 info，混进了可选项", g.ID)
		}
		if g.Say == "" || g.Fix == "" {
			t.Errorf("缺口 %s 缺现状或修复建议：面板会显示一条空话", g.ID)
		}
	}
	if len(gaps) != len(allowed) {
		t.Errorf("缺口数与可判项不符：%d vs %d", len(gaps), len(allowed))
	}
}

func TestDefenseLadderGrade(t *testing.T) {
	p := defenseLadderPayload()
	crit := p["counts"].(map[string]int)["critical"]
	warn := p["counts"].(map[string]int)["warn"]
	switch p["grade"].(string) {
	case "A":
		if crit != 0 || warn > 2 {
			t.Errorf("评 A 但 critical=%d warn=%d", crit, warn)
		}
	case "B":
		if crit != 0 {
			t.Errorf("评 B 但 critical=%d", crit)
		}
	case "C":
		if crit == 0 || crit > 2 {
			t.Errorf("评 C 但 critical=%d", crit)
		}
	case "D":
		if crit <= 2 {
			t.Errorf("评 D 但 critical=%d", crit)
		}
	default:
		t.Errorf("评级非法：%v", p["grade"])
	}
	// 最弱层必须是真实存在的一层
	weak := p["weakest"].(string)
	found := false
	for _, l := range defenseLayerDefs {
		if l.ID == weak {
			found = true
		}
	}
	if !found {
		t.Errorf("最弱层 %q 不在层清单里", weak)
	}
}

func TestDefenseLadderHandler(t *testing.T) {
	rec := httptest.NewRecorder()
	handleDefenseLadder(rec, httptest.NewRequest(http.MethodGet, "/api/admin/defense/ladder", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET 应 200，得到 %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{`"layers"`, `"gaps"`, `"grade"`, `"weakest"`} {
		if !strings.Contains(body, want) {
			t.Errorf("响应缺字段 %s：前端拿不到就画不出面板", want)
		}
	}

	rec = httptest.NewRecorder()
	handleDefenseLadder(rec, httptest.NewRequest(http.MethodPost, "/api/admin/defense/ladder", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST 应 405（这是一个只读面板），得到 %d", rec.Code)
	}
}
