package main

// modellib_test.go —— v5.5.19：模型库与"职业×模型→编排"的行为契约。
//
// 三件事必须一直成立：
//  1. 模型库的条目自洽：ID 唯一、能力非空、上下文有意义、tier 合法；
//  2. 组合里的每个模型都真的在库里（不做"推荐了库里没有的模型"这种假推荐）；
//  3. 推荐与编排要随职业变化——学生便宜、开发者深编排，而不是所有职业一个样。

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// 模型库自洽：注册表 30+ provider 展开后每条卡都要站得住。
func TestCatalogSelfConsistent(t *testing.T) {
	cards := modelCatalog()
	if len(cards) < 30 {
		t.Fatalf("模型库条目过少：%d", len(cards))
	}
	seen := map[string]bool{}
	for _, c := range cards {
		if c.ID == "" || seen[c.ID] {
			t.Fatalf("模型卡 ID 为空或重复：%q", c.ID)
		}
		seen[c.ID] = true
		if len(c.Caps) == 0 {
			t.Errorf("%s 没有任何能力标签", c.ID)
		}
		if len(c.Strengths) == 0 {
			t.Errorf("%s 没有侧重点（未收录也不该为空）", c.ID)
		}
		if c.ContextLen < 4096 {
			t.Errorf("%s 上下文长度异常：%d", c.ID, c.ContextLen)
		}
		if c.Tier != "local" && c.Tier != "cloud" {
			t.Errorf("%s tier 非法：%q", c.ID, c.Tier)
		}
	}
	for _, want := range []string{"deepseek/deepseek-chat", "openai/gpt-4o", "local/qwen2.5-7b"} {
		if !seen[want] {
			t.Errorf("模型库缺少核心模型 %s", want)
		}
	}
}

// 侧重表与上下文长度要真的覆盖到注册表里的模型，而不是永远走启发式。
func TestCatalogTraitsApplied(t *testing.T) {
	if got := catalogContextLen("openai", "gpt-4o"); got != 128000 {
		t.Errorf("gpt-4o 上下文 = %d，期望 128000（侧重表命中）", got)
	}
	if got := catalogContextLen("deepseek", "deepseek-reasoner"); got != 131072 {
		t.Errorf("deepseek-reasoner 上下文 = %d，期望 131072", got)
	}
	// 未收录模型回退启发式，但不能返回 0
	if got := catalogContextLen("openai", "some-unknown-8k-model"); got != 8192 {
		t.Errorf("未收录模型应回退启发式，实际 %d", got)
	}
	for _, c := range modelCatalog() {
		if c.ID == "local/qwen2.5-coder-3b" && !containsStr(c.Strengths, strCode) {
			t.Errorf("本地 coder 模型应带 code 侧重：%v", c.Strengths)
		}
	}
}

// 组合的引用完整性：不能推荐库里不存在的模型。
func TestCombosReferentialIntegrity(t *testing.T) {
	catalog := map[string]bool{}
	for _, c := range modelCatalog() {
		catalog[c.ID] = true
	}
	if len(builtInCombos) < 8 {
		t.Fatalf("内置组合过少：%d", len(builtInCombos))
	}
	for _, c := range builtInCombos {
		for _, id := range []string{c.Primary, c.Reviewer, c.Fallback} {
			if id == "" {
				continue
			}
			if !catalog[id] {
				t.Errorf("组合 %s 引用了库里没有的模型 %s", c.ID, id)
			}
		}
		if c.Primary == c.Fallback {
			t.Errorf("组合 %s 的主力与兜底是同一个模型 %s（兜底失去意义）", c.ID, c.Primary)
		}
		if strings.TrimSpace(c.Why) == "" || len(c.UseWhen) == 0 {
			t.Errorf("组合 %s 缺少理由或适用场景", c.ID)
		}
		switch c.CostLevel {
		case "low", "mid", "high":
		default:
			t.Errorf("组合 %s 成本档非法：%q", c.ID, c.CostLevel)
		}
		if len(comboAt(c.Persona)) == 0 {
			t.Errorf("组合 %s 的职业 %s 查不到组合", c.ID, c.Persona)
		}
	}
	// 每个内置职业至少一个组合
	for _, p := range builtInPersonas {
		if len(comboAt(p.ID)) == 0 {
			t.Errorf("职业 %s 没有内置组合", p.ID)
		}
	}
}

// 推荐随职业变化：学生偏向便宜/本地，开发者偏代码且编排更深。
func TestRecommendDiffersByPersona(t *testing.T) {
	stud := recommendModels("student", "", 6)
	if stud.Profile.PlanDepth != "quick" || stud.Profile.CostBias < 2 {
		t.Errorf("学生档应 quick + 优先便宜，实际 %+v", stud.Profile)
	}
	if len(stud.Combos) < 2 {
		t.Errorf("学生应有多个组合，实际 %d", len(stud.Combos))
	}
	sawLocalOrCheap := false
	for _, r := range stud.Recommended {
		if r.Tier == "local" || containsStr(r.Strengths, strCheap) {
			sawLocalOrCheap = true
		}
	}
	if !sawLocalOrCheap {
		t.Errorf("学生推荐里应出现本地或便宜模型：%v", idsOf(stud.Recommended))
	}

	dev := recommendModels("developer", "code", 5)
	if dev.Profile.PlanDepth != "deep" || dev.Profile.Verifier != "strict" || dev.Profile.MaxSteps != 16 {
		t.Errorf("开发者档应 deep/strict/16，实际 %+v", dev.Profile)
	}
	if len(dev.Recommended) == 0 || !containsStr(dev.Recommended[0].Strengths, strCode) {
		t.Errorf("开发者推荐第一名应带 code 侧重，实际 %v", idsOf(dev.Recommended))
	}
	if dev.Recommended[0].Score <= 0 {
		t.Errorf("推荐分数不应全为 0：%+v", dev.Recommended[0])
	}

	writer := recommendModels("writer", "writing", 5)
	if !containsStr(writer.Recommended[0].Strengths, strWriting) {
		t.Errorf("文字创作者推荐第一名应带 writing 侧重，实际 %v", idsOf(writer.Recommended))
	}
}

// 未知职业不能报错，也不能悄悄改成别的职业名——回退 general 档。
func TestOrchestrationFallback(t *testing.T) {
	got := orchestrationForPersona("no-such-persona")
	if got.Persona != "general" {
		t.Fatalf("未知职业应回退 general，实际 %q", got.Persona)
	}
	if got := orchestrationForPersona("DEVELOPER"); got.Persona != "developer" {
		t.Errorf("职业 ID 大小写应宽容，实际 %q", got.Persona)
	}
	order := []string{"student", "general", "developer"}
	prev := 0
	for _, id := range order {
		if n := orchestrationForPersona(id).MaxSteps; n < prev {
			t.Errorf("步数上限应随档位单调上升：%s=%d 小于上一档 %d", id, n, prev)
		} else {
			prev = n
		}
	}
	for id, p := range personaProfiles {
		switch p.Verifier {
		case "standard", "strict":
		default:
			t.Errorf("职业 %s 验证强度非法：%q", id, p.Verifier)
		}
		if p.ModelHops < 0 || p.ToolBudget <= 0 {
			t.Errorf("职业 %s 编排参数非法：%+v", id, p)
		}
	}
}

// routeArgOf：本地卡要脱掉 local/ 前缀，云端卡原样交给路由。
func TestRouteArgOf(t *testing.T) {
	if got := routeArgOf("local/qwen2.5-7b"); got != "qwen2.5-7b" {
		t.Errorf("本地模型参数 = %q", got)
	}
	if got := routeArgOf("deepseek/deepseek-chat"); got != "deepseek/deepseek-chat" {
		t.Errorf("云端模型参数 = %q", got)
	}
}

// 两个新接口要能真的被前端拿到：catalog 带职业视角，recommend 带组合与编排档。
func TestCatalogEndpoint(t *testing.T) {
	rr := httptest.NewRecorder()
	handleV38ModelCatalog(rr, httptest.NewRequest("GET", "/api/admin/v38/model-catalog?persona=developer&limit=5", nil))
	if rr.Code != 200 {
		t.Fatalf("status = %d body=%s", rr.Code, rr.Body.String())
	}
	var body struct {
		OK      bool                   `json:"ok"`
		Persona string                 `json:"persona"`
		Catalog []json.RawMessage      `json:"catalog"`
		Summary map[string]interface{} `json:"summary"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("JSON 无效：%v", err)
	}
	if !body.OK || body.Persona != "developer" {
		t.Fatalf("响应职业不对：%+v", body)
	}
	if len(body.Catalog) != 5 {
		t.Fatalf("limit=5 但返回 %d 条", len(body.Catalog))
	}
	if body.Summary["profile"] == nil {
		t.Fatalf("summary 缺 profile：%v", body.Summary)
	}
}

func TestRecommendEndpoint(t *testing.T) {
	rr := httptest.NewRecorder()
	handleV38ModelRecommend(rr, httptest.NewRequest("GET", "/api/admin/v38/model-recommend?persona=student&limit=3", nil))
	if rr.Code != 200 {
		t.Fatalf("status = %d body=%s", rr.Code, rr.Body.String())
	}
	var body struct {
		OK        bool `json:"ok"`
		Recommend struct {
			Persona     string                   `json:"persona"`
			Recommended []map[string]interface{} `json:"recommended"`
			Combos      []map[string]interface{} `json:"combos"`
			Profile     map[string]interface{}   `json:"profile"`
		} `json:"recommend"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("JSON 无效：%v", err)
	}
	if !body.OK || body.Recommend.Persona != "student" {
		t.Fatalf("响应内容不对：%s", rr.Body.String())
	}
	if len(body.Recommend.Recommended) != 3 {
		t.Errorf("limit=3 但返回 %d 条", len(body.Recommend.Recommended))
	}
	if len(body.Recommend.Combos) == 0 || body.Recommend.Profile["costBias"] == nil {
		t.Errorf("推荐响应缺组合或编排档：%s", rr.Body.String())
	}
}

// 计划接口必须带上编排档：这是"职业调用网关编排"的可见落点。
func TestPlanResponseCarriesOrchestration(t *testing.T) {
	key := gatewayAPIKey()
	if key == "" {
		t.Skip("测试配置里没有网关 key")
	}
	req := httptest.NewRequest("POST", "/api/agent/plan", strings.NewReader(`{"goal":"看一眼磁盘","template":"health.daily"}`))
	req.Header.Set("X-API-Key", key)
	rr := httptest.NewRecorder()
	handleAgentPlan(rr, req)
	if rr.Code != 200 {
		t.Fatalf("status = %d body=%s", rr.Code, rr.Body.String())
	}
	var body struct {
		OK            bool                   `json:"ok"`
		Orchestration map[string]interface{} `json:"orchestration"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("JSON 无效：%v", err)
	}
	if !body.OK {
		t.Fatalf("计划生成失败：%s", rr.Body.String())
	}
	if body.Orchestration == nil {
		t.Fatal("响应缺 orchestration")
	}
	for _, k := range []string{"persona", "planDepth", "maxSteps", "verifier", "overSoftLimit"} {
		if _, ok := body.Orchestration[k]; !ok {
			t.Errorf("orchestration 缺字段 %q", k)
		}
	}
	if _, ok := body.Orchestration["combo"]; !ok {
		t.Errorf("orchestration 应带当前职业首个组合：%v", body.Orchestration)
	}
}

func idsOf(rs []rankedModel) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.ID)
	}
	return out
}
