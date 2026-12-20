package main

// v5.5.98 关键点编排与画布工作流测试。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func setupKeypointCanvasTest(t *testing.T) {
	t.Helper()
	t.Setenv("TSG_APP_DIR", t.TempDir())
	isolateAuditForTest(t)
	if err := loadProviderRegistry(); err != nil {
		t.Fatalf("loadProviderRegistry: %v", err)
	}
	initTools()
	invalidateToolAllowCache()
	cfgMu.Lock()
	oldKeypoint := cloneKeypointCfg(cfg.Keypoint)
	oldCanvas := cfg.Canvas
	oldPolicy := cfg.GatewayPolicy
	if oldPolicy.MaxRetries != nil {
		v := *oldPolicy.MaxRetries
		oldPolicy.MaxRetries = &v
	}
	oldPersona := cfg.V38Config.Persona.CurrentID
	oldKey := cfg.Security.APIKey
	oldDefaultAllowed := cfg.Security.DefaultKeyAllowed
	cfg.Keypoint = KeypointCfg{}
	cfg.Canvas = CanvasCfg{}
	cfg.GatewayPolicy = GatewayPolicyCfg{}
	cfg.V38Config.Persona.CurrentID = "general"
	cfg.Security.APIKey = m1TestKey
	cfg.Security.DefaultKeyAllowed = nil
	cfgMu.Unlock()
	modMu.Lock()
	oldModStates := make(map[string]bool, len(modStates))
	for k, v := range modStates {
		oldModStates[k] = v
	}
	modStates["chatApi"] = true
	modStates["keypointOrchestration"] = true
	modStates["modelLibrary"] = true
	modStates["persona"] = true
	modMu.Unlock()
	t.Cleanup(func() {
		modMu.Lock()
		modStates = oldModStates
		modMu.Unlock()
		cfgMu.Lock()
		cfg.Keypoint = oldKeypoint
		cfg.Canvas = oldCanvas
		cfg.GatewayPolicy = oldPolicy
		cfg.V38Config.Persona.CurrentID = oldPersona
		cfg.Security.APIKey = oldKey
		cfg.Security.DefaultKeyAllowed = oldDefaultAllowed
		cfgMu.Unlock()
	})
}

func setKeypointTest(t *testing.T, k KeypointCfg) {
	t.Helper()
	cfgMu.Lock()
	cfg.Keypoint = cloneKeypointCfg(k)
	cfgMu.Unlock()
}

func keypointStepMap(plan KeypointPlan) map[string]KeypointStep {
	out := map[string]KeypointStep{}
	for _, s := range plan.Steps {
		out[s.ID] = s
	}
	return out
}

func TestKeypointRegistryLocksSecurity(t *testing.T) {
	if len(keypointRegistry) != 9 {
		t.Fatalf("关键点注册表应为 9 个，实际 %d", len(keypointRegistry))
	}
	locked := map[string]bool{"security.inbound": true, "tool.guard": true, "model.execute": true, "audit.trace": true}
	for id := range locked {
		def, ok := keypointByID(id)
		if !ok || !def.Locked {
			t.Fatalf("%s 应为安全锁定关键点", id)
		}
	}
	bad := []KeypointCfg{
		{Disabled: []string{"security.inbound"}},
		{Disabled: []string{"tool.guard"}},
		{Disabled: []string{"audit.trace"}},
		{Disabled: []string{"no.such"}},
		{Order: []string{"model.execute", "security.inbound", "audit.trace"}},
		{Order: []string{"security.inbound", "audit.trace", "model.execute"}},
		{Order: []string{"security.inbound", "security.inbound", "audit.trace"}},
		{Overrides: map[string]KeypointOverride{"model.execute": {Enabled: boolPtr(false)}}},
		{Overrides: map[string]KeypointOverride{"nope": {Model: "x"}}},
		{Preset: "turbo"},
		{Overrides: map[string]KeypointOverride{"policy.tune": {Strategy: "yolo"}}},
		{ActiveCanvas: "missing-flow"},
	}
	for i, c := range bad {
		if errs := validateKeypointCfg(c, nil); len(errs) == 0 {
			t.Errorf("第 %d 组非法配置应被拒绝: %+v", i+1, c)
		}
	}
	if errs := validateKeypointCfg(KeypointCfg{Preset: "speed"}, nil); len(errs) != 0 {
		t.Fatalf("合法配置不应报错: %v", errs)
	}
}

func boolPtr(v bool) *bool { return &v }

func TestKeypointResolveOrderingAndOverrides(t *testing.T) {
	setupKeypointCanvasTest(t)
	cfgMu.Lock()
	cfg.V38Config.Persona.CurrentID = "student"
	cfg.Keypoint = KeypointCfg{
		Preset:   "stability",
		Order:    []string{"security.inbound", "persona.profile", "policy.tune", "model.select", "agent.plan", "tool.guard", "model.execute", "review.verify", "audit.trace"},
		Disabled: []string{"persona.profile", "security.inbound"},
		Overrides: map[string]KeypointOverride{
			"review.verify": {Enabled: boolPtr(true), Model: "openai/gpt-4o"},
		},
	}
	cfgMu.Unlock()
	plan := resolveKeypointPlan("")
	if plan.Persona != "student" || plan.Mode != "stability" {
		t.Fatalf("职业/模式解析错误: %+v", plan)
	}
	steps := keypointStepMap(plan)
	if !steps["security.inbound"].Enabled {
		t.Fatal("security.inbound 不可被禁用列表关闭")
	}
	if steps["persona.profile"].Enabled {
		t.Fatal("persona.profile 应被禁用")
	}
	if !steps["review.verify"].Enabled || plan.ReviewerModel != "openai/gpt-4o" {
		t.Fatalf("review 覆盖未生效: step=%+v model=%s", steps["review.verify"], plan.ReviewerModel)
	}
	if plan.Steps[0].ID != "security.inbound" || plan.Steps[len(plan.Steps)-1].ID != "audit.trace" {
		t.Fatalf("安全入站必须在最前、审计必须在最后: %v", plan.Active)
	}
	rank := func(phase string) int { return keypointPhaseRank[phase] }
	for i := 1; i < len(plan.Steps); i++ {
		if rank(plan.Steps[i-1].Phase) > rank(plan.Steps[i].Phase) {
			t.Fatalf("阶段顺序被破坏: %s -> %s", plan.Steps[i-1].ID, plan.Steps[i].ID)
		}
	}
	pos := map[string]int{}
	for i, s := range plan.Steps {
		pos[s.ID] = i
	}
	if pos["policy.tune"] >= pos["model.select"] {
		t.Fatalf("同阶段 order 排序未生效: policy=%d model.select=%d", pos["policy.tune"], pos["model.select"])
	}
	// 画布 policy.tune 节点优先于 keypoint preset
	flow := CanvasFlow{ID: "c1", Name: "画布", Nodes: []CanvasNode{{ID: "p", Type: "keypoint", Keypoint: "policy.tune", Config: map[string]string{"strategy": "speed"}}}}
	plan2 := resolveKeypointPlanWith("student", &flow)
	if plan2.Mode != "speed" || plan2.ModeSource != "canvas" {
		t.Fatalf("画布策略节点应覆盖预设: %+v", plan2)
	}
}

func TestKeypointModeAndPersonaPolicy(t *testing.T) {
	setupKeypointCanvasTest(t)
	cfgMu.Lock()
	cfg.V38Config.Persona.CurrentID = "student"
	cfgMu.Unlock()
	if got := keypointEffectivePolicyMode(); got != "stability" {
		t.Fatalf("学生职业默认应为 stability，实际 %s", got)
	}
	if eff := effectiveModelPolicy("local/qwen2.5-3b", nil); eff.Mode != "stability" {
		t.Fatalf("effectiveModelPolicy 未接入职业默认档: %+v", eff)
	}
	cfgMu.Lock()
	cfg.V38Config.Persona.CurrentID = "writer"
	cfgMu.Unlock()
	if got := keypointEffectivePolicyMode(); got != "speed" {
		t.Fatalf("文字创作者默认应为 speed，实际 %s", got)
	}
	setKeypointTest(t, KeypointCfg{Preset: "balanced"})
	if got := keypointEffectivePolicyMode(); got != "balanced" {
		t.Fatalf("关键点预设应覆盖职业默认: %s", got)
	}
	cfgMu.Lock()
	cfg.GatewayPolicy.Mode = "stability"
	cfgMu.Unlock()
	if got := keypointEffectivePolicyMode(); got != "stability" {
		t.Fatalf("用户显式策略必须最优先: %s", got)
	}
	modMu.Lock()
	modStates["keypointOrchestration"] = false
	modMu.Unlock()
	defer func() {
		modMu.Lock()
		modStates["keypointOrchestration"] = true
		modMu.Unlock()
	}()
	if got := keypointEffectivePolicyMode(); got != "" {
		t.Fatalf("模块关闭时不应注入模式，实际 %s", got)
	}
}

func TestKeypointConfigHTTP(t *testing.T) {
	setupKeypointCanvasTest(t)
	r := httptest.NewRequest(http.MethodGet, "/api/admin/keypoints?persona=developer", nil)
	w := httptest.NewRecorder()
	handleKeypoints(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("GET keypoints 状态码: %d %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败: %v", err)
	}
	planMap, _ := resp["plan"].(map[string]interface{})
	if planMap == nil || planMap["persona"] != "developer" {
		t.Fatalf("plan 应按查询职业解析: %v", resp["plan"])
	}
	if reg, _ := resp["registry"].([]interface{}); len(reg) != 9 {
		t.Fatalf("registry 应为 9 条，实际 %d", len(reg))
	}

	// 合法更新
	body := `{"preset":"speed","disabled":["persona.profile"],"overrides":{"review.verify":{"enabled":true,"model":"openai/gpt-4o"}}}`
	r2 := httptest.NewRequest(http.MethodPost, "/api/admin/keypoints", strings.NewReader(body))
	w2 := httptest.NewRecorder()
	handleKeypoints(w2, r2)
	if w2.Code != http.StatusOK || !strings.Contains(w2.Body.String(), `"success":true`) {
		t.Fatalf("合法配置保存失败: %d %s", w2.Code, w2.Body.String())
	}
	got, _ := keypointConfigHTTP()
	if got.Preset != "speed" || len(got.Disabled) != 1 {
		t.Fatalf("配置未落库: %+v", got)
	}

	// 非法：禁用安全入站
	r3 := httptest.NewRequest(http.MethodPost, "/api/admin/keypoints", strings.NewReader(`{"disabled":["security.inbound"]}`))
	w3 := httptest.NewRecorder()
	handleKeypoints(w3, r3)
	if w3.Code != http.StatusBadRequest || !strings.Contains(w3.Body.String(), "security.inbound") {
		t.Fatalf("禁用安全关键点应 400: %d %s", w3.Code, w3.Body.String())
	}

	// 重置
	r4 := httptest.NewRequest(http.MethodPost, "/api/admin/keypoints", strings.NewReader(`{"reset":true}`))
	w4 := httptest.NewRecorder()
	handleKeypoints(w4, r4)
	if w4.Code != http.StatusOK {
		t.Fatalf("重置失败: %d %s", w4.Code, w4.Body.String())
	}
	got, _ = keypointConfigHTTP()
	if got.Preset != "" || len(got.Disabled) != 0 {
		t.Fatalf("重置后配置应清空: %+v", got)
	}
}

func TestKeypointChatApplyHintAndModel(t *testing.T) {
	setupKeypointCanvasTest(t)
	setKeypointTest(t, KeypointCfg{Overrides: map[string]KeypointOverride{"model.select": {Model: "test/model-x"}}})
	req := ChatRequest{Messages: []Message{{Role: "user", Content: "帮我写一段代码"}}}
	routeModel := ""
	plan := applyKeypointChat(&req, &routeModel, "developer", "tester")
	if routeModel != "test/model-x" {
		t.Fatalf("model.select 覆盖应选出 test/model-x，实际 %q", routeModel)
	}
	if len(req.Messages) < 2 || req.Messages[0].Role != "system" || !strings.Contains(req.Messages[0].Content, "[职业链路：开发者]") {
		t.Fatalf("职业提示未注入: %+v", req.Messages)
	}
	if !strings.Contains(keypointSummary(plan), "persona=developer") {
		t.Fatalf("审计摘要异常: %s", keypointSummary(plan))
	}
	// 二次调用不重复注入
	req2 := req
	req2.Messages = append([]Message(nil), req.Messages...)
	routeModel2 := "explicit/model"
	_ = applyKeypointChat(&req2, &routeModel2, "developer", "tester")
	if routeModel2 != "explicit/model" {
		t.Fatalf("显式模型不应被覆盖: %q", routeModel2)
	}
	if n := strings.Count(req2.Messages[0].Content, "[职业链路：开发者]"); n != 1 {
		t.Fatalf("职业提示重复注入 %d 次", n)
	}
	// general 不注入
	req3 := ChatRequest{Messages: []Message{{Role: "user", Content: "hello"}}}
	m := "explicit/model"
	_ = applyKeypointChat(&req3, &m, "general", "tester")
	if len(req3.Messages) != 1 {
		t.Fatalf("general 不应注入职业提示: %+v", req3.Messages)
	}
	// 模块关闭时不生效
	modMu.Lock()
	modStates["keypointOrchestration"] = false
	modMu.Unlock()
	req4 := ChatRequest{Messages: []Message{{Role: "user", Content: "hello"}}}
	m4 := ""
	_ = applyKeypointChat(&req4, &m4, "developer", "tester")
	if m4 != "" || len(req4.Messages) != 1 {
		t.Fatalf("模块关闭后关键点不应生效: model=%q msgs=%+v", m4, req4.Messages)
	}
}

func TestCanvasValidateTemplatesAndInvalid(t *testing.T) {
	setupKeypointCanvasTest(t)
	for _, tpl := range canvasTemplates() {
		v := validateCanvasFlow(tpl)
		if !v.OK {
			t.Errorf("内置模板 %s 校验失败: %v", tpl.ID, v.Errors)
		}
		if len(v.Order) == 0 {
			t.Errorf("模板 %s 应返回线性顺序", tpl.ID)
		}
	}
	if !evalCanvasCondition("len>=3", "abcd", "") || evalCanvasCondition("len<3", "abcd", "") {
		t.Fatal("len 条件求值错误")
	}
	if !evalCanvasCondition("contains:插件", "我想做插件系统", "") || !evalCanvasCondition("persona:developer", "x", "developer") {
		t.Fatal("contains/persona 条件求值错误")
	}
	if evalCanvasCondition("never", "x", "x") || !evalCanvasCondition("always", "x", "x") {
		t.Fatal("always/never 条件求值错误")
	}

	base := canvasTemplates()[0]
	cases := []struct {
		name string
		mod  func(*CanvasFlow)
		want string
	}{
		{"no-trigger", func(f *CanvasFlow) { f.Nodes = f.Nodes[1:] }, "trigger"},
		{"unknown-keypoint", func(f *CanvasFlow) { f.Nodes[1].Keypoint = "x.y" }, "未知关键点"},
		{"unknown-tool", func(f *CanvasFlow) {
			f.Nodes = append(f.Nodes, CanvasNode{ID: "tool1", Type: "tool", Tool: "rm_rf_everything"})
			f.Edges = append(f.Edges, CanvasEdge{From: "review", To: "tool1"})
		}, "未知或未授权工具"},
		{"bad-condition", func(f *CanvasFlow) { f.Nodes[3].Config["when"] = "len>abc" }, "条件非法"},
		{"bad-label", func(f *CanvasFlow) { f.Edges[3].Label = "yes" }, "标签只能是 true/false"},
		{"missing-false", func(f *CanvasFlow) { f.Edges = append(f.Edges[:4], f.Edges[5:]...) }, "2 条出边"},
		{"cycle", func(f *CanvasFlow) { f.Edges = append(f.Edges, CanvasEdge{From: "review", To: "start"}) }, "trigger"},
		{"fanout", func(f *CanvasFlow) { f.Edges = append(f.Edges, CanvasEdge{From: "agent", To: "sec"}) }, "只能有 1 条出边"},
		{"unknown-agent", func(f *CanvasFlow) { f.Nodes[6].AgentID = "ghost" }, "未知智能体"},
	}
	for _, tc := range cases {
		f := cloneCanvasFlow(base)
		tc.mod(&f)
		v := validateCanvasFlow(f)
		if v.OK {
			t.Errorf("%s 应校验失败", tc.name)
			continue
		}
		joined := strings.Join(v.Errors, " | ")
		if !strings.Contains(joined, tc.want) {
			t.Errorf("%s 错误信息应包含 %q，实际: %s", tc.name, tc.want, joined)
		}
	}
	if errs := validateCanvasCondition("bogus"); errs == nil {
		t.Fatal("未知 when 应校验失败")
	}
}

func TestCanvasCompilePathsAndLocked(t *testing.T) {
	setupKeypointCanvasTest(t)
	tpl := cloneCanvasFlow(canvasTemplates()[0])
	short, valid := compileCanvasFlow(tpl, "hi", "", "")
	if !valid.OK {
		t.Fatalf("模板编译失败: %v", valid.Errors)
	}
	if short.Persona != "developer" || short.AgentID != "code-assistant" {
		t.Fatalf("职业/智能体解析错误: %+v", short)
	}
	if short.Keypoint.Canvas != tpl.ID {
		t.Fatalf("关键点计划应记录画布: %s", short.Keypoint.Canvas)
	}
	if !keypointStepEnabled(short.Keypoint, "security.inbound") {
		t.Fatal("安全入站必须启用")
	}
	if short.MaxTurns != 16 {
		t.Fatalf("开发者默认轮次应为 16，实际 %d", short.MaxTurns)
	}
	hasShort, hasLong := false, false
	for _, id := range short.NodeIDs {
		if id == "model-short" {
			hasShort = true
		}
		if id == "model-long" {
			hasLong = true
		}
	}
	if !hasShort || hasLong {
		t.Fatalf("短目标应走 false 分支，实际路径 %v", short.NodeIDs)
	}
	long, _ := compileCanvasFlow(tpl, strings.Repeat("长", 150), "", "")
	hasLong = false
	for _, id := range long.NodeIDs {
		if id == "model-long" {
			hasLong = true
		}
	}
	if !hasLong {
		t.Fatalf("长目标应走 true 分支，实际路径 %v", long.NodeIDs)
	}
	// 画布节点不能关闭安全关键点
	for i := range tpl.Nodes {
		if tpl.Nodes[i].ID == "sec" {
			tpl.Nodes[i].Config = map[string]string{"enabled": "false"}
		}
	}
	compiledSec, _ := compileCanvasFlow(tpl, "hello", "", "")
	if !keypointStepEnabled(compiledSec.Keypoint, "security.inbound") {
		t.Fatal("画布节点不可禁用 security.inbound")
	}

	// 模型优先级：画布显式 model > 请求显式 model > model.select
	withModel := cloneCanvasFlow(canvasTemplates()[1])
	for i := range withModel.Nodes {
		if withModel.Nodes[i].Type == "model" {
			withModel.Nodes[i].Model = "canvas/model"
		}
	}
	c1, v1 := compileCanvasFlow(withModel, "goal", "student", "req/model")
	if !v1.OK {
		t.Fatalf("withModel 校验失败: %v", v1.Errors)
	}
	if c1.Model != "canvas/model" {
		t.Fatalf("画布模型应优先，实际 %q", c1.Model)
	}
	for i := range withModel.Nodes {
		if withModel.Nodes[i].Type == "model" {
			withModel.Nodes[i].Model = ""
		}
	}
	c2, _ := compileCanvasFlow(withModel, "goal", "student", "req/model")
	if c2.Model != "req/model" {
		t.Fatalf("无画布模型时请求模型优先，实际 %q", c2.Model)
	}
	// 复核节点
	reviewFlow := cloneCanvasFlow(canvasTemplates()[2])
	for i := range reviewFlow.Nodes {
		if reviewFlow.Nodes[i].Type == "review" {
			reviewFlow.Nodes[i].Model = "openai/gpt-4o"
		}
	}
	c3, v3 := compileCanvasFlow(reviewFlow, "检查系统", "", "")
	if !v3.OK || !c3.ReviewEnabled || c3.Reviewer != "openai/gpt-4o" {
		t.Fatalf("复核节点未生效: %+v valid=%+v", c3, v3)
	}
	if len(c3.Tools) != 2 || c3.Tools[0] != "tars_status" {
		t.Fatalf("工具节点解析错误: %+v", c3.Tools)
	}
	for _, st := range c3.AgentPlan.Steps {
		if st.ID == "review" || st.ID == "t1" || st.ID == "t2" {
			continue
		}
	}
	if len(c3.AgentPlan.Steps) < 3 || !strings.HasPrefix(c3.AgentPlan.Planner, "canvas:") {
		t.Fatalf("agent.Plan 编译异常: %+v", c3.AgentPlan)
	}
}

func TestCanvasHTTPCrudAndRunDry(t *testing.T) {
	setupKeypointCanvasTest(t)
	// 保存画布（ID 留空自动生成）
	tpl := cloneCanvasFlow(canvasTemplates()[1])
	tpl.ID = ""
	tpl.Name = "测试画布"
	body, _ := json.Marshal(tpl)
	r := httptest.NewRequest(http.MethodPost, "/api/admin/canvas", strings.NewReader(string(body)))
	w := httptest.NewRecorder()
	handleCanvas(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("保存画布失败: %d %s", w.Code, w.Body.String())
	}
	var saveResp struct {
		Flow CanvasFlow `json:"flow"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &saveResp); err != nil || saveResp.Flow.ID == "" || saveResp.Flow.Version != 1 {
		t.Fatalf("保存响应异常: %v %s", err, w.Body.String())
	}
	flowID := saveResp.Flow.ID

	// 再次保存同 ID 版本递增
	body2, _ := json.Marshal(saveResp.Flow)
	r = httptest.NewRequest(http.MethodPost, "/api/admin/canvas", strings.NewReader(string(body2)))
	w = httptest.NewRecorder()
	handleCanvas(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"version":2`) {
		t.Fatalf("更新画布应升版本: %d %s", w.Code, w.Body.String())
	}

	// 列表
	w = httptest.NewRecorder()
	handleCanvas(w, httptest.NewRequest(http.MethodGet, "/api/admin/canvas", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), flowID) || !strings.Contains(w.Body.String(), "tpl-code-review") {
		t.Fatalf("画布列表异常: %d %s", w.Code, w.Body.String())
	}

	// 激活
	w = httptest.NewRecorder()
	handleCanvasActivate(w, httptest.NewRequest(http.MethodPost, "/api/admin/canvas/activate", strings.NewReader(`{"id":"`+flowID+`"}`)))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), flowID) {
		t.Fatalf("激活画布失败: %d %s", w.Code, w.Body.String())
	}
	kp, _ := keypointConfigHTTP()
	if kp.ActiveCanvas != flowID {
		t.Fatalf("activeCanvas 未落库: %+v", kp)
	}
	if plan := resolveKeypointPlan(""); plan.Canvas != flowID {
		t.Fatalf("关键点解析应使用激活画布: %+v", plan)
	}

	// 编译
	compileBody := `{"id":"` + flowID + `","goal":"帮我拆解学习任务"}`
	w = httptest.NewRecorder()
	handleCanvasCompile(w, httptest.NewRequest(http.MethodPost, "/api/admin/canvas/compile", strings.NewReader(compileBody)))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatalf("编译画布失败: %d %s", w.Code, w.Body.String())
	}

	// 校验接口对非法草稿返回 ok=false
	w = httptest.NewRecorder()
	handleCanvasValidate(w, httptest.NewRequest(http.MethodPost, "/api/admin/canvas/validate", strings.NewReader(`{"name":"坏画布","nodes":[],"edges":[]}`)))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ok":false`) {
		t.Fatalf("校验接口应返回 ok=false: %d %s", w.Code, w.Body.String())
	}

	// 智能体画布运行（dryRun）需鉴权
	w = httptest.NewRecorder()
	handleCanvasRun(w, httptest.NewRequest(http.MethodPost, "/api/agent/canvas/run", strings.NewReader(`{"canvasId":"`+flowID+`","dryRun":true}`)))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("未鉴权应 401: %d", w.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/agent/canvas/run", strings.NewReader(`{"canvasId":"`+flowID+`","goal":"测试目标","dryRun":true}`))
	req.Header.Set("X-API-Key", m1TestKey)
	req.RemoteAddr = "127.0.0.1:43210"
	w = httptest.NewRecorder()
	handleCanvasRun(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"dryRun":true`) {
		reason := "missing"
		for _, st := range resolveKeypointPlanWith("student", &saveResp.Flow).Steps {
			if st.ID == "agent.plan" {
				reason = st.Reason
				if reason == "" {
					if st.ModuleEnabled {
						reason = "enabled"
					} else {
						reason = "module disabled"
					}
				}
			}
		}
		t.Fatalf("dryRun 运行失败: %d %s chatApi=%v agent.plan=%s", w.Code, w.Body.String(), moduleEnabledByID("chatApi"), reason)
	}
	reqNoGoal := httptest.NewRequest(http.MethodPost, "/api/agent/canvas/run", strings.NewReader(`{"canvasId":"`+flowID+`"}`))
	reqNoGoal.Header.Set("X-API-Key", m1TestKey)
	reqNoGoal.RemoteAddr = "127.0.0.1:43210"
	w = httptest.NewRecorder()
	handleCanvasRun(w, reqNoGoal)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("非 dryRun 缺少 goal 应 400: %d %s", w.Code, w.Body.String())
	}

	// 删除画布后 activeCanvas 清空
	w = httptest.NewRecorder()
	handleCanvasDelete(w, httptest.NewRequest(http.MethodPost, "/api/admin/canvas/delete", strings.NewReader(`{"id":"`+flowID+`"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("删除画布失败: %d %s", w.Code, w.Body.String())
	}
	kp, _ = keypointConfigHTTP()
	if kp.ActiveCanvas != "" {
		t.Fatalf("删除激活画布后应清空 activeCanvas: %+v", kp)
	}
}

func TestKeypointAgentPlanDisabledGate(t *testing.T) {
	setupKeypointCanvasTest(t)
	setKeypointTest(t, KeypointCfg{Disabled: []string{"agent.plan"}})
	plan := resolveKeypointPlan("general")
	if keypointStepEnabled(plan, "agent.plan") {
		t.Fatal("agent.plan 应被禁用")
	}
	if !keypointStepEnabled(plan, "security.inbound") || !keypointStepEnabled(plan, "audit.trace") {
		t.Fatal("锁定关键点不应受禁用列表影响")
	}
	req := httptest.NewRequest(http.MethodPost, "/api/agent/loop", strings.NewReader(`{"goal":"检查系统"}`))
	req.Header.Set("X-API-Key", m1TestKey)
	req.RemoteAddr = "127.0.0.1:43210"
	w := httptest.NewRecorder()
	handleAgentLoop(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "agent.plan") {
		t.Fatalf("agent.plan 关闭时 loop 应 403: %d %s", w.Code, w.Body.String())
	}
}
