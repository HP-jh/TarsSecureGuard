package main

// agentplan_test.go —— E4 验收：三来源出计划、RBAC 分格、run 的闸门与角色分工。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/HP-jh/TarsSecureGuard/internal/agent"
	"github.com/HP-jh/TarsSecureGuard/internal/shell"
)

func withUsersForPlan(t *testing.T, users []User) {
	t.Helper()
	cfgMu.Lock()
	old := cfg.Users
	cfg.Users = users
	cfgMu.Unlock()
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.Users = old
		cfgMu.Unlock()
	})
}

func TestAgentPlanRBAC(t *testing.T) {
	cases := []struct {
		role string
		want bool
	}{
		{"agent", true},
		{"admin", true},
		{"global_admin", true},
		{"user", true},
		{"readonly", false},
		{"auditor", false},
		{"global_auditor", false},
	}
	for _, c := range cases {
		ok, _ := rbacCheck(Identity{Name: "u", Role: c.role}, http.MethodPost, "/api/agent/plan")
		if ok != c.want {
			t.Fatalf("角色 %s 计划权限应为 %v，实际 %v", c.role, c.want, ok)
		}
	}
	if cls := routeClass("/api/agent/plan/run"); cls != "agent.plan" {
		t.Fatalf("/api/agent/plan/run 应归入 agent.plan，实际 %s", cls)
	}
}

func planReq(role, key, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/agent/plan", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-API-Key", key)
	_ = role
	return r
}

func TestAgentPlanTemplateWithoutModel(t *testing.T) {
	withUsersForPlan(t, []User{{Name: "bot", Role: "agent", APIKey: "plan-key-agent", Enabled: true}})
	w := httptest.NewRecorder()
	handleAgentPlan(w, planReq("agent", "plan-key-agent", `{"goal":"每日巡检","template":"health.daily"}`))
	if w.Code != http.StatusOK {
		t.Fatalf("模板计划应成功，得到 %d %s", w.Code, w.Body.String())
	}
	var out struct {
		OK   bool        `json:"ok"`
		Plan *agent.Plan `json:"plan"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || !out.OK || out.Plan == nil {
		t.Fatalf("响应不可解析: %v %s", err, w.Body.String())
	}
	if out.Plan.Planner != "template:health.daily" || len(out.Plan.Steps) != 4 {
		t.Fatalf("模板计划内容不对: %+v", out.Plan)
	}
}

func TestAgentPlanManualShellWithoutIntent(t *testing.T) {
	withUsersForPlan(t, []User{{Name: "bot", Role: "agent", APIKey: "plan-key-agent2", Enabled: true}})
	w := httptest.NewRecorder()
	handleAgentPlan(w, planReq("agent", "plan-key-agent2",
		`{"goal":"试探","steps":[{"kind":"shell","command":"help","args":[]}]}`))
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("无意图声明的手工计划应被拒，得到 %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "意图声明") {
		t.Fatalf("拒绝原因应可读: %s", w.Body.String())
	}
}

func TestAgentPlanModelUnavailableFallsBack(t *testing.T) {
	withUsersForPlan(t, []User{{Name: "bot", Role: "agent", APIKey: "plan-key-agent3", Enabled: true}})
	// 关掉 chatApi 模块：模型规划不可用，但接口必须给出模板/手工路径而不是 500
	modMu.Lock()
	old := modStates["chatApi"]
	modStates["chatApi"] = false
	modMu.Unlock()
	defer func() {
		modMu.Lock()
		modStates["chatApi"] = old
		modMu.Unlock()
	}()

	w := httptest.NewRecorder()
	handleAgentPlan(w, planReq("agent", "plan-key-agent3", `{"goal":"随便规划","use_model":true}`))
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("模型不可用应给 422 提示，得到 %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "health.daily") {
		t.Fatalf("提示里应列出可用模板: %s", w.Body.String())
	}
}

func TestAgentPlanRunVerifierRefused(t *testing.T) {
	withUsersForPlan(t, []User{{Name: "v1", Role: shell.RoleVerifier, APIKey: "plan-key-verifier", Enabled: true}})
	plan := &agent.Plan{ID: "p1", Goal: "核对", Planner: "manual", Steps: []agent.Step{
		{ID: "s1", Kind: agent.KindCheck, Check: "modules.state"},
	}}
	b, _ := json.Marshal(map[string]interface{}{"plan": plan})
	r := httptest.NewRequest(http.MethodPost, "/api/agent/plan/run", strings.NewReader(string(b)))
	r.Header.Set("X-API-Key", "plan-key-verifier")
	w := httptest.NewRecorder()
	handleAgentPlanRun(w, r)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "只验证不执行") {
		t.Fatalf("verifier 不应被允许执行计划，得到 %d %s", w.Code, w.Body.String())
	}
}

func TestAgentPlanRunChecksOnly(t *testing.T) {
	if agentShell == nil {
		initAgentShell()
	}
	withUsersForPlan(t, []User{{Name: "bot", Role: "agent", APIKey: "plan-key-run", Enabled: true}})
	plan := &agent.Plan{ID: "p2", Goal: "巡检", Planner: "template:health.daily", Steps: []agent.Step{
		{ID: "s1", Kind: agent.KindCheck, Check: "modules.state"},
		{ID: "s2", Kind: agent.KindNote, Title: "汇总"},
	}}
	b, _ := json.Marshal(map[string]interface{}{"plan": plan})
	r := httptest.NewRequest(http.MethodPost, "/api/agent/plan/run", strings.NewReader(string(b)))
	r.Header.Set("X-API-Key", "plan-key-run")
	w := httptest.NewRecorder()
	handleAgentPlanRun(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("只读计划应执行成功，得到 %d %s", w.Code, w.Body.String())
	}
	var out struct {
		OK     bool          `json:"ok"`
		Report *agent.Report `json:"report"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Report == nil {
		t.Fatalf("报告不可解析: %v %s", err, w.Body.String())
	}
	if !out.Report.Passed || out.Report.Verifier != "builtin:rule" {
		t.Fatalf("报告判定不对: %+v", out.Report)
	}
	if len(out.Report.Items) != 2 || !strings.Contains(out.Report.Items[0].Detail, "profile=") {
		t.Fatalf("检查证据缺失: %+v", out.Report.Items)
	}
}

func TestAgentPlanRunShellNeedsCapToken(t *testing.T) {
	if agentShell == nil {
		initAgentShell()
	}
	if !capEnabled() {
		initCapKey()
	}
	withUsersForPlan(t, []User{{Name: "bot", Role: "agent", APIKey: "plan-key-run2", Enabled: true}})
	plan := &agent.Plan{ID: "p3", Goal: "列命令", Planner: "manual", Steps: []agent.Step{
		{ID: "s1", Kind: agent.KindShell, Command: "help", Intent: "确认可用命令"},
	}}
	b, _ := json.Marshal(map[string]interface{}{"plan": plan})
	r := httptest.NewRequest(http.MethodPost, "/api/agent/plan/run", strings.NewReader(string(b)))
	r.Header.Set("X-API-Key", "plan-key-run2")
	w := httptest.NewRecorder()
	handleAgentPlanRun(w, r)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("缺 cap_token 的 shell 步骤应失败，得到 %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "cap_token") && !strings.Contains(w.Body.String(), "令牌") {
		t.Fatalf("失败原因应指向令牌: %s", w.Body.String())
	}
}

// v5.5.23：多步 shell 计划要按 step_id 分令牌，写错键不许静默忽略。
func TestAgentPlanRunRejectsCapTokenForNonShellStep(t *testing.T) {
	if agentShell == nil {
		initAgentShell()
	}
	withUsersForPlan(t, []User{{Name: "bot", Role: "agent", APIKey: "plan-key-run4", Enabled: true}})
	plan := &agent.Plan{ID: "p4", Goal: "两步", Planner: "manual", Steps: []agent.Step{
		{ID: "s1", Kind: agent.KindCheck, Check: "modules.state"},
		{ID: "s2", Kind: agent.KindShell, Command: "help", Intent: "确认可用命令"},
	}}
	b, _ := json.Marshal(map[string]interface{}{"plan": plan, "cap_tokens": map[string]string{"s1": "tok"}})
	r := httptest.NewRequest(http.MethodPost, "/api/agent/plan/run", strings.NewReader(string(b)))
	r.Header.Set("X-API-Key", "plan-key-run4")
	w := httptest.NewRecorder()
	handleAgentPlanRun(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("cap_tokens 指向非 shell 步应 400，得到 %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "s1") {
		t.Fatalf("拒绝信息应点名出错步骤: %s", w.Body.String())
	}
}

// 计划接口要提前告诉调用方"这份计划需要几个令牌"，而不是跑起来才发现。
func TestAgentPlanReportsTokenNeeds(t *testing.T) {
	if agentShell == nil {
		initAgentShell()
	}
	withUsersForPlan(t, []User{{Name: "bot", Role: "agent", APIKey: "plan-key-agent4", Enabled: true}})
	w := httptest.NewRecorder()
	handleAgentPlan(w, planReq("agent", "plan-key-agent4",
		`{"goal":"两步动作","steps":[{"id":"s1","kind":"shell","command":"help","intent":"确认命令"},{"id":"s2","kind":"shell","command":"help","intent":"再确认一次"}]}`))
	if w.Code != http.StatusOK {
		t.Fatalf("两步手工计划应生成，得到 %d %s", w.Code, w.Body.String())
	}
	var out struct {
		TokensRequired []string `json:"tokensRequired"`
		TokensHint     string   `json:"tokensHint"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("响应不可解析: %v %s", err, w.Body.String())
	}
	if len(out.TokensRequired) != 2 || out.TokensRequired[0] != "s1" || out.TokensRequired[1] != "s2" {
		t.Fatalf("令牌需求清单不对: %+v", out.TokensRequired)
	}
	if !strings.Contains(out.TokensHint, "cap_tokens") {
		t.Fatalf("多步 shell 应给出 cap_tokens 提示: %q", out.TokensHint)
	}
}
