package main

// agentloop_http.go —— v5.0 智能体循环的 HTTP 接线。
//
//	POST /api/agent/loop          从目标启动一次循环（模型 → 工具 → 回灌）
//	POST /api/agent/loop/resume   从检查点继续
//	GET  /api/agent/plans         列出可恢复的计划
//
// 与 v5.0 之前的 /api/agent/plan/run 的分工：
// 旧接口执行"纸面计划"，本接口执行"模型驱动的循环"。两者共用同一套白名单、
// 守门人与审计，不存在绕过路径。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/agent"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/policy"
)

const agentLoopMaxBody = 64 << 10

// ===================== 检查点存储 =====================

type loopCheckpoint struct {
	Plan     *agent.Plan     `json:"plan"`
	Progress *agent.Progress `json:"progress"`
	Checksum string          `json:"checksum"`
}

type fileLoopStore struct{ dir string }

func newFileLoopStore() *fileLoopStore {
	return &fileLoopStore{dir: filepath.Join(appDir(), "state", "plans")}
}

func (s *fileLoopStore) path(id string) string {
	return filepath.Join(s.dir, id+".json")
}

func (s *fileLoopStore) Save(p *agent.Plan, prog *agent.Progress) error {
	if p == nil || prog == nil {
		return fmt.Errorf("nil plan/progress")
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	body, err := json.Marshal(struct {
		Plan     *agent.Plan     `json:"plan"`
		Progress *agent.Progress `json:"progress"`
	}{p, prog})
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	cp := loopCheckpoint{Plan: p, Progress: prog, Checksum: hex.EncodeToString(sum[:])}
	out, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path(p.ID) + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path(p.ID))
}

func (s *fileLoopStore) Load(planID string) (*agent.Plan, *agent.Progress, error) {
	if !strings.HasPrefix(planID, "plan-") || strings.ContainsAny(planID, `/\`) {
		return nil, nil, fmt.Errorf("非法 plan id")
	}
	b, err := os.ReadFile(s.path(planID))
	if err != nil {
		return nil, nil, err
	}
	var cp loopCheckpoint
	if err := json.Unmarshal(b, &cp); err != nil {
		return nil, nil, err
	}
	body, err := json.Marshal(struct {
		Plan     *agent.Plan     `json:"plan"`
		Progress *agent.Progress `json:"progress"`
	}{cp.Plan, cp.Progress})
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != cp.Checksum {
		auditLog("AGENT_LOOP_CHECKPOINT_CORRUPT", "system", "plan="+planID)
		return nil, nil, fmt.Errorf("检查点校验失败（文件被改动或损坏）")
	}
	return cp.Plan, cp.Progress, nil
}

// ===================== 模型适配器 =====================

type loopChatAdapter struct {
	id           Identity
	model        string
	defs         []agent.ToolDef
	SystemPrompt string // v5.5.97：职业提示/画布智能体角色追加到系统提示
}

func (a *loopChatAdapter) Chat(ctx context.Context, msgs []agent.Message, tools []agent.ToolDef, maxTokens int) (agent.ChatReply, error) {
	mainMsgs := make([]Message, 0, len(msgs))
	for _, m := range msgs {
		role := m.Role
		if role == "tool" {
			role = "user"
		}
		mainMsgs = append(mainMsgs, Message{Role: role, Content: m.Content})
	}
	if hint := strings.TrimSpace(a.SystemPrompt); hint != "" {
		injected := false
		for i := range mainMsgs {
			if mainMsgs[i].Role == "system" {
				if !strings.Contains(mainMsgs[i].Content, hint) {
					mainMsgs[i].Content += "\n\n" + hint
				}
				injected = true
				break
			}
		}
		if !injected {
			mainMsgs = append([]Message{{Role: "system", Content: hint}}, mainMsgs...)
		}
	}
	defs := a.defs
	if len(defs) == 0 {
		defs = tools
	}
	var rawTools json.RawMessage
	if len(defs) > 0 {
		openaiTools := make([]map[string]interface{}, 0, len(defs))
		for _, d := range defs {
			fn := map[string]interface{}{"name": d.Name, "description": d.Description}
			if d.Schema != nil {
				fn["parameters"] = d.Schema
			}
			openaiTools = append(openaiTools, map[string]interface{}{"type": "function", "function": fn})
		}
		raw, err := json.Marshal(openaiTools)
		if err != nil {
			return agent.ChatReply{}, err
		}
		rawTools = raw
	}
	opts := ChatOpts{Tools: rawTools, Tenant: a.id.Tenant, Ctx: ctx}
	res, _, err := routeChatSmartRich(a.model, mainMsgs, a.id.Role, tenantPreferredBackends(a.id.Tenant, a.id.Groups), opts, "")
	if err != nil {
		return agent.ChatReply{}, err
	}
	if err := checkLoopOutbound(res.Content); err != nil {
		return agent.ChatReply{}, err
	}
	reply := agent.ChatReply{Content: res.Content, PromptTokens: res.Usage.PromptTokens, CompletionTokens: res.Usage.CompletionTokens}
	for _, tc := range res.ToolCalls {
		if err := checkLoopOutbound(tc.Function.Arguments); err != nil {
			return agent.ChatReply{}, err
		}
		reply.ToolCalls = append(reply.ToolCalls, agent.ToolCall{ID: tc.ID, Name: tc.Function.Name, Arguments: tc.Function.Arguments})
	}
	return reply, nil
}

// agentLoopDefaultTools 默认允许的只读工具集。写操作必须由调用方显式列出，
// 且仍会过守门人（confirm/deny）。
var agentLoopDefaultTools = []string{
	"tars_status", "tars_time", "tars_system_info", "tars_model_list",
	"tars_hardware_advisor", "tars_mcp_discover",
}

// ===================== 工具适配器 =====================

type loopToolAdapter struct {
	id      Identity
	allowed map[string]bool
	names   []string
}

func (a *loopToolAdapter) Allowed(name string) bool { return a.allowed[name] }

func (a *loopToolAdapter) Defs() []agent.ToolDef {
	out := make([]agent.ToolDef, 0, len(a.names))
	for _, n := range a.names {
		if t, ok := tools[n]; ok {
			out = append(out, agent.ToolDef{Name: n, Description: t.Description, Schema: t.InputSchema})
			continue
		}
		if strings.HasPrefix(n, "mcp:") {
			parts := strings.SplitN(strings.TrimPrefix(n, "mcp:"), ":", 2)
			desc := "MCP 工具 " + n
			if len(parts) == 2 {
				desc = "MCP 工具 " + parts[0] + "/" + parts[1]
			}
			out = append(out, agent.ToolDef{Name: n, Description: desc,
				Schema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}}})
			continue
		}
		if ct, ok := findCustomTool(n); ok {
			out = append(out, agent.ToolDef{Name: n, Description: ct.Description,
				Schema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}}})
		}
	}
	return out
}

func (a *loopToolAdapter) Run(ctx context.Context, name string, args json.RawMessage) (string, error) {
	var argv map[string]interface{}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &argv); err != nil {
			return "", fmt.Errorf("参数不是合法 JSON: %w", err)
		}
	}
	if argv == nil {
		argv = map[string]interface{}{}
	}
	// v5.0：执行前统一策略预检（gatekeeper 层）。deny 直接返回，
	// confirm 交给 executeToolAs 走二次确认，不在循环里绕过。
	if dec := policyDecideTool(a.id, name); dec.Verdict == policy.Deny {
		auditPolicyDecision(a.id, "tool", name, dec)
		return "", fmt.Errorf("策略拒绝[%s]: %s", dec.Code, dec.Reason)
	}
	// v5.5.58：外部工具（mcp:server:tool）的权限档判定。循环内无法做交互确认，
	// 需要确认时直接把令牌与理由写回，由上层提示用户重发或提升身份。
	if terr := permTierGate(a.id, name, argv); terr != nil {
		if req, isConfirm := terr.(*gkConfirmationRequired); isConfirm {
			return "", fmt.Errorf("权限档需确认[%s]：携带 confirm_token=%s 在 %d 秒内重发",
				req.Reason, req.Token, int(time.Until(req.ExpiresAt).Seconds()))
		}
		return "", terr
	}
	if strings.HasPrefix(name, "mcp:") {
		parts := strings.SplitN(strings.TrimPrefix(name, "mcp:"), ":", 2)
		if len(parts) != 2 {
			return "", fmt.Errorf("MCP 工具名必须是 mcp:<server>:<tool>")
		}
		res, err := callExternalMCP(parts[0], "tools/call", parts[1], argv)
		if err != nil {
			return "", err
		}
		b, _ := json.Marshal(res)
		return string(b), nil
	}
	// v5.1 稳定性：结果走带缓冲的 channel，超时返回后 goroutine 仍可安全写回，
	// 不再共享 out/err 变量（原实现存在数据竞争）；panic 由 executeToolAs 兜底。
	type toolResult struct {
		Out interface{}
		Err error
	}
	done := make(chan SafeCallResult, 1)
	go func() {
		done <- SafeCall("tool:"+name, func() interface{} {
			out, err := executeToolAs(a.id, name, argv)
			return toolResult{Out: out, Err: err}
		})
	}()
	var r SafeCallResult
	// 顺序很重要：ctx 已取消时 select 两个分支都可能就绪，Go 会随机选一个，
	// 于是"已经超时"的调用有概率报成功（测试里表现为偶发 want ctx error）。
	// 先判一次，再在拿到结果后复判一次，保证超时语义确定。
	if err := ctx.Err(); err != nil {
		return "", err
	}
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r = <-done:
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if r.Err != nil {
		return "", r.Err
	}
	inner, ok := r.Result.(toolResult)
	if !ok {
		return "", fmt.Errorf("工具结果类型异常")
	}
	if inner.Err != nil {
		return "", inner.Err
	}
	b, _ := json.Marshal(inner.Out)
	return string(b), nil
}

// ===================== HTTP =====================

func handleAgentLoop(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	id, ok := identityFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req struct {
		Goal         string   `json:"goal"`
		Model        string   `json:"model"`
		MaxTurns     int      `json:"maxTurns"`
		MaxToolCalls int      `json:"maxToolCalls"`
		TimeoutSec   int      `json:"timeoutSec"`
		Tools        []string `json:"tools"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, agentLoopMaxBody))
	if err := dec.Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid body: " + err.Error()})
		return
	}
	if strings.TrimSpace(req.Goal) == "" {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "goal 不能为空"})
		return
	}
	if len(req.Goal) > 4000 {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "goal 过长（上限 4000 字）"})
		return
	}

	persona := currentPersona()
	kp, kpOn := keypointChatPlan(persona.ID)
	if kpOn && !keypointStepEnabled(kp, "agent.plan") {
		auditLog("AGENT_LOOP_REJECT", id.Name, "persona="+persona.ID+" reason=agent.plan_disabled")
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]interface{}{
			"ok": false, "error": "关键点 agent.plan 已关闭，不能运行智能体循环",
			"hint": "到 /api/admin/keypoints 重新启用 agent.plan 或重置关键点配置",
		})
		return
	}
	if kpOn && keypointStepEnabled(kp, "model.select") && (strings.TrimSpace(req.Model) == "" || strings.EqualFold(strings.TrimSpace(req.Model), "auto")) {
		if km := keypointStepModel(kp, "model.select"); km != "" {
			req.Model = km
		}
	}
	// v5.5.97：目标文本进入智能体循环前走统一入站安全链（tripwire/PII/语义护栏）。
	{
		cr := ChatRequest{Model: req.Model, Messages: []Message{{Role: "user", Content: req.Goal}}}
		if _, ok := prepareChatSecurity(w, r, &cr); !ok {
			return
		}
		for i := len(cr.Messages) - 1; i >= 0; i-- {
			if cr.Messages[i].Role == "user" {
				req.Goal = cr.Messages[i].Content
				break
			}
		}
	}
	sysPrompt := ""
	if kpOn && keypointStepEnabled(kp, "persona.profile") {
		sysPrompt = strings.TrimSpace(keypointPersonaHint(persona.ID))
	}
	allowed := resolveLoopTools(req.Tools)
	toolAdapter := &loopToolAdapter{id: id, allowed: allowed.names, names: allowed.order}
	chatAdapter := &loopChatAdapter{id: id, model: req.Model, defs: toolAdapter.Defs(), SystemPrompt: sysPrompt}

	budget := agent.DefaultBudget()
	if kpOn && kp.Profile.Persona != "general" {
		// 职业编排档接入循环预算：学生 6 轮/4 工具，开发者 16 轮/10 工具，研究者 16 轮/8 工具。
		if req.MaxTurns <= 0 {
			budget.MaxTurns = canvasClampInt(kp.Profile.MaxSteps, 1, agent.MaxSteps)
		}
		if req.MaxToolCalls <= 0 {
			budget.MaxToolCalls = canvasClampInt(kp.Profile.ToolBudget, 1, 32)
		}
	}
	if req.MaxTurns > 0 {
		budget.MaxTurns = req.MaxTurns
	}
	if req.MaxToolCalls > 0 {
		budget.MaxToolCalls = req.MaxToolCalls
	}
	if req.TimeoutSec > 0 && req.TimeoutSec <= 900 {
		budget.TotalTimeout = time.Duration(req.TimeoutSec) * time.Second
	}

	p := &agent.Plan{ID: agent.NewID(), Goal: req.Goal, Planner: "loop-v5", CreatedAt: time.Now()}
	loop := &agent.Loop{
		Chat:   chatAdapter,
		Tools:  toolAdapter,
		Store:  newFileLoopStore(),
		Audit:  agentAuditAdapter{},
		Budget: budget,
	}
	auditLog("AGENT_LOOP_START", id.Name, fmt.Sprintf("plan=%s persona=%s mode=%s tools=%d turns=%d", p.ID, persona.ID, kp.Mode, len(allowed.order), budget.MaxTurns))
	res := loop.Run(r.Context(), p, nil)
	resp := &agentLoopHTTPResponse{LoopResult: res}
	if kpOn && keypointStepEnabled(kp, "review.verify") && strings.TrimSpace(res.Answer) != "" {
		reviewer := keypointStepModel(kp, "review.verify")
		if reviewer != "" {
			reviewText, backend, rerr := routeChat(reviewer, []Message{
				{Role: "system", Content: "你是复核模型。检查回答是否完成目标、是否存在明显事实或安全错误。先给结论（通过/需修改），再给不超过 3 条理由，不要重写全文。"},
				{Role: "user", Content: "目标：\n" + truncateCanvasText(req.Goal, 2000) + "\n\n--- 待复核回答 ---\n" + truncateCanvasText(res.Answer, 6000)},
			}, "agent-review")
			if rerr != nil {
				resp.ReviewError = rerr.Error()
				auditLog("AGENT_LOOP_REVIEW_FAIL", id.Name, fmt.Sprintf("plan=%s model=%s err=%v", p.ID, reviewer, rerr))
			} else if blocked := checkLoopOutbound(reviewText); blocked != nil {
				resp.ReviewError = "复核输出被出站防护拦截"
				auditLog("AGENT_LOOP_REVIEW_BLOCK", id.Name, fmt.Sprintf("plan=%s err=%v", p.ID, blocked))
			} else {
				resp.Review = reviewText
				resp.ReviewBackend = backend
				auditLog("AGENT_LOOP_REVIEW", id.Name, fmt.Sprintf("plan=%s model=%s backend=%s", p.ID, reviewer, backend))
			}
		}
	}
	kernel.WriteJSON(w, resp)
}

// agentLoopHTTPResponse 在保留 LoopResult 原有顶层字段的前提下追加复核结果。
type agentLoopHTTPResponse struct {
	*agent.LoopResult
	Review        string `json:"review,omitempty"`
	ReviewBackend string `json:"reviewBackend,omitempty"`
	ReviewError   string `json:"reviewError,omitempty"`
}

func handleAgentLoopResume(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	id, ok := identityFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req struct {
		PlanID string `json:"planId"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil || req.PlanID == "" {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "需要 planId"})
		return
	}
	store := newFileLoopStore()
	_, prog, err := store.Load(req.PlanID)
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	allowed := resolveLoopTools(nil)
	toolAdapter := &loopToolAdapter{id: id, allowed: allowed.names, names: allowed.order}
	resumeHint := ""
	if kp, ok := keypointChatPlan(currentPersona().ID); ok && keypointStepEnabled(kp, "persona.profile") {
		resumeHint = strings.TrimSpace(keypointPersonaHint(currentPersona().ID))
	}
	loop := &agent.Loop{
		Chat:   &loopChatAdapter{id: id, defs: toolAdapter.Defs(), SystemPrompt: resumeHint},
		Tools:  toolAdapter,
		Store:  store,
		Audit:  agentAuditAdapter{},
		Budget: agent.DefaultBudget(),
	}
	res, err := loop.Resume(r.Context(), req.PlanID)
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	auditLog("AGENT_LOOP_RESUME", id.Name, fmt.Sprintf("plan=%s turns=%d passed=%v", req.PlanID, prog.Turns, res.Passed))
	kernel.WriteJSON(w, res)
}

func handleAgentPlans(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	dir := filepath.Join(appDir(), "state", "plans")
	entries, err := os.ReadDir(dir)
	if err != nil {
		kernel.WriteJSON(w, map[string]interface{}{"plans": []interface{}{}, "count": 0})
		return
	}
	var items []map[string]interface{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		planID := strings.TrimSuffix(e.Name(), ".json")
		_, prog, err := newFileLoopStore().Load(planID)
		if err != nil {
			continue
		}
		items = append(items, map[string]interface{}{
			"planId":    planID,
			"turns":     prog.Turns,
			"toolCalls": prog.ToolCalls,
			"done":      prog.Done,
			"answer":    prog.Answer,
			"updatedAt": prog.UpdatedAt,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		return fmt.Sprint(items[i]["updatedAt"]) > fmt.Sprint(items[j]["updatedAt"])
	})
	kernel.WriteJSON(w, map[string]interface{}{"plans": items, "count": len(items)})
}

type loopToolSelection struct {
	names map[string]bool
	order []string
}

// resolveLoopTools 解析请求的工具清单：
//   - 未指定：默认只读集；
//   - 指定：逐个校验是否在 allowlist（内置/custom/已 pin MCP），未知直接忽略并审计；
//   - 始终受 tools_allowlist.go 约束，不做"请求即授权"。
func resolveLoopTools(requested []string) loopToolSelection {
	reg := toolAllowRegistry()
	list := requested
	if len(list) == 0 {
		list = agentLoopDefaultTools
	}
	out := loopToolSelection{names: make(map[string]bool)}
	var rejected []string
	for _, n := range list {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if _, ok := reg[n]; !ok {
			rejected = append(rejected, n)
			continue
		}
		if !out.names[n] {
			out.names[n] = true
			out.order = append(out.order, n)
		}
	}
	if len(rejected) > 0 {
		auditLog("AGENT_LOOP_TOOL_REJECT", "-", strings.Join(rejected, ","))
	}
	return out
}
