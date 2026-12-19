package main

// canvas_http.go —— 画布工作流管理端与智能体执行入口（v5.5.98）。
//   GET  /api/admin/canvas             画布列表 + 模板 + 可选节点元数据
//   POST /api/admin/canvas             保存/更新画布
//   POST /api/admin/canvas/validate    校验草稿画布
//   POST /api/admin/canvas/activate    激活/停用画布工作流
//   POST /api/admin/canvas/delete      删除画布
//   POST /api/admin/canvas/compile     只编译不执行（返回关键点计划 + agent.Plan）
//   POST /api/agent/canvas/run         编译并直接运行智能体（可 dryRun）

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

const canvasMaxBody = 128 << 10

func canvasTemplates() []CanvasFlow {
	return []CanvasFlow{
		{
			ID: "tpl-code-review", Name: "代码助手 + 复核", Persona: "developer",
			Description: "按输入长度分流：长需求走完整模型节点与复核；短问题走轻量分支。安全入站与职业提示始终在前。",
			Nodes: []CanvasNode{
				{ID: "start", Type: "trigger", Label: "开始", X: 40, Y: 170},
				{ID: "sec", Type: "keypoint", Keypoint: "security.inbound", Label: "入站安全（锁定）", X: 230, Y: 170},
				{ID: "persona", Type: "keypoint", Keypoint: "persona.profile", Label: "职业提示", X: 430, Y: 170},
				{ID: "cond", Type: "condition", Label: "需求是否较长", Config: map[string]string{"when": "len>=120"}, X: 630, Y: 170},
				{ID: "model-long", Type: "model", Label: "主力模型", Config: map[string]string{"note": "空=自动选择"}, X: 850, Y: 80},
				{ID: "model-short", Type: "model", Label: "轻量模型", Config: map[string]string{"note": "空=自动选择"}, X: 850, Y: 260},
				{ID: "agent", Type: "agent", AgentID: "code-assistant", Label: "代码助手", X: 1070, Y: 170},
				{ID: "review", Type: "review", Label: "复核验证", X: 1290, Y: 170},
			},
			Edges: []CanvasEdge{
				{From: "start", To: "sec"}, {From: "sec", To: "persona"}, {From: "persona", To: "cond"},
				{From: "cond", To: "model-long", Label: "true"}, {From: "cond", To: "model-short", Label: "false"},
				{From: "model-long", To: "agent"}, {From: "model-short", To: "agent"}, {From: "agent", To: "review"},
			},
		},
		{
			ID: "tpl-study-plan", Name: "学习任务拆解", Persona: "student",
			Description: "学生职业默认稳定档：职业提示 + 模型自动选择 + 摘要助手，适合把题目拆成可执行步骤。",
			Nodes: []CanvasNode{
				{ID: "start", Type: "trigger", Label: "开始", X: 50, Y: 150},
				{ID: "sec", Type: "keypoint", Keypoint: "security.inbound", Label: "入站安全（锁定）", X: 250, Y: 150},
				{ID: "persona", Type: "keypoint", Keypoint: "persona.profile", Label: "学生职业提示", X: 450, Y: 150},
				{ID: "model", Type: "model", Label: "模型自动选择", X: 650, Y: 150},
				{ID: "agent", Type: "agent", AgentID: "summarizer", Label: "摘要助手", X: 850, Y: 150},
			},
			Edges: []CanvasEdge{
				{From: "start", To: "sec"}, {From: "sec", To: "persona"}, {From: "persona", To: "model"}, {From: "model", To: "agent"},
			},
		},
		{
			ID: "tpl-system-check", Name: "系统巡检智能体", Persona: "developer",
			Description: "只读工具巡检：tars_status + tars_system_info，结果交给安全分析助手复核；写操作仍需单独授权。",
			Nodes: []CanvasNode{
				{ID: "start", Type: "trigger", Label: "开始", X: 40, Y: 160},
				{ID: "sec", Type: "keypoint", Keypoint: "security.inbound", Label: "入站安全（锁定）", X: 220, Y: 160},
				{ID: "t1", Type: "tool", Tool: "tars_status", Label: "读取运行状态", X: 420, Y: 160},
				{ID: "t2", Type: "tool", Tool: "tars_system_info", Label: "读取系统信息", X: 620, Y: 160},
				{ID: "agent", Type: "agent", AgentID: "security-analyst", Label: "安全分析助手", X: 820, Y: 160},
				{ID: "review", Type: "review", Label: "复核验证", X: 1020, Y: 160},
			},
			Edges: []CanvasEdge{
				{From: "start", To: "sec"}, {From: "sec", To: "t1"}, {From: "t1", To: "t2"}, {From: "t2", To: "agent"}, {From: "agent", To: "review"},
			},
		},
	}
}

func canvasToolsList() []string {
	reg := toolAllowRegistry()
	out := make([]string, 0, len(reg))
	for name := range reg {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func canvasAgentsList() []map[string]interface{} {
	out := []map[string]interface{}{
		{"id": "default", "name": "通用助手", "builtIn": true},
		{"id": "code-assistant", "name": "代码助手", "builtIn": true},
		{"id": "writing-assistant", "name": "写作助手", "builtIn": true},
		{"id": "security-analyst", "name": "安全分析", "builtIn": true},
		{"id": "data-analyst", "name": "数据分析", "builtIn": true},
		{"id": "translator", "name": "翻译助手", "builtIn": true},
		{"id": "summarizer", "name": "摘要助手", "builtIn": true},
	}
	for _, a := range customAgentList() {
		out = append(out, map[string]interface{}{"id": a.ID, "name": a.Name, "builtIn": false})
	}
	return out
}

func canvasModelsList() []string {
	cards := modelCatalog()
	out := make([]string, 0, len(cards))
	for _, c := range cards {
		if c.ID != "" {
			out = append(out, c.ID)
		}
	}
	return out
}

func handleCanvasGet(w http.ResponseWriter) {
	cfgSnap, flows := keypointConfigHTTP()
	personas := make([]map[string]interface{}, 0, len(builtInPersonas))
	for i := range builtInPersonas {
		p := &builtInPersonas[i]
		personas = append(personas, map[string]interface{}{"id": p.ID, "name": p.Name, "icon": p.Icon})
	}
	remoteAgents := []map[string]interface{}{}
	if collabEnabled() {
		if bus, err := getCollabBus(); err == nil {
			for _, c := range bus.ListRemoteClients() {
				remoteAgents = append(remoteAgents, map[string]interface{}{
					"agent": c.Agent, "name": c.Name, "skills": c.Skills,
					"online": c.Online, "revoked": c.Revoked, "pending": c.Pending, "running": c.Running,
				})
			}
		}
	}
	kernel.WriteJSON(w, map[string]interface{}{
		"ok": true, "moduleEnabled": moduleEnabledByID("keypointOrchestration"),
		"flows": flows, "active": cfgSnap.ActiveCanvas, "templates": canvasTemplates(),
		"keypoints": keypointRegistry, "agents": canvasAgentsList(), "tools": canvasToolsList(),
		"models": canvasModelsList(), "personas": personas,
		"modules": canvasModuleActionsList(), "plugins": canvasPluginList(),
		"remoteAgents": remoteAgents, "scheduleStatus": canvasScheduleStatus(),
		"collabEnabled": collabEnabled(),
	})
}

func handleCanvas(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		handleCanvasGet(w)
		return
	}
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var flow CanvasFlow
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, canvasMaxBody)).Decode(&flow); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	flow.ID = strings.TrimSpace(flow.ID)
	flow.Name = strings.TrimSpace(flow.Name)
	flow.Persona = strings.TrimSpace(flow.Persona)
	if flow.ID == "" {
		flow.ID = newCanvasFlowID()
	}
	valid := validateCanvasFlow(flow)
	if !valid.OK {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]interface{}{
			"ok": false, "error": "画布校验未通过", "validation": valid,
		})
		return
	}
	now := time.Now()
	cfgMu.Lock()
	existingIdx := -1
	for i := range cfg.Canvas.Flows {
		if cfg.Canvas.Flows[i].ID == flow.ID {
			existingIdx = i
			break
		}
	}
	if existingIdx < 0 && len(cfg.Canvas.Flows) >= canvasMaxFlows {
		cfgMu.Unlock()
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "画布数量已达上限（32）"})
		return
	}
	if existingIdx >= 0 {
		flow.Version = cfg.Canvas.Flows[existingIdx].Version + 1
	} else {
		flow.Version = 1
	}
	flow.UpdatedAt = now
	if existingIdx >= 0 {
		cfg.Canvas.Flows[existingIdx] = cloneCanvasFlow(flow)
	} else {
		cfg.Canvas.Flows = append(cfg.Canvas.Flows, cloneCanvasFlow(flow))
	}
	publishCfgLocked()
	cfgMu.Unlock()
	saveConfig()
	auditLog("CANVAS_SAVE", "admin", "flow="+flow.ID+" nodes="+itoaUint(uint64(len(flow.Nodes)))+" version="+itoaUint(uint64(flow.Version)))
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "success": true, "flow": flow, "validation": valid})
}

func handleCanvasValidate(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var flow CanvasFlow
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, canvasMaxBody)).Decode(&flow); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	valid := validateCanvasFlow(flow)
	kernel.WriteJSON(w, map[string]interface{}{"ok": valid.OK, "validation": valid})
}

func handleCanvasActivate(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	id := strings.TrimSpace(req.ID)
	_, flows := keypointConfigHTTP()
	if id != "" && findCanvasFlow(flows, id) == nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "画布不存在: " + id})
		return
	}
	cfgMu.Lock()
	cfg.Keypoint.ActiveCanvas = id
	publishCfgLocked()
	cfgMu.Unlock()
	saveConfig()
	auditLog("CANVAS_ACTIVATE", "admin", "flow="+pickStr(id, "none"))
	plan := resolveKeypointPlan("")
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "success": true, "active": id, "plan": plan})
}

func handleCanvasDelete(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "缺少画布 id"})
		return
	}
	cfgMu.Lock()
	out := make([]CanvasFlow, 0, len(cfg.Canvas.Flows))
	found := false
	for _, f := range cfg.Canvas.Flows {
		if f.ID == id {
			found = true
			continue
		}
		out = append(out, f)
	}
	if !found {
		cfgMu.Unlock()
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "画布不存在: " + id})
		return
	}
	cfg.Canvas.Flows = out
	if cfg.Keypoint.ActiveCanvas == id {
		cfg.Keypoint.ActiveCanvas = ""
	}
	publishCfgLocked()
	cfgMu.Unlock()
	saveConfig()
	auditLog("CANVAS_DELETE", "admin", "flow="+id)
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "success": true, "deleted": id})
}

// canvasFlowFromRequest 从 {id, flow} 中定位目标画布：草稿优先，其次存储中的 ID 或当前生效画布。
func canvasFlowFromRequest(id string, draft *CanvasFlow) (CanvasFlow, bool) {
	if draft != nil && (len(draft.Nodes) > 0 || draft.Name != "") {
		cp := cloneCanvasFlow(*draft)
		cp.ID = strings.TrimSpace(cp.ID)
		cp.Name = strings.TrimSpace(cp.Name)
		cp.Persona = strings.TrimSpace(cp.Persona)
		return cp, true
	}
	cfgSnap, flows := keypointConfigHTTP()
	id = strings.TrimSpace(id)
	if id == "" {
		id = cfgSnap.ActiveCanvas
	}
	if id == "" {
		return CanvasFlow{}, false
	}
	if f := findCanvasFlow(flows, id); f != nil {
		return cloneCanvasFlow(*f), true
	}
	return CanvasFlow{}, false
}

func handleCanvasCompile(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		ID      string      `json:"id"`
		Flow    *CanvasFlow `json:"flow"`
		Goal    string      `json:"goal"`
		Persona string      `json:"persona"`
		Model   string      `json:"model"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, canvasMaxBody)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	flow, ok := canvasFlowFromRequest(req.ID, req.Flow)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "未找到画布：请传 id、flow，或先激活一张画布"})
		return
	}
	compiled, valid := compileCanvasFlow(flow, strings.TrimSpace(req.Goal), strings.TrimSpace(req.Persona), strings.TrimSpace(req.Model))
	if !valid.OK {
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]interface{}{
			"ok": false, "error": "画布校验未通过", "validation": valid,
		})
		return
	}
	kernel.WriteJSON(w, map[string]interface{}{
		"ok": true, "dryRun": true, "compiled": compiled, "validation": valid,
	})
}

func handleCanvasRun(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	id, ok := identityFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req canvasRunRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	req.Goal = strings.TrimSpace(req.Goal)
	if len([]rune(req.Goal)) > 4000 {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "goal 过长（上限 4000 字）"})
		return
	}
	if req.Goal == "" && !req.DryRun {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "goal 不能为空"})
		return
	}
	flow, found := canvasFlowFromRequest(req.CanvasID, nil)
	if !found {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "画布不存在：请传 canvasId 或先激活一张画布"})
		return
	}
	valid := validateCanvasFlow(flow)
	if !valid.OK {
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]interface{}{
			"ok": false, "error": "画布校验未通过", "validation": valid,
		})
		return
	}
	if req.Goal != "" {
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
	compiled, valid := compileCanvasFlow(flow, req.Goal, strings.TrimSpace(req.Persona), strings.TrimSpace(req.Model))
	if !valid.OK {
		kernel.WriteJSONStatus(w, http.StatusUnprocessableEntity, map[string]interface{}{
			"ok": false, "error": "画布校验未通过", "validation": valid,
		})
		return
	}
	if !keypointStepEnabled(compiled.Keypoint, "agent.plan") {
		auditLog("CANVAS_RUN_REJECT", id.Name, "flow="+flow.ID+" reason=agent.plan_disabled")
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]interface{}{
			"ok": false, "error": "关键点 agent.plan 已关闭，不能运行画布智能体",
			"hint": "到 /api/admin/keypoints 重新启用 agent.plan 或重置关键点配置",
		})
		return
	}
	if req.DryRun {
		kernel.WriteJSON(w, map[string]interface{}{
			"ok": true, "dryRun": true, "canvasId": flow.ID, "compiled": compiled,
		})
		return
	}
	out := runCanvasCompiled(r.Context(), id, compiled, req)
	if out.StageError != "" {
		kernel.WriteJSONStatus(w, http.StatusBadGateway, map[string]interface{}{
			"ok": false, "dryRun": false, "canvasId": flow.ID, "error": out.StageError,
			"compiled": compiled, "result": out.Result, "stages": out.Stages,
		})
		return
	}
	resp := map[string]interface{}{
		"ok": true, "dryRun": false, "canvasId": flow.ID,
		"compiled": compiled, "result": out.Result, "stages": out.Stages,
	}
	if out.Output != "" {
		resp["output"] = out.Output
	}
	if out.Review != "" {
		resp["review"] = out.Review
	}
	if out.ReviewBackend != "" {
		resp["reviewBackend"] = out.ReviewBackend
	}
	if out.ReviewError != "" {
		resp["reviewError"] = out.ReviewError
	}
	if out.SkippedReview {
		resp["skippedReview"] = true
	}
	kernel.WriteJSON(w, resp)
}
