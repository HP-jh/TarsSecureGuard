package main

// canvas_flow.go —— v5.5.97 画布工作流：校验、路径线性化、编译为智能体计划。
//
// 画布不是"只画不跑"的示意图：保存后的节点图会被编译成 agent.Plan 并直接交给
// agent.Loop 执行，工具调用仍经过原有白名单/守门人，安全关键点不可被画布禁用。

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/HP-jh/TarsSecureGuard/internal/agent"
)

const (
	canvasMaxNodes  = 32
	canvasMaxEdges  = 64
	canvasMaxFlows  = 32
	canvasMaxConfig = 16
)

var canvasNodeTypes = map[string]bool{
	"trigger": true, "keypoint": true, "model": true, "agent": true,
	"tool": true, "condition": true, "review": true, "note": true,
}

// CanvasValidation 校验结果（同时作为 /validate 与 /compile 的返回结构）。
type CanvasValidation struct {
	OK        bool     `json:"ok"`
	Errors    []string `json:"errors,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
	NodeCount int      `json:"nodeCount"`
	EdgeCount int      `json:"edgeCount"`
	Order     []string `json:"order,omitempty"`
}

func isSafeCanvasID(s string) bool {
	if s == "" || len(s) > 48 {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func newCanvasFlowID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err == nil {
		return "flow-" + hex.EncodeToString(b)
	}
	return "flow-" + strconv.FormatInt(time.Now().UnixNano(), 36)
}

// canvasBuiltinAgents 与 handleAgentList 的内置清单保持一致。
var canvasBuiltinAgents = map[string]bool{
	"default": true, "code-assistant": true, "writing-assistant": true,
	"security-analyst": true, "data-analyst": true, "translator": true, "summarizer": true,
}

func canvasAgentKnown(id string) bool {
	if id == "" || canvasBuiltinAgents[id] {
		return true
	}
	_, ok := findCustomAgentPrompt(id)
	return ok
}

func canvasPersonaKnown(id string) bool {
	return id == "" || personaByID(id) != nil
}

// validateCanvasCondition 校验条件表达式；支持 always/never/persona:/contains:/len 比较。
func validateCanvasCondition(when string) error {
	w := strings.TrimSpace(when)
	if w == "" || w == "always" || w == "never" {
		return nil
	}
	if strings.HasPrefix(w, "contains:") {
		v := strings.TrimSpace(strings.TrimPrefix(w, "contains:"))
		if v == "" || utf8.RuneCountInString(v) > 80 {
			return errors.New("contains 条件需要一个 1-80 字的匹配文本")
		}
		return nil
	}
	if strings.HasPrefix(w, "persona:") {
		id := strings.TrimSpace(strings.TrimPrefix(w, "persona:"))
		if personaByID(id) == nil {
			return errors.New("persona 条件引用了未知职业: " + id)
		}
		return nil
	}
	for _, p := range []string{"len>=", "len<=", "len>", "len<"} {
		if strings.HasPrefix(w, p) {
			n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(w, p)))
			if err != nil || n < 1 || n > 100000 {
				return errors.New("len 条件阈值需为 1-100000 的整数")
			}
			return nil
		}
	}
	return errors.New("when 只支持 always / never / persona:<id> / contains:<文本> / len>=N（以及 <= > <）")
}

// evalCanvasCondition 在运行时求值条件表达式；非法表达式返回 false。
func evalCanvasCondition(when, goal, personaID string) bool {
	w := strings.TrimSpace(when)
	if w == "" || w == "always" {
		return true
	}
	if w == "never" {
		return false
	}
	if strings.HasPrefix(w, "contains:") {
		v := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(w, "contains:")))
		return v != "" && strings.Contains(strings.ToLower(goal), v)
	}
	if strings.HasPrefix(w, "persona:") {
		return strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(w, "persona:")), personaID)
	}
	n := utf8.RuneCountInString(goal)
	for _, p := range []string{"len>=", "len<=", "len>", "len<"} {
		if !strings.HasPrefix(w, p) {
			continue
		}
		v, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(w, p)))
		if err != nil {
			return false
		}
		switch p {
		case "len>=":
			return n >= v
		case "len<=":
			return n <= v
		case "len>":
			return n > v
		case "len<":
			return n < v
		}
	}
	return false
}

// validateCanvasFlow 全量校验一张画布；返回人类可读错误列表，空表示通过。
func validateCanvasFlow(flow CanvasFlow) CanvasValidation {
	v := CanvasValidation{NodeCount: len(flow.Nodes), EdgeCount: len(flow.Edges)}
	addErr := func(msg string) { v.Errors = append(v.Errors, msg) }
	addWarn := func(msg string) { v.Warnings = append(v.Warnings, msg) }
	if strings.TrimSpace(flow.Name) == "" || utf8.RuneCountInString(flow.Name) > 120 {
		addErr("画布名称必填，且不超过 120 字")
	}
	if len(flow.Description) > 1000 {
		addErr("画布描述不超过 1000 字")
	}
	if flow.ID != "" && !isSafeCanvasID(flow.ID) {
		addErr("画布 ID 只能包含字母/数字/-/_，最长 48 字符")
	}
	if !canvasPersonaKnown(flow.Persona) {
		addErr("画布归属职业不存在: " + flow.Persona)
	}
	if len(flow.Nodes) == 0 {
		addErr("画布至少需要 1 个节点")
	}
	if len(flow.Nodes) > canvasMaxNodes {
		addErr("画布节点超过上限 " + strconv.Itoa(canvasMaxNodes))
	}
	if len(flow.Edges) > canvasMaxEdges {
		addErr("画布连线超过上限 " + strconv.Itoa(canvasMaxEdges))
	}

	nodeByID := map[string]CanvasNode{}
	triggerID := ""
	triggerCount := 0
	for i, n := range flow.Nodes {
		id := strings.TrimSpace(n.ID)
		if !isSafeCanvasID(id) {
			addErr("第 " + strconv.Itoa(i+1) + " 个节点 ID 为空或含非法字符")
			continue
		}
		if _, dup := nodeByID[id]; dup {
			addErr("节点 ID 重复: " + id)
			continue
		}
		label := n.Label
		if utf8.RuneCountInString(label) > 120 {
			addErr("节点 " + id + " 的标签超过 120 字")
		}
		if !canvasNodeTypes[n.Type] {
			addErr("节点 " + id + " 类型不支持: " + n.Type)
			continue
		}
		if len(n.Config) > canvasMaxConfig {
			addErr("节点 " + id + " 配置项超过上限 " + strconv.Itoa(canvasMaxConfig))
		}
		for ck, cv := range n.Config {
			if strings.TrimSpace(ck) == "" || len(ck) > 48 || utf8.RuneCountInString(cv) > 400 || strings.ContainsAny(ck, "\r\n\t\x00") || strings.ContainsAny(cv, "\r\x00") {
				addErr("节点 " + id + " 的配置 " + ck + " 过长或含控制字符")
				break
			}
		}
		if n.X < -100000 || n.X > 100000 || n.Y < -100000 || n.Y > 100000 {
			addErr("节点 " + id + " 坐标超出允许范围")
		}
		switch n.Type {
		case "trigger":
			triggerCount++
			triggerID = id
		case "keypoint":
			if _, ok := keypointByID(n.Keypoint); !ok {
				addErr("节点 " + id + " 引用了未知关键点: " + n.Keypoint)
			}
			if en, ok := n.Config["enabled"]; ok {
				if strings.ToLower(strings.TrimSpace(en)) != "true" && strings.ToLower(strings.TrimSpace(en)) != "false" {
					addErr("节点 " + id + " 的 enabled 只能是 true/false")
				}
			}
			if st := strings.ToLower(strings.TrimSpace(n.Config["strategy"])); st != "" && !validGatewayPolicyMode(st) {
				addErr("节点 " + id + " 的 strategy 只能是 speed / balanced / stability")
			}
			if st := strings.ToLower(strings.TrimSpace(n.Config["mode"])); st != "" && !validGatewayPolicyMode(st) {
				addErr("节点 " + id + " 的 mode 只能是 speed / balanced / stability")
			}
		case "model":
			if len(n.Model) > 128 || strings.ContainsAny(n.Model, "\r\n\t") {
				addErr("节点 " + id + " 的模型名过长或含控制字符")
			}
		case "agent":
			if len(n.AgentID) > 64 || strings.ContainsAny(n.AgentID, "\r\n\t ") {
				addErr("节点 " + id + " 的智能体 ID 非法")
			} else if !canvasAgentKnown(n.AgentID) {
				addErr("节点 " + id + " 引用了未知智能体: " + n.AgentID)
			}
			for _, lk := range []string{"maxTurns", "maxToolCalls"} {
				if lv, ok := n.Config[lk]; ok {
					iv, err := strconv.Atoi(strings.TrimSpace(lv))
					if err != nil || iv < 1 || iv > 32 {
						addErr("节点 " + id + " 的 " + lk + " 需为 1-32 的整数")
					}
				}
			}
		case "tool":
			if strings.TrimSpace(n.Tool) == "" {
				addErr("节点 " + id + " 必须指定工具名")
			} else if _, ok := toolAllowRegistry()[strings.TrimSpace(n.Tool)]; !ok {
				addErr("节点 " + id + " 引用了未知或未授权工具: " + n.Tool)
			}
		case "condition":
			if err := validateCanvasCondition(n.Config["when"]); err != nil {
				addErr("节点 " + id + " 条件非法: " + err.Error())
			}
		case "review":
			if len(n.Model) > 128 || strings.ContainsAny(n.Model, "\r\n\t") {
				addErr("节点 " + id + " 的复核模型过长或含控制字符")
			}
			if en, ok := n.Config["enabled"]; ok {
				if strings.ToLower(strings.TrimSpace(en)) != "true" && strings.ToLower(strings.TrimSpace(en)) != "false" {
					addErr("节点 " + id + " 的 enabled 只能是 true/false")
				}
			}
		}
		nodeByID[id] = n
	}
	if triggerCount != 1 {
		addErr("画布必须且只能有 1 个 trigger 节点（当前 " + strconv.Itoa(triggerCount) + " 个）")
	}
	if triggerCount == 1 && triggerID == "" {
		addErr("trigger 节点 ID 非法")
	}

	outEdges := map[string][]CanvasEdge{}
	inDeg := map[string]int{}
	edgeSeen := map[string]bool{}
	for i, e := range flow.Edges {
		from, to := strings.TrimSpace(e.From), strings.TrimSpace(e.To)
		if _, ok := nodeByID[from]; !ok {
			addErr("第 " + strconv.Itoa(i+1) + " 条边起点不存在: " + from)
			continue
		}
		if _, ok := nodeByID[to]; !ok {
			addErr("第 " + strconv.Itoa(i+1) + " 条边终点不存在: " + to)
			continue
		}
		if from == to {
			addErr("节点不能连向自己: " + from)
			continue
		}
		label := strings.ToLower(strings.TrimSpace(e.Label))
		if label != "" && label != "true" && label != "false" {
			addErr("第 " + strconv.Itoa(i+1) + " 条边标签只能是 true/false")
			continue
		}
		key := from + "\x00" + to + "\x00" + label
		if edgeSeen[key] {
			addErr("重复连线: " + from + " -> " + to)
			continue
		}
		edgeSeen[key] = true
		outEdges[from] = append(outEdges[from], CanvasEdge{From: from, To: to, Label: label})
		inDeg[to]++
	}
	for id, n := range nodeByID {
		edges := outEdges[id]
		switch n.Type {
		case "trigger":
			if inDeg[id] != 0 {
				addErr("trigger 节点 " + id + " 不能有入边")
			}
			if len(edges) != 1 {
				addErr("trigger 节点 " + id + " 必须正好有 1 条出边")
			}
		case "condition":
			if len(edges) != 2 {
				addErr("条件节点 " + id + " 必须正好有 2 条出边（true / false）")
			} else {
				labels := map[string]bool{}
				for _, e := range edges {
					labels[e.Label] = true
				}
				if !labels["true"] || !labels["false"] {
					addErr("条件节点 " + id + " 的两条出边必须分别标记为 true 和 false")
				} else if edges[0].To == edges[1].To {
					addWarn("条件节点 " + id + " 的 true/false 分支指向同一节点")
				}
			}
		default:
			if len(edges) > 1 {
				addErr("节点 " + id + " 只能有 1 条出边（如需分支请使用 condition 节点）")
			}
		}
	}

	// 环检测（DFS 三色）
	color := map[string]int{}
	var visit func(string) bool
	visit = func(id string) bool {
		color[id] = 1
		for _, e := range outEdges[id] {
			if color[e.To] == 1 {
				return true
			}
			if color[e.To] == 0 && visit(e.To) {
				return true
			}
		}
		color[id] = 2
		return false
	}
	if triggerID != "" {
		if visit(triggerID) {
			addErr("画布存在环：工作流必须是有向无环图")
		}
	}
	for id := range nodeByID {
		if color[id] == 0 && visit(id) {
			addErr("画布存在环：工作流必须是有向无环图")
			break
		}
	}

	// 可达性 + 至少一个可执行节点
	if triggerID != "" {
		reach := map[string]bool{triggerID: true}
		queue := []string{triggerID}
		actionReachable := false
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if cur != triggerID {
				n := nodeByID[cur]
				if n.Type == "keypoint" || n.Type == "model" || n.Type == "agent" || n.Type == "tool" || n.Type == "review" {
					actionReachable = true
				}
			}
			for _, e := range outEdges[cur] {
				if !reach[e.To] {
					reach[e.To] = true
					queue = append(queue, e.To)
				}
			}
		}
		for id, n := range nodeByID {
			if !reach[id] && n.Type != "note" {
				addErr("节点 " + id + " 从 trigger 不可达")
			}
		}
		if !actionReachable {
			addErr("从 trigger 出发至少需要到达一个可执行节点（关键点/模型/智能体/工具/复核）")
		}
	}

	v.OK = len(v.Errors) == 0
	if v.OK {
		for _, n := range canvasLinearPath(flow, "", flow.Persona) {
			v.Order = append(v.Order, n.ID)
		}
	}
	return v
}

// canvasLinearPath 按一条确定性路径走图：condition 选 true 分支，其余取唯一下一条边。
func canvasLinearPath(flow CanvasFlow, goal, personaID string) []CanvasNode {
	byID := map[string]CanvasNode{}
	for _, n := range flow.Nodes {
		byID[n.ID] = n
	}
	out := map[string][]CanvasEdge{}
	trigger := ""
	for _, n := range flow.Nodes {
		if n.Type == "trigger" {
			trigger = n.ID
			break
		}
	}
	for _, e := range flow.Edges {
		out[e.From] = append(out[e.From], e)
	}
	var path []CanvasNode
	seen := map[string]bool{}
	cur := trigger
	for cur != "" && !seen[cur] {
		n, ok := byID[cur]
		if !ok {
			break
		}
		seen[cur] = true
		path = append(path, n)
		edges := out[cur]
		if len(edges) == 0 {
			break
		}
		next := ""
		if n.Type == "condition" {
			want := "false"
			when := n.Config["when"]
			if strings.TrimSpace(when) == "" {
				// 预览（goal 为空）默认走 true 分支
				want = "true"
			} else if evalCanvasCondition(when, goal, personaID) {
				want = "true"
			}
			for _, e := range edges {
				if strings.ToLower(strings.TrimSpace(e.Label)) == want {
					next = e.To
					break
				}
			}
		} else {
			next = edges[0].To
		}
		cur = next
	}
	return path
}

// canvasCompiled 画布编译后的可执行计划。
type canvasCompiled struct {
	FlowID        string       `json:"flowId"`
	FlowName      string       `json:"flowName"`
	Persona       string       `json:"persona"`
	AgentID       string       `json:"agentId,omitempty"`
	AgentPrompt   string       `json:"agentPrompt,omitempty"`
	Model         string       `json:"model,omitempty"`
	Reviewer      string       `json:"reviewer,omitempty"`
	ReviewEnabled bool         `json:"reviewEnabled"`
	ReviewPrompt  string       `json:"-"`
	Tools         []string     `json:"tools"`
	NodeIDs       []string     `json:"nodeIds,omitempty"`
	Path          []string     `json:"path,omitempty"`
	MaxTurns      int          `json:"maxTurns"`
	MaxToolCalls  int          `json:"maxToolCalls"`
	Keypoint      KeypointPlan `json:"keypoint"`
	AgentPlan     agent.Plan   `json:"agentPlan"`
	Warnings      []string     `json:"warnings,omitempty"`
}

func canvasDefaultAgentForPersona(personaID string) string {
	switch personaID {
	case "developer":
		return "code-assistant"
	case "writer":
		return "writing-assistant"
	default:
		return ""
	}
}

func canvasClampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// compileCanvasFlow 将已保存/草稿画布编译为关键点计划 + agent.Plan。
// personaOverride/requestModel 为空时分别使用画布归属/模型库/职业默认。
func compileCanvasFlow(flow CanvasFlow, goal, personaOverride, requestModel string) (canvasCompiled, CanvasValidation) {
	valid := validateCanvasFlow(flow)
	out := canvasCompiled{FlowID: flow.ID, FlowName: flow.Name}
	if !valid.OK {
		return out, valid
	}
	pid := strings.TrimSpace(personaOverride)
	if pid == "" && flow.Persona != "" {
		pid = flow.Persona
	}
	if pid == "" {
		pid = currentPersona().ID
	}
	if personaByID(pid) == nil {
		pid = "general"
	}
	out.Persona = pid
	plan := resolveKeypointPlanWith(pid, &flow)
	out.Keypoint = plan
	if goal == "" {
		goal = "（画布预览）"
	}

	path := canvasLinearPath(flow, goal, pid)
	agentID := ""
	canvasModel := ""
	reviewer := ""
	reviewEnabled := false
	reviewPrompt := ""
	var tools []string
	seenTool := map[string]bool{}
	maxTurnsOverride, maxToolOverride := 0, 0
	var steps []agent.Step
	for _, n := range path {
		out.NodeIDs = append(out.NodeIDs, n.ID)
		if n.Label != "" {
			out.Path = append(out.Path, n.Label)
		} else {
			out.Path = append(out.Path, n.Type+":"+n.ID)
		}
		var title string
		switch n.Type {
		case "trigger":
			continue
		case "keypoint":
			def, _ := keypointByID(n.Keypoint)
			title = "关键点：" + def.Name
		case "model":
			canvasModel = strings.TrimSpace(n.Model)
			if canvasModel == "" {
				canvasModel = ""
				title = "模型：自动选择"
			} else {
				title = "模型：" + canvasModel
			}
		case "agent":
			if strings.TrimSpace(n.AgentID) != "" {
				agentID = strings.TrimSpace(n.AgentID)
				title = "智能体：" + agentName(agentID)
			} else {
				title = "智能体：按职业默认"
			}
			if v, err := strconv.Atoi(strings.TrimSpace(n.Config["maxTurns"])); err == nil {
				maxTurnsOverride = v
			}
			if v, err := strconv.Atoi(strings.TrimSpace(n.Config["maxToolCalls"])); err == nil {
				maxToolOverride = v
			}
		case "tool":
			t := strings.TrimSpace(n.Tool)
			if t != "" && !seenTool[t] {
				seenTool[t] = true
				tools = append(tools, t)
			}
			title = "工具：" + t
		case "condition":
			title = "分支条件：" + pickStr(strings.TrimSpace(n.Config["when"]), "always")
		case "review":
			if strings.ToLower(strings.TrimSpace(n.Config["enabled"])) != "false" {
				reviewEnabled = true
			}
			if m := strings.TrimSpace(n.Model); m != "" {
				reviewer = m
			}
			reviewPrompt = n.Config["prompt"]
			title = "复核：" + pickStr(reviewer, "自动选择复核模型")
		case "note":
			if n.Label != "" {
				title = "备注：" + n.Label
			} else {
				continue
			}
		}
		if len(steps) < agent.MaxSteps {
			steps = append(steps, agent.Step{ID: n.ID, Kind: agent.KindNote, Title: truncateCanvasText(title, 120)})
		}
	}
	if !reviewEnabled && keypointStepEnabled(plan, "review.verify") {
		reviewEnabled = true
	}
	if reviewer == "" {
		reviewer = plan.ReviewerModel
	}
	if reviewEnabled && reviewer == "" {
		out.Warnings = append(out.Warnings, "复核节点未配置模型且模型库无复核模型，运行时将跳过复核")
	}
	out.Reviewer = reviewer
	out.ReviewEnabled = reviewEnabled
	out.ReviewPrompt = reviewPrompt
	if agentID == "" {
		agentID = canvasDefaultAgentForPersona(pid)
	}
	out.AgentID = agentID
	agentPrompt := ""
	if agentID != "" {
		agentPrompt = strings.TrimSpace(getAgentPrompt(agentID))
	}
	if keypointStepEnabled(plan, "persona.profile") {
		if hint := strings.TrimSpace(keypointPersonaHint(pid)); hint != "" {
			if agentPrompt != "" {
				agentPrompt += "\n\n" + hint
			} else {
				agentPrompt = hint
			}
		}
	}
	out.AgentPrompt = agentPrompt

	// 模型优先级：画布显式 model 节点 > 请求显式模型 > model.select 关键点选择的就绪模型。
	selected := ""
	if canvasModel != "" {
		selected = canvasModel
	} else if strings.TrimSpace(requestModel) != "" && !strings.EqualFold(strings.TrimSpace(requestModel), "auto") {
		selected = strings.TrimSpace(requestModel)
	} else if keypointStepEnabled(plan, "model.select") {
		selected = keypointStepModel(plan, "model.select")
	}
	out.Model = selected
	out.Tools = tools

	profile := plan.Profile
	out.MaxTurns = canvasClampInt(profile.MaxSteps, 1, agent.MaxSteps)
	out.MaxToolCalls = canvasClampInt(profile.ToolBudget, 1, 32)
	if maxTurnsOverride > 0 {
		out.MaxTurns = canvasClampInt(maxTurnsOverride, 1, agent.MaxSteps)
	}
	if maxToolOverride > 0 {
		out.MaxToolCalls = canvasClampInt(maxToolOverride, 1, 32)
	}
	if len(steps) == 0 {
		// 校验已保证至少一个可执行节点；这里只是兜底，保持计划可读。
		steps = append(steps, agent.Step{ID: "canvas", Kind: agent.KindNote, Title: "画布工作流"})
	}
	out.AgentPlan = agent.Plan{
		ID: agent.NewID(), Goal: goal, Planner: "canvas:" + pickStr(flow.ID, "draft"),
		Steps: steps, Warnings: append([]string(nil), valid.Warnings...), CreatedAt: time.Now(),
	}
	out.Warnings = append(out.Warnings, valid.Warnings...)
	out.Warnings = append(out.Warnings, plan.Warnings...)
	return out, valid
}

func truncateCanvasText(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

// canvasRunRequest 画布运行入参。
type canvasRunRequest struct {
	CanvasID     string `json:"canvasId"`
	Goal         string `json:"goal"`
	Model        string `json:"model"`
	Persona      string `json:"persona"`
	MaxTurns     int    `json:"maxTurns"`
	MaxToolCalls int    `json:"maxToolCalls"`
	TimeoutSec   int    `json:"timeoutSec"`
	DryRun       bool   `json:"dryRun"`
}

// canvasRunOutcome 运行结果（不直接依赖 HTTP）。
type canvasRunOutcome struct {
	Compiled      canvasCompiled    `json:"compiled"`
	Result        *agent.LoopResult `json:"result,omitempty"`
	Review        string            `json:"review,omitempty"`
	ReviewBackend string            `json:"reviewBackend,omitempty"`
	ReviewError   string            `json:"reviewError,omitempty"`
	SkippedReview bool              `json:"skippedReview,omitempty"`
}

// runCanvasCompiled 执行编译后的画布（调用点已完成安全链与权限校验）。
func runCanvasCompiled(ctx context.Context, id Identity, compiled canvasCompiled, req canvasRunRequest) canvasRunOutcome {
	out := canvasRunOutcome{Compiled: compiled}
	if req.DryRun {
		return out
	}
	toolNames := compiled.Tools
	if len(toolNames) == 0 {
		toolNames = nil
	}
	allowed := resolveLoopTools(toolNames)
	toolAdapter := &loopToolAdapter{id: id, allowed: allowed.names, names: allowed.order}
	chatAdapter := &loopChatAdapter{id: id, model: compiled.Model, defs: toolAdapter.Defs(), SystemPrompt: compiled.AgentPrompt}
	budget := agent.DefaultBudget()
	budget.MaxTurns = canvasClampInt(pickPositive(req.MaxTurns, compiled.MaxTurns), 1, agent.MaxSteps)
	budget.MaxToolCalls = canvasClampInt(pickPositive(req.MaxToolCalls, compiled.MaxToolCalls), 1, 32)
	if req.TimeoutSec > 0 && req.TimeoutSec <= 900 {
		budget.TotalTimeout = time.Duration(req.TimeoutSec) * time.Second
	}
	plan := compiled.AgentPlan
	loop := &agent.Loop{
		Chat: chatAdapter, Tools: toolAdapter, Store: newFileLoopStore(),
		Audit: agentAuditAdapter{}, Budget: budget,
	}
	res := loop.Run(ctx, &plan, nil)
	out.Result = res
	auditLog("CANVAS_RUN", id.Name, "flow="+compiled.FlowID+" persona="+compiled.Persona+" model="+pickStr(compiled.Model, "auto")+" turns="+strconv.Itoa(res.Turns)+" passed="+strconv.FormatBool(res.Passed))

	if compiled.ReviewEnabled && res.Answer != "" {
		if compiled.Reviewer == "" {
			out.SkippedReview = true
			out.ReviewError = "未配置复核模型，已跳过复核"
		} else {
			sys := "你是复核模型。检查回答是否完成目标、是否存在明显事实或安全错误。先给结论（通过/需修改），再给不超过 3 条理由，不要重写全文。"
			if strings.TrimSpace(compiled.ReviewPrompt) != "" {
				sys = strings.TrimSpace(compiled.ReviewPrompt)
			}
			user := "目标：\n" + truncateCanvasText(req.Goal, 2000) + "\n\n--- 待复核回答 ---\n" + truncateCanvasText(res.Answer, 6000)
			reviewText, backend, err := routeChat(compiled.Reviewer, []Message{
				{Role: "system", Content: sys}, {Role: "user", Content: user},
			}, "canvas-review")
			if err != nil {
				out.ReviewError = err.Error()
				auditLog("CANVAS_REVIEW_FAIL", id.Name, "flow="+compiled.FlowID+" model="+compiled.Reviewer+" err="+truncateCanvasText(err.Error(), 160))
			} else if blocked := checkLoopOutbound(reviewText); blocked != nil {
				out.ReviewError = "复核输出被出站防护拦截"
				auditLog("CANVAS_REVIEW_BLOCK", id.Name, "flow="+compiled.FlowID+" err="+blocked.Error())
			} else {
				out.Review = reviewText
				out.ReviewBackend = backend
			}
		}
	}
	return out
}

func pickPositive(v, fallback int) int {
	if v > 0 {
		return v
	}
	return fallback
}
