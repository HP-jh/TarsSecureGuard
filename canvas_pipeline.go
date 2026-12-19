package main

// canvas_pipeline.go —— v5.5.98 画布阶段流水线运行时：
// 按路径顺序执行 module / plugin / collab / agent 阶段，前一阶段输出进入下一阶段上下文，
// 工具调用继续走 loopToolAdapter 的策略预检、白名单、守门人与出站防护。

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/HP-jh/TarsSecureGuard/internal/agent"
)

// canvasStage 是编译后的一个可执行阶段。
type canvasStage struct {
	ID          string            `json:"id"`
	Type        string            `json:"type"` // module | plugin | collab | agent
	Label       string            `json:"label,omitempty"`
	Module      string            `json:"module,omitempty"`
	Action      string            `json:"action,omitempty"`
	Plugin      string            `json:"plugin,omitempty"`
	AgentID     string            `json:"agentId,omitempty"`
	RemoteAgent string            `json:"remoteAgent,omitempty"`
	Skill       string            `json:"skill,omitempty"`
	Input       string            `json:"input,omitempty"`
	Config      map[string]string `json:"config,omitempty"`
}

// canvasStageResult 是单个阶段的执行结果（用于 UI/审计可见性）。
type canvasStageResult struct {
	NodeID     string `json:"nodeId"`
	Type       string `json:"type"`
	Label      string `json:"label,omitempty"`
	Target     string `json:"target,omitempty"`
	Status     string `json:"status"`
	Output     string `json:"output,omitempty"`
	Error      string `json:"error,omitempty"`
	TaskID     string `json:"taskId,omitempty"`
	DurationMs int64  `json:"durationMs"`
}

func canvasStageLabel(st canvasStage) string {
	if strings.TrimSpace(st.Label) != "" {
		return st.Label
	}
	switch st.Type {
	case "module":
		return st.Module + "." + st.Action
	case "plugin":
		return st.Plugin + "." + st.Action
	case "collab":
		return "collab:" + st.RemoteAgent
	case "agent":
		return "agent:" + pickStr(st.AgentID, "default")
	}
	return st.ID
}

func canvasRenderStageInput(tpl, goal, prev string, parts []string) string {
	if strings.TrimSpace(tpl) == "" {
		return prev
	}
	in := tpl
	in = strings.ReplaceAll(in, "{{goal}}", goal)
	in = strings.ReplaceAll(in, "{{prev}}", prev)
	in = strings.ReplaceAll(in, "{{context}}", strings.Join(parts, "\n\n"))
	return in
}

func isCanvasCollabAgent(agent string) bool {
	agent = strings.TrimSpace(agent)
	if agent == "" || len(agent) > 128 {
		return false
	}
	parts := strings.Split(agent, ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return false
	}
	for _, p := range parts {
		if strings.ContainsAny(p, "/\\ \t\n\r\x00") {
			return false
		}
	}
	return true
}

func canvasCollabClientKnown(agent string) (known, online bool) {
	if !collabEnabled() {
		return false, false
	}
	bus, err := getCollabBus()
	if err != nil {
		return false, false
	}
	for _, c := range bus.ListRemoteClients() {
		if c.Agent == agent {
			return true, c.Online && !c.Revoked
		}
	}
	return false, false
}

func runCanvasCollabStage(ctx context.Context, flowID string, st canvasStage, inputText, goal string) (string, string, error) {
	if !collabEnabled() {
		return "", "", errors.New("跨客户端协作面未启用（state/collab-policy.json enabled=false）")
	}
	waitSeconds := canvasCfgInt(st.Config, "waitSeconds", 60, 0, 300)
	if utf8.RuneCountInString(inputText) > 16000 {
		return "", "", errors.New("跨端任务负载超过 16000 字上限")
	}
	bus, err := getCollabBus()
	if err != nil {
		return "", "", err
	}
	priv, err := loadMeshKey()
	if err != nil {
		return "", "", err
	}
	if !isSafeCanvasID(flowID) {
		flowID = "draft"
	}
	from := "gateway:canvas-" + flowID
	intent := strings.TrimSpace(st.Config["intent"])
	if intent == "" {
		intent = truncateCanvasText(strings.TrimSpace(goal), 120)
	}
	if intent == "" {
		intent = "画布跨端任务"
	}
	if utf8.RuneCountInString(intent) > 500 {
		intent = truncateCanvasText(intent, 500)
	}
	ttlSec := waitSeconds + 10
	if ttlSec > 300 {
		ttlSec = 300
	}
	if waitSeconds == 0 {
		ttlSec = 120
	}
	task, err := dispatchRemoteTask(priv, bus, from, st.RemoteAgent, st.Skill, intent, inputText,
		time.Duration(ttlSec)*time.Second)
	if err != nil {
		return "", "", err
	}
	auditLog("CANVAS_COLLAB_DISPATCH", from, "task="+task.ID+" to="+task.To+" skill="+task.Skill)
	if waitSeconds == 0 {
		return "任务已排队：" + task.ID, task.ID, nil
	}
	wctx, cancel := context.WithTimeout(ctx, time.Duration(waitSeconds)*time.Second)
	defer cancel()
	final, werr := bus.WaitRemoteTask(wctx, task.ID)
	if werr != nil {
		if errors.Is(werr, context.DeadlineExceeded) || errors.Is(werr, context.Canceled) {
			return "", task.ID, errors.New("跨端任务 " + task.ID + " 等待超时或已取消（可稍后用 /api/collab/tasks?id=" + task.ID + " 查询）")
		}
		return "", task.ID, werr
	}
	if final.Status != "completed" {
		msg := strings.TrimSpace(final.Error)
		if msg == "" {
			msg = "任务状态 " + final.Status
		}
		return "", final.ID, errors.New(msg)
	}
	return final.Result, final.ID, nil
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
	Compiled      canvasCompiled      `json:"compiled"`
	Result        *agent.LoopResult   `json:"result,omitempty"`
	Output        string              `json:"output,omitempty"`
	Stages        []canvasStageResult `json:"stages,omitempty"`
	StageError    string              `json:"stageError,omitempty"`
	Review        string              `json:"review,omitempty"`
	ReviewBackend string              `json:"reviewBackend,omitempty"`
	ReviewError   string              `json:"reviewError,omitempty"`
	SkippedReview bool                `json:"skippedReview,omitempty"`
}

func canvasStageContextEntry(st canvasStage, output string) string {
	if strings.TrimSpace(output) == "" {
		return ""
	}
	return "[" + canvasStageLabel(st) + "]\n" + truncateCanvasText(output, 8000)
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
	budget := agent.DefaultBudget()
	budget.MaxTurns = canvasClampInt(pickPositive(req.MaxTurns, compiled.MaxTurns), 1, agent.MaxSteps)
	budget.MaxToolCalls = canvasClampInt(pickPositive(req.MaxToolCalls, compiled.MaxToolCalls), 1, 32)
	if req.TimeoutSec > 0 && req.TimeoutSec <= 900 {
		budget.TotalTimeout = time.Duration(req.TimeoutSec) * time.Second
	}
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		goal = strings.TrimSpace(compiled.AgentPlan.Goal)
	}
	prev := goal
	lastAnswer := ""
	sawExecStage := false
	var contextParts []string
	stages := compiled.Stages
	if len(stages) == 0 {
		// 向后兼容旧编译结果：等价于单个默认智能体阶段。
		stages = []canvasStage{{ID: "agent-default", Type: "agent", Label: "智能体", AgentID: compiled.AgentID}}
	}
	for _, st := range stages {
		stStarted := time.Now()
		res := canvasStageResult{NodeID: st.ID, Type: st.Type, Label: st.Label}
		inputText := canvasRenderStageInput(st.Input, goal, prev, contextParts)
		switch st.Type {
		case "module":
			res.Target = st.Module + "." + st.Action
			ctxText, err := invokeCanvasModule(ctx, id, st.Module, st.Action, inputText, st.Config)
			if err != nil {
				res.Status, res.Error = "failed", err.Error()
			} else {
				res.Status, res.Output = "ok", ctxText
			}
			sawExecStage = true
		case "plugin":
			res.Target = st.Plugin + "." + st.Action
			ctxText, err := invokeCanvasPlugin(ctx, st.Plugin, st.Action, inputText, compiled.FlowID, st.ID, st.Config)
			if err != nil {
				res.Status, res.Error = "failed", err.Error()
			} else {
				res.Status, res.Output = "ok", ctxText
			}
			sawExecStage = true
		case "collab":
			res.Target = st.RemoteAgent + " / " + st.Skill
			ctxText, taskID, err := runCanvasCollabStage(ctx, compiled.FlowID, st, inputText, goal)
			res.TaskID = taskID
			if err != nil {
				res.Status, res.Error = "failed", err.Error()
			} else {
				res.Status, res.Output = "ok", ctxText
			}
			sawExecStage = true
		case "agent":
			agentNode := strings.TrimSpace(st.AgentID)
			if agentNode == "" {
				agentNode = compiled.AgentID
			}
			res.Target = pickStr(agentNode, "默认智能体")
			stagePrompt := compiled.AgentPrompt
			if st.AgentID != "" && st.AgentID != compiled.AgentID {
				stagePrompt = canvasAgentPromptFor(st.AgentID, compiled.Keypoint, compiled.Persona)
			}
			stageGoal := goal
			if len(contextParts) > 0 {
				stageGoal = goal + "\n\n--- 上游节点结果 ---\n" + truncateCanvasText(strings.Join(contextParts, "\n\n"), 12000)
			}
			plan := compiled.AgentPlan
			plan.ID = agent.NewID()
			plan.Goal = stageGoal
			plan.Steps = append([]agent.Step(nil), compiled.AgentPlan.Steps...)
			chatAdapter := &loopChatAdapter{id: id, model: compiled.Model, defs: toolAdapter.Defs(), SystemPrompt: stagePrompt}
			loop := &agent.Loop{
				Chat: chatAdapter, Tools: toolAdapter, Store: newFileLoopStore(),
				Audit: agentAuditAdapter{}, Budget: budget,
			}
			loopRes := loop.Run(ctx, &plan, nil)
			out.Result = loopRes
			auditLog("CANVAS_RUN", id.Name, "flow="+compiled.FlowID+" persona="+compiled.Persona+" model="+pickStr(compiled.Model, "auto")+" turns="+strconv.Itoa(loopRes.Turns)+" passed="+strconv.FormatBool(loopRes.Passed))
			if loopRes.Answer != "" {
				res.Status, res.Output = "ok", loopRes.Answer
				lastAnswer = loopRes.Answer
			} else if !loopRes.Passed {
				res.Status = "failed"
				res.Error = pickStr(loopRes.Reason, "智能体未通过")
			} else {
				res.Status = "ok"
			}
		default:
			res.Status = "failed"
			res.Error = "未知阶段类型: " + st.Type
		}
		res.DurationMs = time.Since(stStarted).Milliseconds()
		if utf8.RuneCountInString(res.Output) > 4000 {
			res.Output = truncateCanvasText(res.Output, 4000)
		}
		out.Stages = append(out.Stages, res)
		if res.Error != "" {
			out.StageError = res.Error
			out.Output = lastAnswer
			auditLog("CANVAS_STAGE_FAIL", id.Name, "flow="+compiled.FlowID+" node="+st.ID+" type="+st.Type+" err="+truncateCanvasText(res.Error, 200))
			return out
		}
		if res.Output != "" {
			prev = res.Output
			if entry := canvasStageContextEntry(st, res.Output); entry != "" {
				contextParts = append(contextParts, entry)
			}
		}
		_ = sawExecStage
	}
	if lastAnswer != "" {
		out.Output = lastAnswer
	} else if sawExecStage {
		out.Output = prev
	}
	reviewSource := lastAnswer
	if reviewSource == "" && sawExecStage {
		reviewSource = prev
	}
	if compiled.ReviewEnabled && reviewSource != "" {
		if compiled.Reviewer == "" {
			out.SkippedReview = true
			out.ReviewError = "未配置复核模型，已跳过复核"
		} else {
			sys := "你是复核模型。检查回答是否完成目标、是否存在明显事实或安全错误。先给结论（通过/需修改），再给不超过 3 条理由，不要重写全文。"
			if strings.TrimSpace(compiled.ReviewPrompt) != "" {
				sys = strings.TrimSpace(compiled.ReviewPrompt)
			}
			user := "目标：\n" + truncateCanvasText(goal, 2000) + "\n\n--- 待复核回答 ---\n" + truncateCanvasText(reviewSource, 6000)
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
