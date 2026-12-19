package main

// canvas_compile.go —— v5.5.98 画布编译：把线性路径编成关键点计划、工具白名单与执行阶段序列。
// 阶段序列支持 module / plugin / collab / agent 依次执行，前一阶段输出作为后一阶段输入上下文。

import (
	"strconv"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/agent"
)

func cloneCanvasConfig(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// compileCanvasFlow 将已保存/草稿画布编译为关键点计划 + 阶段流水线 + agent.Plan。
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
	var stages []canvasStage
	hasAgentStage := false
	hasExecStage := false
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
			nodeAgent := strings.TrimSpace(n.AgentID)
			if nodeAgent != "" {
				agentID = nodeAgent
				title = "智能体：" + agentName(nodeAgent)
			} else {
				title = "智能体：按职业默认"
			}
			if v, err := strconv.Atoi(strings.TrimSpace(n.Config["maxTurns"])); err == nil {
				maxTurnsOverride = v
			}
			if v, err := strconv.Atoi(strings.TrimSpace(n.Config["maxToolCalls"])); err == nil {
				maxToolOverride = v
			}
			hasAgentStage = true
			stages = append(stages, canvasStage{
				ID: n.ID, Type: "agent", Label: n.Label, AgentID: nodeAgent,
				Input: strings.TrimSpace(n.Input), Config: cloneCanvasConfig(n.Config),
			})
		case "tool":
			t := strings.TrimSpace(n.Tool)
			if t != "" && !seenTool[t] {
				seenTool[t] = true
				tools = append(tools, t)
			}
			title = "工具：" + t
		case "module":
			def := canvasModuleActionBy(n.Module, n.Action)
			name := n.Module + "." + n.Action
			if def != nil {
				name = def.Name
			}
			title = "模块：" + name
			hasExecStage = true
			stages = append(stages, canvasStage{
				ID: n.ID, Type: "module", Label: n.Label, Module: strings.TrimSpace(n.Module),
				Action: strings.TrimSpace(n.Action), Input: n.Input, Config: cloneCanvasConfig(n.Config),
			})
		case "plugin":
			title = "插件：" + n.Plugin + "." + n.Action
			hasExecStage = true
			stages = append(stages, canvasStage{
				ID: n.ID, Type: "plugin", Label: n.Label, Plugin: strings.TrimSpace(n.Plugin),
				Action: strings.TrimSpace(n.Action), Input: n.Input, Config: cloneCanvasConfig(n.Config),
			})
		case "collab":
			title = "跨端智能体：" + n.RemoteAgent + " / " + n.Skill
			hasExecStage = true
			stages = append(stages, canvasStage{
				ID: n.ID, Type: "collab", Label: n.Label, RemoteAgent: strings.TrimSpace(n.RemoteAgent),
				Skill: strings.TrimSpace(n.Skill), Input: n.Input, Config: cloneCanvasConfig(n.Config),
			})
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
	if !hasAgentStage && !hasExecStage {
		stages = append(stages, canvasStage{ID: "agent-default", Type: "agent", Label: "按职业默认", AgentID: agentID})
	}
	out.AgentID = agentID
	agentPrompt := canvasAgentPromptFor(agentID, plan, pid)
	out.AgentPrompt = agentPrompt
	out.Stages = stages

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

func canvasAgentPromptFor(agentID string, plan KeypointPlan, personaID string) string {
	prompt := ""
	if strings.TrimSpace(agentID) != "" {
		prompt = strings.TrimSpace(getAgentPrompt(agentID))
	}
	if keypointStepEnabled(plan, "persona.profile") {
		if hint := strings.TrimSpace(keypointPersonaHint(personaID)); hint != "" {
			if prompt != "" {
				prompt += "\n\n" + hint
			} else {
				prompt = hint
			}
		}
	}
	return prompt
}
