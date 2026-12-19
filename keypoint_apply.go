package main

// keypoint_apply.go —— v5.5.98 关键点链路的运行时接线：聊天、配置下发与校验保存。

import "strings"

// keypointChatPlan 运行时解析计划：仅当关键点模块启用时生效。
func keypointChatPlan(personaID string) (KeypointPlan, bool) {
	if !moduleEnabledByID("keypointOrchestration") {
		return KeypointPlan{}, false
	}
	return resolveKeypointPlan(personaID), true
}

// applyKeypointChat 把关键点链路真正接入聊天请求：职业提示注入、模型选择、审计。
// 返回更新后的消息、路由模型和计划；模块关闭时原样返回并记录原因为空。
func applyKeypointChat(req *ChatRequest, routeModel *string, personaID, user string) KeypointPlan {
	if req == nil || routeModel == nil {
		return KeypointPlan{}
	}
	plan, ok := keypointChatPlan(personaID)
	if !ok {
		return plan
	}
	req.Messages = applyKeypointPersonaHint(req.Messages, personaID, plan)
	if keypointStepEnabled(plan, "model.select") {
		m := strings.TrimSpace(*routeModel)
		if m == "" || strings.EqualFold(m, "auto") {
			if sel := keypointStepModel(plan, "model.select"); sel != "" {
				*routeModel = sel
			}
		}
	}
	if req.Model != "" && strings.EqualFold(strings.TrimSpace(req.Model), "auto") && keypointStepEnabled(plan, "model.select") {
		if sel := keypointStepModel(plan, "model.select"); sel != "" {
			req.Model = sel
		}
	}
	auditLog("KEYPOINT_CHAIN", user, keypointSummary(plan))
	return plan
}

// keypointConfigHTTP 配置下发用的响应快照。
func keypointConfigHTTP() (KeypointCfg, []CanvasFlow) {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	k := cloneKeypointCfg(cfg.Keypoint)
	flows := make([]CanvasFlow, len(cfg.Canvas.Flows))
	for i, f := range cfg.Canvas.Flows {
		flows[i] = cloneCanvasFlow(f)
	}
	return k, flows
}

// applyKeypointConfig 校验并保存关键点配置；reset=true 时恢复默认并清空 activeCanvas。
func applyKeypointConfig(in KeypointCfg, reset bool) (KeypointCfg, []string) {
	_, flows := keypointConfigHTTP()
	if reset {
		in = KeypointCfg{}
	}
	in = cloneKeypointCfg(in)
	if errs := validateKeypointCfg(in, flows); len(errs) > 0 {
		return KeypointCfg{}, errs
	}
	cfgMu.Lock()
	cfg.Keypoint = in
	publishCfgLocked()
	cfgMu.Unlock()
	saveConfig()
	got, _ := keypointConfigHTTP()
	return got, nil
}
