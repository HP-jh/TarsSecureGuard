package main

// canvas_modules.go —— v5.5.98 画布可编排的模块动作与外部插件动作（统一调用契约）。
//
// 内置模块动作不是另起一套执行器：每个动作映射到已注册工具，经策略预检、
// 工具白名单、守门人与模块开关，再交给 executeToolAs；插件动作走 sidecar
// POST /invoke（manifest gateway.tools 声明可调用 action）。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/HP-jh/TarsSecureGuard/internal/policy"
)

type canvasModuleAction struct {
	Module      string `json:"module"`
	Action      string `json:"action"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Tool        string `json:"tool"`
	InputHint   string `json:"inputHint"`
	Enabled     bool   `json:"enabled"`
}

type canvasModuleActionDef struct {
	Module, Action, Name, Description, Tool, InputHint string
	BuildArgs                                          func(input string, cfg map[string]string) (map[string]interface{}, error)
}

func canvasCfgInt(cfg map[string]string, key string, def, lo, hi int) int {
	raw := strings.TrimSpace(cfg[key])
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return canvasClampInt(v, lo, hi)
}

var canvasModuleActionDefs = []canvasModuleActionDef{
	{Module: "builtinTools", Action: "status", Name: "网关运行状态", Description: "读取网关状态、统计与模型摘要", Tool: "tars_status", InputHint: "（无需输入）",
		BuildArgs: func(string, map[string]string) (map[string]interface{}, error) { return map[string]interface{}{}, nil }},
	{Module: "builtinTools", Action: "time", Name: "当前本地时间", Description: "读取网关所在机器的当前时间", Tool: "tars_time", InputHint: "（无需输入）",
		BuildArgs: func(string, map[string]string) (map[string]interface{}, error) { return map[string]interface{}{}, nil }},
	{Module: "builtinTools", Action: "systemInfo", Name: "系统信息", Description: "读取硬件、内存、CPU 与磁盘信息", Tool: "tars_system_info", InputHint: "（无需输入）",
		BuildArgs: func(string, map[string]string) (map[string]interface{}, error) { return map[string]interface{}{}, nil }},
	{Module: "builtinTools", Action: "securityStatus", Name: "安全状态", Description: "读取五层防护与 WAF 拦截统计", Tool: "tars_security_status", InputHint: "（无需输入）",
		BuildArgs: func(string, map[string]string) (map[string]interface{}, error) { return map[string]interface{}{}, nil }},
	{Module: "webSearch", Action: "search", Name: "网页搜索", Description: "用上游输入作为关键词执行网页搜索", Tool: "tars_web_search", InputHint: "搜索关键词",
		BuildArgs: func(input string, cfg map[string]string) (map[string]interface{}, error) {
			q := strings.TrimSpace(input)
			if q == "" {
				return nil, errors.New("网页搜索需要非空关键词")
			}
			return map[string]interface{}{"query": truncateCanvasText(q, 400), "count": canvasCfgInt(cfg, "count", 5, 1, 20)}, nil
		}},
	{Module: "webFetch", Action: "fetch", Name: "网页抓取", Description: "抓取输入中的 URL 并转为纯文本", Tool: "tars_fetch_url", InputHint: "http(s) URL",
		BuildArgs: func(input string, cfg map[string]string) (map[string]interface{}, error) {
			u := strings.TrimSpace(input)
			if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
				return nil, errors.New("网页抓取需要 http:// 或 https:// 开头的 URL")
			}
			return map[string]interface{}{"url": truncateCanvasText(u, 2000), "maxLen": canvasCfgInt(cfg, "maxLen", 6000, 200, 20000)}, nil
		}},
	{Module: "contextGov", Action: "sharedInfoSearch", Name: "检索共享信息", Description: "按上游输入检索共享信息条目", Tool: "tars_shared_info_search", InputHint: "检索关键词（空=全览）",
		BuildArgs: func(input string, cfg map[string]string) (map[string]interface{}, error) {
			return map[string]interface{}{"q": truncateCanvasText(strings.TrimSpace(input), 400), "limit": canvasCfgInt(cfg, "limit", 10, 1, 100)}, nil
		}},
	{Module: "contextGov", Action: "sharedMemoryGet", Name: "读取共享记忆", Description: "按输入中的键读取共享记忆", Tool: "tars_shared_memory_get", InputHint: "记忆键",
		BuildArgs: func(input string, cfg map[string]string) (map[string]interface{}, error) {
			k := strings.TrimSpace(input)
			if k == "" || utf8.RuneCountInString(k) > 256 {
				return nil, errors.New("共享记忆键必填且不超过 256 字")
			}
			return map[string]interface{}{"key": k}, nil
		}},
	{Module: "contextGov", Action: "contextBuild", Name: "组装上下文包", Description: "按输入主题合成共享信息与共享记忆", Tool: "tars_context_build", InputHint: "主题（可选）",
		BuildArgs: func(input string, cfg map[string]string) (map[string]interface{}, error) {
			return map[string]interface{}{"topic": truncateCanvasText(strings.TrimSpace(input), 400), "maxChars": canvasCfgInt(cfg, "maxChars", 4096, 256, 32000)}, nil
		}},
}

func canvasModuleActionBy(moduleName, action string) *canvasModuleActionDef {
	moduleName = strings.TrimSpace(moduleName)
	action = strings.TrimSpace(action)
	for i := range canvasModuleActionDefs {
		d := &canvasModuleActionDefs[i]
		if d.Module == moduleName && d.Action == action {
			return d
		}
	}
	return nil
}

func canvasModuleActionsList() []canvasModuleAction {
	out := make([]canvasModuleAction, 0, len(canvasModuleActionDefs))
	for _, d := range canvasModuleActionDefs {
		out = append(out, canvasModuleAction{
			Module: d.Module, Action: d.Action, Name: d.Name, Description: d.Description,
			Tool: d.Tool, InputHint: d.InputHint, Enabled: moduleEnabledByID(d.Module),
		})
	}
	return out
}

func invokeCanvasModule(ctx context.Context, id Identity, moduleName, action, input string, cfg map[string]string) (string, error) {
	if !moduleEnabledByID("keypointOrchestration") {
		return "", errors.New("关键点与画布模块未启用")
	}
	def := canvasModuleActionBy(moduleName, action)
	if def == nil {
		return "", errors.New("未知的内置模块动作: " + moduleName + "." + action)
	}
	if !moduleEnabledByID(def.Module) {
		return "", errors.New("模块 " + def.Module + " 当前已关闭，无法执行动作 " + def.Action)
	}
	args, err := def.BuildArgs(input, cfg)
	if err != nil {
		return "", err
	}
	if dec := policyDecideTool(id, def.Tool); dec.Verdict == policy.Deny {
		auditPolicyDecision(id, "tool", def.Tool, dec)
		return "", errors.New("策略拒绝[" + dec.Code + "]: " + dec.Reason)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	st := time.Now()
	out, err := executeToolAs(id, def.Tool, args)
	if err != nil {
		auditLog("CANVAS_MODULE_FAIL", id.Name, "action="+moduleName+"."+action+" err="+truncateCanvasText(err.Error(), 160))
		return "", err
	}
	raw, merr := json.Marshal(out)
	if merr != nil {
		return "", fmt.Errorf("序列化模块结果失败: %w", merr)
	}
	text := string(raw)
	if blocked := checkLoopOutbound(text); blocked != nil {
		return "", errors.New("模块输出被出站防护拦截")
	}
	if utf8.RuneCountInString(text) > 32000 {
		text = truncateCanvasText(text, 32000)
	}
	auditLog("CANVAS_MODULE", id.Name, "action="+moduleName+"."+action+" tool="+def.Tool+" ms="+strconv.FormatInt(time.Since(st).Milliseconds(), 10))
	return text, nil
}

// canvasPluginList 返回已有 manifest 的插件及声明可调用动作（只读快照）。
func canvasPluginList() []map[string]interface{} {
	hubMu.Lock()
	defer hubMu.Unlock()
	out := make([]map[string]interface{}, 0, len(hubMods))
	for _, m := range hubMods {
		tools := []string{}
		if m.Gateway != nil && len(m.Gateway.Tools) > 0 {
			tools = append(tools, m.Gateway.Tools...)
		}
		out = append(out, map[string]interface{}{
			"id": m.ID, "name": m.Name, "version": m.Version, "state": m.State,
			"actions": tools, "invokeReady": m.State == "running" && len(tools) > 0,
		})
	}
	return out
}

func canvasPluginActionKnown(pluginID, action string) (known, running bool) {
	pluginID = strings.TrimSpace(pluginID)
	action = strings.TrimSpace(action)
	hubMu.Lock()
	defer hubMu.Unlock()
	m, ok := hubMods[pluginID]
	if !ok || m.Gateway == nil {
		return false, false
	}
	for _, tname := range m.Gateway.Tools {
		if tname == action {
			return true, m.State == "running"
		}
	}
	return false, false
}

// invokeCanvasPlugin 调用外部插件的 /invoke 动作；插件需已运行，动作须在 gateway.tools 声明。
func invokeCanvasPlugin(ctx context.Context, pluginID, action, input, flowID, nodeID string, cfg map[string]string) (string, error) {
	if !moduleEnabledByID("keypointOrchestration") {
		return "", errors.New("关键点与画布模块未启用")
	}
	pluginID = strings.TrimSpace(pluginID)
	action = strings.TrimSpace(action)
	if !pluginTokenRe.MatchString(pluginID) || !pluginTokenRe.MatchString(action) {
		return "", errors.New("插件 ID 或动作名非法")
	}
	if !moduleEnabledByID("sidecarHub") {
		return "", errors.New("sidecarHub 模块未启用，无法调用外部插件")
	}
	hubMu.Lock()
	m, ok := hubMods[pluginID]
	var call *sidecarModule
	if ok && m.State == "running" && m.Gateway != nil {
		for _, name := range m.Gateway.Tools {
			if name == action {
				call = m
				break
			}
		}
	}
	hubMu.Unlock()
	if call == nil {
		if !ok {
			return "", errors.New("插件不存在: " + pluginID)
		}
		return "", errors.New("插件未运行或未声明动作: " + pluginID + "." + action)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	timeout := time.Duration(canvasCfgInt(cfg, "timeoutSeconds", 20, 1, 60)) * time.Second
	payload := map[string]interface{}{
		"action": action, "input": truncateCanvasText(input, 16000),
		"context": map[string]interface{}{"flowId": flowID, "nodeId": nodeID, "config": cfg},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("序列化插件请求失败: %w", err)
	}
	st := time.Now()
	code, resp, err := sidecarCall(call, "POST", "/invoke", body, timeout)
	if err != nil {
		auditLog("CANVAS_PLUGIN_FAIL", "canvas", "plugin="+pluginID+" action="+action+" err="+truncateCanvasText(err.Error(), 160))
		return "", err
	}
	if code < 200 || code >= 300 {
		auditLog("CANVAS_PLUGIN_FAIL", "canvas", "plugin="+pluginID+" action="+action+" status="+strconv.Itoa(code))
		return "", errors.New("插件返回 HTTP " + strconv.Itoa(code) + ": " + truncateCanvasText(string(resp), 240))
	}
	out, perr := decodeCanvasPluginOutput(resp)
	if perr != nil {
		return "", perr
	}
	if blocked := checkLoopOutbound(out); blocked != nil {
		return "", errors.New("插件输出被出站防护拦截")
	}
	if utf8.RuneCountInString(out) > 32000 {
		out = truncateCanvasText(out, 32000)
	}
	auditLog("CANVAS_PLUGIN", "canvas", "plugin="+pluginID+" action="+action+" ms="+strconv.FormatInt(time.Since(st).Milliseconds(), 10))
	return out, nil
}

func decodeCanvasPluginOutput(resp []byte) (string, error) {
	trimmed := strings.TrimSpace(string(resp))
	if trimmed == "" {
		return "", nil
	}
	var obj map[string]interface{}
	if err := json.Unmarshal(resp, &obj); err != nil {
		return trimmed, nil
	}
	if okv, has := obj["ok"].(bool); has && !okv {
		msg, _ := obj["error"].(string)
		if msg == "" {
			msg = "插件报告失败"
		}
		return "", errors.New(msg)
	}
	if msg, _ := obj["error"].(string); strings.TrimSpace(msg) != "" {
		if _, hasOutput := obj["output"]; !hasOutput {
			return "", errors.New(strings.TrimSpace(msg))
		}
	}
	for _, key := range []string{"output", "result", "data"} {
		v, ok := obj[key]
		if !ok || v == nil {
			continue
		}
		if s, ok := v.(string); ok {
			return s, nil
		}
		b, err := json.Marshal(v)
		if err != nil {
			return "", fmt.Errorf("序列化插件输出失败: %w", err)
		}
		return string(b), nil
	}
	return trimmed, nil
}

func canvasPluginRunKnown(pluginID, action string) bool {
	known, _ := canvasPluginActionKnown(pluginID, action)
	return known
}
