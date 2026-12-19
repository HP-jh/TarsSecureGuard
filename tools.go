package main

import (
	"encoding/json"
	"fmt"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"net/http"
	"sort"
	"strings"
)

// ===================== 工具注册表 =====================

// toolModuleMap 工具 -> 功能模块归属（v2.0.0）：模块关闭时该工具从列表隐藏、调用被拒。
// 未登记的内置工具默认归 builtinTools（基础面，永远随 builtinTools 开关）。
var toolModuleMap = map[string]string{
	"tars_model_chat":        "chatApi",
	"tars_agent_run":         "chatApi",
	"tars_model_list":        "localModels",
	"tars_model_start":       "localModels",
	"tars_model_stop":        "localModels",
	"tars_lmstudio_list":     "localModels",
	"tars_ollama_list":       "localModels",
	"tars_web_search":        "webSearch",
	"tars_fetch_url":         "webFetch",
	"tars_openapi_overview":  "openapiTools",
	"tars_openapi_operation": "openapiTools",
	"tars_external_mcp":      "mcpExternal",
	"tars_mcp_discover":      "mcpExternal",
	"tars_memory_get":        "memory",
	"tars_memory_set":        "memory",
	"tars_hardware_advisor":  "hardwareAdvisor",
	// v3.2.2 治理层工具（contextGov 模块）
	"tars_shared_memory_set":    "contextGov",
	"tars_shared_memory_get":    "contextGov",
	"tars_shared_memory_list":   "contextGov",
	"tars_shared_memory_delete": "contextGov",
	"tars_shared_info_add":      "contextGov",
	"tars_shared_info_search":   "contextGov",
	"tars_shared_info_delete":   "contextGov",
	"tars_context_build":        "contextGov",
	"tars_context_pack_save":    "contextGov",
	"tars_context_pack_load":    "contextGov",
	// v5.7.0 思维导图只读工具（写操作只能走带角色门禁的 HTTP API）
	"tars_mindmap_list":    "mindmap",
	"tars_mindmap_get":     "mindmap",
	"tars_mindmap_context": "mindmap",
}

// toolModuleOf 查询工具归属模块（未登记的内置工具默认归 builtinTools）
func toolModuleOf(name string) string {
	if m, ok := toolModuleMap[name]; ok {
		return m
	}
	return "builtinTools"
}

type Tool struct {
	Name        string
	Description string
	InputSchema map[string]interface{}
	Handler     func(args map[string]interface{}) (interface{}, error)
}

var tools = map[string]Tool{}

// strProp / numProp 只用于拼 InputSchema，避免每个工具重复写 type/description。
func strProp(desc string) map[string]interface{} {
	return map[string]interface{}{"type": "string", "description": desc}
}

func numProp(desc string) map[string]interface{} {
	return map[string]interface{}{"type": "number", "description": desc}
}

// emptyObjectSchema 无参数工具的 InputSchema，避免同一串字面量散落十几处。
func emptyObjectSchema() map[string]interface{} {
	return map[string]interface{}{"type": "object", "properties": map[string]interface{}{}}
}

func initTools() {
	tools = map[string]Tool{}
	mergeTools(tools, baseTools())
	mergeTools(tools, modelTools())
	mergeTools(tools, fileTools())
	mergeTools(tools, webTools())
	mergeTools(tools, agentTools())
	mergeTools(tools, mindmapTools())
	// v5.5.83：注册表变了必须让白名单缓存失效。
	invalidateToolAllowCache()
}

func executeTool(name string, args map[string]interface{}) (interface{}, error) {
	// v2.0.0：customTools 用户自定义工具（SSRF 加固执行）
	if _, isCustom := findCustomTool(name); isCustom {
		if !moduleEnabledByID("customTools") {
			return nil, fmt.Errorf("工具所属模块 customTools 已关闭")
		}
		logMsg("[TOOL] " + name + " 被调用（custom）")
		return executeCustomTool(name, args)
	}
	// v3.4.0：连接器生态（conn_<template>，SSRF 加固执行 + 审计）
	if strings.HasPrefix(name, "conn_") {
		if !moduleEnabledByID("connectors") {
			return nil, fmt.Errorf("工具所属模块 connectors 已关闭")
		}
		logMsg("[TOOL] " + name + " 被调用（connector）")
		return executeConnector(strings.TrimPrefix(name, "conn_"), args)
	}
	t, ok := tools[name]
	if !ok {
		return nil, fmt.Errorf("工具不存在: %s", name)
	}
	if m := toolModuleOf(name); !moduleEnabledByID(m) {
		return nil, fmt.Errorf("工具所属模块 %s 已关闭（modules.%s=false）", m, m)
	}
	logMsg(fmt.Sprintf("[TOOL] %s 被调用", name))
	return t.Handler(args)
}

// registerV2Tools v2.0.0 新增内置工具（initTools 之后调用）
func registerV2Tools() {
	if tools == nil {
		tools = map[string]Tool{}
	}
	tools["tars_hardware_advisor"] = Tool{
		Name:        "tars_hardware_advisor",
		Description: "硬件评估与提升建议：CPU/内存/磁盘/GPU 四维评分 + 可执行建议（如内存 8GB 建议跑 3B 以下 Q4_K_M 模型）",
		InputSchema: emptyObjectSchema(),
		Handler: func(a map[string]interface{}) (interface{}, error) {
			return assessHardware(), nil
		},
	}
}

func handleToolCall(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/api/tools/")
	var args map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&args); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "Invalid request"})
		return
	}
	// v3.2.2 守门人：身份感知的工具执行（策略门 + 二次确认），见 gatekeeper.go
	id, ok := identityFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	result, err := executeToolAs(id, name, args)
	if err != nil {
		if req, isConfirm := err.(*gkConfirmationRequired); isConfirm {
			gkWriteConfirmation(w, req, nil)
			return
		}
		kernel.WriteJSON(w, map[string]interface{}{"success": false, "error": err.Error()})
		return
	}
	kernel.WriteJSON(w, map[string]interface{}{"success": true, "result": result})
}

func toolNames() []string {
	var names []string
	for _, t := range tools {
		if moduleEnabledByID(toolModuleOf(t.Name)) {
			names = append(names, t.Name)
		}
	}
	if moduleEnabledByID("customTools") {
		for _, ct := range customToolList() {
			names = append(names, ct.Name)
		}
	}
	// v3.4.0：启用的连接器实例（conn_<template>）
	if moduleEnabledByID("connectors") {
		for _, lc := range enabledConnectors() {
			names = append(names, connectorToolName(lc.Inst.Template))
		}
	}
	sort.Strings(names)
	return names
}

// ===================== v3.2.2 治理层工具注册 =====================

// registerV322Tools v3.2.2 共享记忆 / 共享信息 / 上下文拓展 MCP 工具
// （initTools 之后调用；身份经 executeToolAs 以保留参数键 _tsgIdentity 注入）
func registerV322Tools() {
	if tools == nil {
		tools = map[string]Tool{}
	}
	mergeTools(tools, sharedMemoryTools())
	mergeTools(tools, sharedInfoTools())
	mergeTools(tools, contextPackTools())
}
