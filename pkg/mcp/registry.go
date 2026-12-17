// Package mcp provides MCP Marketplace and subprocess management.
// v4.16.0
package mcp

import (
	"fmt"
	"runtime"
	"strings"
)

// Integration describes one MCP server available in the marketplace.
// v5.5.97：补齐真实工具名、适配器类别、能力声明与 stdio 启动参数，作为网关与 Tars 系列仓库的契约清单。
type Integration struct {
	Name         string   `json:"name"`
	Repo         string   `json:"repo"` // e.g. HP-jh/TarsBifrost
	Description  string   `json:"description"`
	BinaryName   string   `json:"binaryName"` // asset pattern prefix
	Kind         string   `json:"kind"`       // provider|gateway|workflow|multi-agent|knowledge|memory|browser|security|runtime|language
	Capabilities []string `json:"capabilities"`
	MeshRoles    []string `json:"meshRoles"`
	Tools        []string `json:"tools"` // tool names exposed by this MCP
	StdioArgs    []string `json:"stdioArgs,omitempty"`
}

// Registry holds the static list of Tars MCP ecosystem integrations（与各仓库真实 tools/list 对齐）。
var Registry = []Integration{
	{Name: "Bifrost", Repo: "HP-jh/TarsBifrost", Kind: "provider", Description: "Maxim AI 适配层 — 多模型统一调用", BinaryName: "tars-bifrost",
		Capabilities: []string{"models", "chat", "embeddings", "batch"}, MeshRoles: []string{"llm-provider"},
		Tools: []string{"bifrost_list_models", "bifrost_invoke", "bifrost_embeddings", "bifrost_batch_invoke", "bifrost_health", "bifrost_status"}},
	{Name: "Portkey", Repo: "HP-jh/TarsPortkey", Kind: "provider", Description: "Portkey LLM Gateway — 统一入口与观测", BinaryName: "tars-portkey",
		Capabilities: []string{"models", "chat", "embeddings", "feedback", "logs", "observability"}, MeshRoles: []string{"llm-provider", "observability"},
		Tools: []string{"portkey_list_models", "portkey_chat", "portkey_embeddings", "portkey_feedback", "portkey_logs", "portkey_health", "portkey_status"}},
	{Name: "OneAPI", Repo: "HP-jh/TarsOneAPI", Kind: "provider", Description: "OneAPI 多模型网关 — 渠道管理", BinaryName: "tars-oneapi",
		Capabilities: []string{"models", "chat"}, MeshRoles: []string{"llm-provider"},
		Tools: []string{"oneapi_models", "oneapi_chat"}},
	{Name: "LiteLLM", Repo: "HP-jh/TarsLiteLLM", Kind: "provider", Description: "LiteLLM 100+ LLM 统一调用", BinaryName: "tars-litellm",
		Capabilities: []string{"models", "chat"}, MeshRoles: []string{"llm-provider"},
		Tools: []string{"litellm_models", "litellm_chat"}},
	{Name: "Higress", Repo: "HP-jh/TarsHigress", Kind: "gateway", Description: "Higress 云原生 API 网关 — AI 流量治理", BinaryName: "tars-higress",
		Capabilities: []string{"routes", "health"}, MeshRoles: []string{"api-gateway"},
		Tools: []string{"higress_routes", "higress_health"}},
	{Name: "Dify", Repo: "HP-jh/TarsDify", Kind: "workflow", Description: "Dify LLM 应用平台 — 工作流与知识检索", BinaryName: "tars-dify",
		Capabilities: []string{"chat", "workflow", "knowledge", "files", "conversations"}, MeshRoles: []string{"workflow-engine", "knowledge-base"},
		Tools: []string{"dify_chat", "dify_workflow", "dify_knowledge_retrieve", "dify_files", "dify_conversations", "dify_health", "dify_status"}},
	{Name: "LangChain", Repo: "HP-jh/TarsLangChain", Kind: "multi-agent", Description: "LangChain / LangServe 编排 — Runnable 发现与调用", BinaryName: "tars-langchain",
		Capabilities: []string{"runnable-discovery", "chain-invoke", "multi-agent"}, MeshRoles: []string{"multi-agent", "workflow-engine"},
		Tools: []string{"langchain_list_runnables", "langchain_invoke"}},
	{Name: "N8N", Repo: "HP-jh/TarsN8N", Kind: "workflow", Description: "N8N 工作流 — 自动化编排与画布式工作流", BinaryName: "tars-n8n",
		Capabilities: []string{"workflows", "workflow-execution", "canvas-workflow"}, MeshRoles: []string{"workflow-engine", "automation"},
		Tools: []string{"n8n_workflows", "n8n_execute", "n8n_workflow_detail", "n8n_workflow_create", "n8n_workflow_update", "n8n_workflow_set_active"}},
	{Name: "AutoGPT", Repo: "HP-jh/TarsAutoGPT", Kind: "multi-agent", Description: "AutoGPT 自主 agent — 目标驱动与多智能体协作", BinaryName: "tars-autogpt",
		Capabilities: []string{"agent-status", "agent-interact", "multi-agent"}, MeshRoles: []string{"multi-agent"},
		Tools: []string{"autogpt_status", "autogpt_interact"}},
	{Name: "RAGFlow", Repo: "HP-jh/TarsRAGFlow", Kind: "knowledge", Description: "RAGFlow RAG 引擎 — 检索增强", BinaryName: "tars-ragflow",
		Capabilities: []string{"datasets", "chat", "retrieval"}, MeshRoles: []string{"knowledge-base"},
		Tools: []string{"ragflow_datasets", "ragflow_chat", "ragflow_retrieve"}},
	{Name: "Mem0", Repo: "HP-jh/TarsMem0", Kind: "memory", Description: "Mem0 自改进记忆层 — 上下文记忆", BinaryName: "tars-mem0",
		Capabilities: []string{"memory-add", "memory-search", "memory-get", "memory-delete"}, MeshRoles: []string{"memory-layer"},
		Tools: []string{"mem0_add", "mem0_search", "mem0_get", "mem0_delete"}},
	{Name: "OpenWebUI", Repo: "HP-jh/TarsOpenWebUI", Kind: "provider", Description: "Open WebUI 自托管界面 — 本地模型", BinaryName: "tars-openwebui",
		Capabilities: []string{"models", "chat", "web-ui"}, MeshRoles: []string{"llm-provider", "web-ui"},
		Tools: []string{"openwebui_list_models", "openwebui_chat"}},
	{Name: "OWASPAgentic", Repo: "HP-jh/TarsOWASPAgentic", Kind: "security", Description: "OWASP Agentic Top 10 — 安全检测", BinaryName: "tars-owasp-agentic",
		Capabilities: []string{"scan", "security-report"}, MeshRoles: []string{"security-scanner"},
		Tools: []string{"owasp_scan", "owasp_status"}},
	{Name: "Wazuh", Repo: "HP-jh/TarsWazuh", Kind: "security", Description: "Wazuh XDR+SIEM — 威胁检测", BinaryName: "tars-wazuh",
		Capabilities: []string{"agents", "alerts"}, MeshRoles: []string{"security-siem", "xdr"},
		Tools: []string{"wazuh_agents", "wazuh_alerts"}},
	{Name: "UITarsBridge", Repo: "HP-jh/TarsUITarsBridge", Kind: "browser", Description: "UI-TARS 浏览器/桌面自动化桥接 — 与 TSG 组网联动", BinaryName: "tars-ui-tarsbridge",
		Capabilities: []string{"screenshot", "click", "type", "scroll", "browser-open", "desktop-automation", "mesh-aware"}, MeshRoles: []string{"browser-automation", "desktop-automation", "multi-device"},
		Tools: []string{"screenshot", "click", "type", "scroll", "browser_open", "health_check", "tsg_registry_entry", "config_validate", "tsg_gateway_status", "tsg_mesh_peers"}},
	{Name: "OpenClawSandbox", Repo: "HP-jh/TarsOpenClawSandbox", Kind: "runtime", Description: "OpenClaw 安全沙箱 — 防御与 SSRF/LLM 过滤", BinaryName: "tarsclaw-sandbox",
		Capabilities: []string{"sandbox", "ssrf-filter", "llm-filter", "path-guard"}, MeshRoles: []string{"sandbox-runtime", "security-guard"},
		Tools:     []string{"sandbox_up", "sandbox_down", "defender_status", "filter_llm", "check_ssrf"},
		StdioArgs: []string{"mcp", "--transport", "stdio"}},
	{Name: "VoiceCorrection", Repo: "HP-jh/TarsVoiceCorrection", Kind: "language", Description: "Tars 语音纠错引擎 — 拼音/同义词/模糊搜索", BinaryName: "tars-voice-correction",
		Capabilities: []string{"pinyin", "synonym", "fuzzy-search", "lang-detect"}, MeshRoles: []string{"language-tools", "voice-correction"},
		Tools:     []string{"pinyin_match", "synonym_lookup", "fuzzy_search", "lang_detect"},
		StdioArgs: []string{"-transport=stdio"}},
}

// Find returns an integration by name (case-insensitive).
func Find(name string) (*Integration, int) {
	for i, r := range Registry {
		if strings.EqualFold(r.Name, name) {
			return &Registry[i], i
		}
	}
	return nil, -1
}

// AssetName returns the platform-specific release asset filename.
func (in *Integration) AssetName(version string) string {
	goos := runtime.GOOS
	goarch := runtime.GOARCH
	name := fmt.Sprintf("%s-%s-%s-%s", in.BinaryName, version, goos, goarch)
	if goos == "windows" {
		name += ".exe"
	}
	return name
}

// AllNames returns just the names for UI lists.
func AllNames() []string {
	out := make([]string, len(Registry))
	for i, r := range Registry {
		out[i] = r.Name
	}
	return out
}
