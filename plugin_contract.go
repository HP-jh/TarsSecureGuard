package main

// plugin_contract.go —— v5.5.98 插件标准化接口与 Tars 生态契约。
// 插件可在 manifest 中声明 gateway 段（apiVersion/kind/capabilities/meshRoles/tools），
// 网关校验后写入模块描述、外部模块列表与自签 mesh 能力卡，方便跨设备发现调用。

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/pkg/mcp"
)

const (
	pluginProtocolVersion   = "tars.plugin/v1"
	pluginContractVersion   = "2026-12-16"
	ecosystemAPIVersion     = "tars.ecosystem/v1"
	pluginGatewayMaxEntries = 32
	meshCapsLimit           = 64
)

type sidecarGatewaySpec struct {
	APIVersion    string   `json:"apiVersion,omitempty"`
	Kind          string   `json:"kind"`
	Capabilities  []string `json:"capabilities,omitempty"`
	MeshRoles     []string `json:"meshRoles,omitempty"`
	Tools         []string `json:"tools,omitempty"`
	MinTSGVersion string   `json:"minTsgVersion,omitempty"`
}

var pluginGatewayKindList = []string{"provider", "gateway", "workflow", "multi-agent", "knowledge", "memory", "browser", "security", "runtime", "language", "tools", "custom"}

var (
	pluginGatewayKindSet = func() map[string]bool {
		m := map[string]bool{}
		for _, k := range pluginGatewayKindList {
			m[k] = true
		}
		return m
	}()
	pluginTokenRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	pluginSemverRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.-]+)?$`)
)

// validateSidecarGatewaySpec 校验插件 manifest gateway 段；nil 表示旧版插件（按 custom 兼容）。
func validateSidecarGatewaySpec(g *sidecarGatewaySpec) error {
	if g == nil {
		return nil
	}
	if g.APIVersion == "" {
		g.APIVersion = pluginProtocolVersion
	}
	if g.APIVersion != pluginProtocolVersion {
		return fmt.Errorf("apiVersion %q 不支持（需 %s）", g.APIVersion, pluginProtocolVersion)
	}
	if g.Kind == "" {
		return errors.New("kind 不能为空")
	}
	if !pluginGatewayKindSet[g.Kind] {
		return fmt.Errorf("kind %q 不在允许集合内", g.Kind)
	}
	if g.MinTSGVersion != "" && !pluginSemverRe.MatchString(g.MinTSGVersion) {
		return fmt.Errorf("minTsgVersion %q 不是合法版本号", g.MinTSGVersion)
	}
	checkList := func(field string, list []string) error {
		if len(list) > pluginGatewayMaxEntries {
			return fmt.Errorf("%s 超过 %d 项上限", field, pluginGatewayMaxEntries)
		}
		seen := map[string]bool{}
		for _, v := range list {
			if !pluginTokenRe.MatchString(v) {
				return fmt.Errorf("%s 项 %q 非法（需小写字母数字._-，1-64 字符）", field, v)
			}
			if seen[v] {
				return fmt.Errorf("%s 存在重复项 %q", field, v)
			}
			seen[v] = true
		}
		return nil
	}
	if err := checkList("capabilities", g.Capabilities); err != nil {
		return err
	}
	if err := checkList("meshRoles", g.MeshRoles); err != nil {
		return err
	}
	if err := checkList("tools", g.Tools); err != nil {
		return err
	}
	return nil
}

// gatewaySpecOrLegacy 返回插件网关声明；旧 manifest 无 gateway 段时给出只读兼容视图（不改 manifest 文件）。
func gatewaySpecOrLegacy(g *sidecarGatewaySpec) sidecarGatewaySpec {
	if g == nil {
		return sidecarGatewaySpec{APIVersion: pluginProtocolVersion, Kind: "custom"}
	}
	cp := *g
	if cp.APIVersion == "" {
		cp.APIVersion = pluginProtocolVersion
	}
	if cp.Kind == "" {
		cp.Kind = "custom"
	}
	return cp
}

// pluginContractDoc 插件标准化契约（老插件/外部开发者共用一份可查询文档）。
func pluginContractDoc() map[string]interface{} {
	return map[string]interface{}{
		"contractVersion": pluginContractVersion,
		"pluginProtocol":  pluginProtocolVersion,
		"manifest": map[string]interface{}{
			"required": []string{"id", "name", "version", "artifact", "command"},
			"optional": []string{"enabled", "description", "category", "settings", "gateway"},
			"gatewayFields": map[string]string{
				"apiVersion":    "固定 tars.plugin/v1（缺省自动补全）",
				"kind":          "适配器类别：" + joinStrings(pluginGatewayKindList, "|"),
				"capabilities":  "能力标签数组（最多 32 项，小写 token）",
				"meshRoles":     "组网角色数组，运行中会并入自签能力卡 caps",
				"tools":         "对外暴露的工具/动作名数组",
				"minTsgVersion": "最低 TSG 版本（x.y.z）",
			},
		},
		"lifecycle": map[string]interface{}{
			"protocol": "HTTP over 127.0.0.1 回环或 Unix Domain Socket",
			"endpoints": []string{
				"GET /health", "POST /init", "POST /start", "POST /stop", "GET /config-schema",
			},
			"initBody": map[string]string{"config": "插件配置对象（未配置时为 null）"},
		},
		"proxy": map[string]interface{}{
			"basePath":        "/api/ext/{id}/",
			"tokenHeader":     "X-TSG-Token",
			"strippedHeaders": []string{"Authorization", "Proxy-Authorization", "Cookie", "X-API-Key", "X-TSG-Token", "X-Admin-Token"},
			"reuse":           "每模块复用 ReverseProxy 与连接池；每请求独立 context 超时",
		},
		"settings": map[string]interface{}{
			"schemaPath": "settings 或 settingsSchema 数组",
			"fields":     map[string]string{"key": "配置键", "type": "string|password|number|boolean|select|text", "sensitive": "true 时读接口脱敏为 [已隐藏]"},
			"restore":    "敏感字段提交空字符串表示保留原值，不覆盖已存密钥",
		},
		"mesh": map[string]interface{}{
			"capsField":      "caps",
			"rolesFrom":      "gateway.meshRoles + 运行中的 MCP 适配器 MeshRoles",
			"discovery":      []string{"/api/mesh/card", "/api/mesh/discover", "/api/mesh/members"},
			"taskEnvelope":   "/api/mesh/task",
			"meshCapsResult": ecosystemCapabilities(),
		},
		"mcp": map[string]interface{}{
			"registryEndpoint": "/api/v1/mcp/ecosystem",
			"stdioEnv":         "TARS_MCP_MODE=stdio",
			"stdioArgsField":   "Registry.StdioArgs（仅需要子命令/参数的服务声明）",
			"subscriptions":    []string{"/api/v1/mcp/marketplace", "/api/admin/mcp/status"},
		},
	}
}

func joinStrings(list []string, sep string) string {
	out := ""
	for i, s := range list {
		if i > 0 {
			out += sep
		}
		out += s
	}
	return out
}

func handlePluginContract(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	kernel.WriteJSON(w, pluginContractDoc())
}

// ecosystemCapabilities 汇总基础能力 + 运行中的 MCP 适配器 + 自签 sidecar 插件的组网角色；
// 用于写入自签能力卡与 /api/v1/mcp/ecosystem 返回，保证跨设备发现时能力声明与真实运行态一致。
func ecosystemCapabilities() []string {
	set := map[string]bool{"guarded-chat": true, "tool-exec": true, "audit": true}
	if mcpMarketplace != nil {
		for _, st := range mcpMarketplace.Snapshot() {
			if !st.Running {
				continue
			}
			for _, role := range st.MeshRoles {
				if role != "" {
					set[role] = true
				}
			}
			for _, c := range st.Capabilities {
				if c != "" {
					set["adapter:"+c] = true
				}
			}
		}
	}
	hubMu.Lock()
	for _, m := range hubMods {
		if m.State != "running" || m.Gateway == nil {
			continue
		}
		for _, role := range m.Gateway.MeshRoles {
			if role != "" {
				set[role] = true
			}
		}
		for _, c := range m.Gateway.Capabilities {
			if c != "" {
				set["plugin:"+c] = true
			}
		}
	}
	hubMu.Unlock()
	if moduleEnabledByID("agentBridge") {
		for _, c := range ensureAgentBridge().AvailableMeshCaps() {
			set[c] = true
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > meshCapsLimit {
		out = out[:meshCapsLimit]
	}
	return out
}

type ecosystemSummary struct {
	Total     int            `json:"total"`
	Installed int            `json:"installed"`
	Enabled   int            `json:"enabled"`
	Running   int            `json:"running"`
	Kinds     map[string]int `json:"kinds"`
	MeshCaps  []string       `json:"meshCaps"`
}

// handleMCPEcosystem GET /api/v1/mcp/ecosystem：面向外部适配器/插件的统一生态清单与运行态概览。
func handleMCPEcosystem(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	var list []mcp.IntegrationStatus
	if mcpMarketplace != nil {
		list = mcpMarketplace.Snapshot()
	} else {
		list = make([]mcp.IntegrationStatus, 0)
	}
	sum := ecosystemSummary{Total: len(list), Kinds: map[string]int{}, MeshCaps: ecosystemCapabilities()}
	for _, st := range list {
		if st.Installed {
			sum.Installed++
		}
		if st.Enabled {
			sum.Enabled++
		}
		if st.Running {
			sum.Running++
		}
		sum.Kinds[st.Kind]++
	}
	agentBridgeSummary := map[string]interface{}{
		"enabled": moduleEnabledByID("agentBridge"), "runnable": 0, "installed": 0, "available": []string{},
	}
	if moduleEnabledByID("agentBridge") {
		available := make([]string, 0, 4)
		for _, st := range ensureAgentBridge().Snapshot() {
			if st.Runnable {
				agentBridgeSummary["runnable"] = agentBridgeSummary["runnable"].(int) + 1
			}
			if st.Installed {
				agentBridgeSummary["installed"] = agentBridgeSummary["installed"].(int) + 1
			}
			if st.Runnable && st.Installed {
				available = append(available, st.ID)
			}
		}
		agentBridgeSummary["available"] = available
	}
	kernel.WriteJSON(w, map[string]interface{}{
		"apiVersion":   ecosystemAPIVersion,
		"contract":     pluginContractDoc(),
		"integrations": list,
		"summary":      sum,
		"meshCaps":     sum.MeshCaps,
		"agentBridge":  agentBridgeSummary,
		"runner": map[string]string{
			"stdioEnv":      "TARS_MCP_MODE=stdio",
			"stdioArgs":     "Registry.StdioArgs（按适配器声明；不再硬编码 --stdio）",
			"restartPolicy": "启动失败/崩溃由 Manager watchdog 管理",
		},
	})
}
