package mcp

import "encoding/json"

// RegistryJSON 输出 docs/mcp-registry.json 的规范内容（供社区源与外部适配器自动读取）。
func RegistryJSON() []byte {
	doc := map[string]interface{}{
		"apiVersion":      "tars.ecosystem/v1",
		"contractVersion": "2026-12-16",
		"count":           len(Registry),
		"integrations":    Registry,
		"transport": map[string]interface{}{
			"stdioEnv":      "TARS_MCP_MODE=stdio",
			"stdioArgsNote": "仅 Registry[].stdioArgs 非空的服务传参；禁止统一硬编码 --stdio",
		},
		"gateway": map[string]interface{}{
			"ecosystemEndpoint": "/api/v1/mcp/ecosystem",
			"pluginContract":    "/api/admin/modules/contract",
			"meshCard":          "/api/mesh/card",
		},
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return append(b, '\n')
}
