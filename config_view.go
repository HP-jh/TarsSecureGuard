package main

import (
	"encoding/json"
	"strings"
)

// sanitizedConfig 返回脱敏后的配置（所有 API Key 一律 ***）
//
// R3 改造：旧实现逐字段硬编码（openai/deepseek/search/security/users 五处），
// 每加一个 provider / OAuth 账户 / MCP env 引用就漏一处。现在统一走
// secretmask.go 的结构层脱敏（按键名模式递归覆盖整棵树），再叠一层值层清洗
// （真实密钥值出现即打码），schema 演进不再需要改这里。
func sanitizedConfig() map[string]interface{} {
	b, _ := json.Marshal(cfg)
	var m map[string]interface{}
	json.Unmarshal(b, &m)
	if masked, ok := maskSecretsInTree(m).(map[string]interface{}); ok {
		m = masked
	}
	if cl, ok := m["cloud"].(map[string]interface{}); ok {
		for _, k := range []string{"openai", "deepseek"} {
			if c, ok := cl[k].(map[string]interface{}); ok && c["apiKey"] != "" {
				c["apiKey"] = "***"
			}
		}
	}
	if s, ok := m["search"].(map[string]interface{}); ok && s["apiKey"] != "" {
		s["apiKey"] = "***"
	}
	if sec, ok := m["security"].(map[string]interface{}); ok && sec["apiKey"] != "" {
		sec["apiKey"] = "***"
	}
	// 多用户 Key 脱敏
	if users, ok := m["users"].([]interface{}); ok {
		for _, u := range users {
			if us, ok := u.(map[string]interface{}); ok && us["apiKey"] != "" {
				us["apiKey"] = "***"
			}
		}
	}
	// 值层兜底：即使字段名不在模式内，真实密钥值也不得出现在响应里
	if sb, err := json.Marshal(m); err == nil {
		if scrubbed := scrubSecretValues(string(sb)); scrubbed != string(sb) {
			var m2 map[string]interface{}
			if json.Unmarshal([]byte(scrubbed), &m2) == nil {
				m = m2
			}
		}
	}
	return m
}

// configPathAllowSet 允许通过 API 修改的配置白名单（防止结构破坏与任意配置注入）。
// v2.0.0：security.wafEnabled 已移除（安全模块不可关闭）；security.mode 保留
// normal/strict 切换（POST 值校验拒绝 off，见 handleConfig）。
var configPathAllowSet = map[string]bool{
	"cloud.openai.apiKey": true, "cloud.openai.baseUrl": true, "cloud.openai.name": true,
	"cloud.deepseek.apiKey": true, "cloud.deepseek.baseUrl": true, "cloud.deepseek.name": true,
	"search.apiKey": true, "search.engine": true,
	"security.mode": true, "security.auditLogEnabled": true,
	// v5.8.1：语义防护引擎不可用时是否降级为规则判定（true=规则降级，false=严格 503）
	"semanticGuard.degrade": true,
	// v5.8.1：可选审计外部锚定（默认关闭；仅写本地签名检查点或推送到 HTTP 端点）
	"audit.anchor.enabled": true, "audit.anchor.url": true, "audit.anchor.intervalMinutes": true,
	// v5.5.98：模型库自动更新与模型驱动网关策略
	"modelLibrary.autoUpdate": true, "modelLibrary.updateHours": true,
	"modelLibrary.maxModels": true, "modelLibrary.query": true,
	"gatewayPolicy.mode": true, "gatewayPolicy.timeoutMs": true,
	"gatewayPolicy.maxRetries": true, "gatewayPolicy.fallbackModel": true,
	"gatewayPolicy.cacheMode":  true,
	"security.firewall.policy": true, "security.firewall.banDuration": true,
	"direct.transport": true, "direct.grpcSidecar.address": true,
	// v3.0.1：Tier 1 开关与缓存 TTL（[TIER1_TOGGLE]；关闭仅降级硬件评估精度）
	"tier1.enabled": true, "tier1.cacheTtlSeconds": true,
	// v5.5.59：权限档的两项口径。这是"用户自己定 L3"的入口：
	// l3 = deny（默认直接拒）/ confirm（每次确认后放行一次）；mode = observe / auto / off。
	"permTier.l3": true, "permTier.mode": true,
	// v5.5.89：多设备互联的可写项。只允许改开关与身份标签；
	// trustedFingerprints 不走通用配置接口，只能由 /api/mesh/trust 在验签后写入。
	"mesh.enabled": true, "mesh.autoDiscover": true,
	"mesh.nodeId": true, "mesh.agentId": true, "mesh.level": true, "mesh.endpoint": true,
	"mesh.requirePQ": true,
}

func isConfigPathAllowed(path string) bool {
	if configPathAllowSet[path] {
		return true
	}
	// v5.1：模型供应商密钥/地址/启停允许从内置前端写入。
	// 只放行 providers.<id>.{apiKey,baseUrl,enabled}，不允许任意深路径注入。
	parts := strings.Split(path, ".")
	if len(parts) != 3 || parts[0] != "providers" {
		return false
	}
	id := parts[1]
	if id == "" || len(id) > 40 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' && r != '_' {
			return false
		}
	}
	switch parts[2] {
	case "apiKey", "baseUrl", "enabled":
		return true
	}
	return false
}
