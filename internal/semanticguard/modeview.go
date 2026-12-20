package semanticguard

// ModeView 返回语义防护当前口径的只读说明（不探测引擎健康，只描述配置口径）。
func ModeView(enabled, degrade, engineConfigured bool) map[string]interface{} {
	mode := "rule_degrade"
	label := "规则降级模式"
	desc := "未配置或连不上本地小模型时，灰区请求改由保守规则判定，响应头标注 X-TSG-Degraded: rules 并写审计。"
	if !enabled {
		mode = "off"
		label = "已关闭"
		desc = "语义防护模块已关闭；硬规则 WAF 与静态拒绝仍生效。"
	} else if !degrade {
		mode = "strict_fail_closed"
		label = "严格模式（无引擎时 503）"
		desc = "未配置或连不上本地小模型时，灰区请求直接返回 HTTP 503，不放行也不降级。"
	}
	return map[string]interface{}{
		"mode": mode, "label": label, "description": desc,
		"enabled": enabled, "degrade": degrade, "engineConfigured": engineConfigured,
	}
}
