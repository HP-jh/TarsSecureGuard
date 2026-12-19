package main

// tools_mindmap.go —— 暴露给 MCP / 智能体工具注册表的思维导图只读工具（v5.7.0）。
// 写操作、运行与人工决策只允许走带角色门禁与审计的 HTTP API。

import (
	"strings"

	"github.com/HP-jh/TarsSecureGuard/internal/mindmap"
)

func mindmapTools() map[string]Tool {
	return map[string]Tool{
		"tars_mindmap_list": {
			Name: "tars_mindmap_list", Description: "列出网关里的 3D 分层思维导图及运行状态",
			InputSchema: emptyObjectSchema(),
			Handler: func(a map[string]interface{}) (interface{}, error) {
				list, err := mindmapStore().List()
				if err != nil {
					return nil, err
				}
				return map[string]interface{}{"maps": list, "total": len(list)}, nil
			},
		},
		"tars_mindmap_get": {
			Name: "tars_mindmap_get", Description: "读取一张思维导图的完整文档与运行状态",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{
				"id": map[string]interface{}{"type": "string", "description": "导图 ID（mm-...）"},
			}, "required": []string{"id"}},
			Handler: func(a map[string]interface{}) (interface{}, error) {
				id, _ := a["id"].(string)
				id = strings.TrimSpace(id)
				if !mindmap.IsSafeID(id) {
					return map[string]interface{}{"error": "导图 ID 非法"}, nil
				}
				return mindmapSnapshot(id)
			},
		},
		"tars_mindmap_context": {
			Name: "tars_mindmap_context", Description: "读取思维导图上下文（markdown 或 json），适合作为智能体上下文",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{
				"id":        map[string]interface{}{"type": "string", "description": "导图 ID"},
				"format":    map[string]interface{}{"type": "string", "description": "markdown（默认）或 json"},
				"max_runes": map[string]interface{}{"type": "number", "description": "最大字符数（默认 12000）"},
			}, "required": []string{"id"}},
			Handler: func(a map[string]interface{}) (interface{}, error) {
				id, _ := a["id"].(string)
				id = strings.TrimSpace(id)
				if !mindmap.IsSafeID(id) {
					return map[string]interface{}{"error": "导图 ID 非法"}, nil
				}
				store := mindmapStore()
				doc, err := store.Load(id)
				if err != nil {
					return map[string]interface{}{"error": err.Error()}, nil
				}
				rt := mindmapRuntimeView(store, id)
				format, _ := a["format"].(string)
				maxRunes := 0
				if f, ok := a["max_runes"].(float64); ok {
					maxRunes = int(f)
				}
				context := mindmap.BuildContext(doc, rt, mindmap.ContextOptions{
					Format: format, MaxRunes: maxRunes, IncludeRuns: true, OutputRunes: 1200, IncludeEmpty: true,
				})
				return map[string]interface{}{
					"mindmapId": id, "version": doc.Version, "runtime": rt.Status, "context": context,
				}, nil
			},
		},
	}
}
