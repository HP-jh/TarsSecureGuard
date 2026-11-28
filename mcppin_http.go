package main

// mcppin_http.go —— R2 的管理面：钉扎状态查询与显式批准。
//
// 端点：
//   GET  /api/admin/mcp/pins          查看当前钉扎基线（只读）
//   POST /api/admin/mcp/pins/approve  管理员显式批准（body: {server, tool?}）
//
// 批准是唯一的恢复通道：rug pull 命中的工具必须先被人看见、再被人批准，
// 不存在"自动放行"通道（[ZT_DEFAULT_DENY] 的延续）。

import (
	"encoding/json"
	"net/http"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

func handleMCPPinsStatus(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	kernel.WriteJSON(w, mcpPinSnapshot())
}

func handleMCPPinsApprove(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		Server string `json:"server"`
		Tool   string `json:"tool"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if req.Server == "" {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "server 必填"})
		return
	}
	n, err := mcpPinApprove(req.Server, req.Tool)
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "server": req.Server, "pinned": n})
}
