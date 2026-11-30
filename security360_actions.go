package main

// v5.5.7：安全 360 的"处置类"写操作单独成文件（security360.go 已逼近 800 行上限）。
// 这里每个动作都必须落审计，且未知 id 必须回 404——旧实现固定 ok:true，
// 前端会把"没找到"当成"已处置"。

import (
	"encoding/json"
	"net/http"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

func handleSecurity360ResolveThreat(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}

	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	// v5.5.7：处置动作必须留痕；未知 id 不再假装成功（此前固定回 ok:true）
	sec360Mu.Lock()
	t, ok := threatDB[req.ID]
	if ok {
		t.Resolved = true
	}
	sec360Mu.Unlock()

	actor := "unknown"
	if name, _, got := userFromRequest(r); got {
		actor = name
	}
	if !ok {
		auditLog("SEC360_THREAT_RESOLVE_MISS", actor, "未知威胁 id="+req.ID)
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "未知威胁 id: " + req.ID})
		return
	}
	auditLog("SEC360_THREAT_RESOLVE", actor, "威胁已标记处置 id="+req.ID+" title="+t.Title)
	kernel.WriteJSON(w, map[string]interface{}{"ok": true})
}

func handleSecurity360QuarantineRestore(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}

	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	// v5.5.7：恢复动作必须留痕；未知 id 回 404 而不是假装成功
	sec360Mu.Lock()
	q, ok := quarantineDB[req.ID]
	if ok {
		delete(quarantineDB, req.ID)
		// 恢复威胁为未隔离
		if t, ok2 := threatDB[q.ThreatID]; ok2 {
			t.Quarantined = false
		}
	}
	sec360Mu.Unlock()

	actor := "unknown"
	if name, _, got := userFromRequest(r); got {
		actor = name
	}
	if !ok {
		auditLog("SEC360_QUARANTINE_RESTORE_MISS", actor, "未知隔离项 id="+req.ID)
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "未知隔离项 id: " + req.ID})
		return
	}
	auditLog("SEC360_QUARANTINE_RESTORE", actor, "隔离项已恢复 id="+req.ID+" threat="+q.ThreatID)
	kernel.WriteJSON(w, map[string]interface{}{"ok": true})
}
