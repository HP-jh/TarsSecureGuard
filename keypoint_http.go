package main

// keypoint_http.go —— 关键点编排管理端接口（v5.5.97）。
//   GET  /api/admin/keypoints   注册表 + 当前配置 + 解析后的关键点计划
//   POST /api/admin/keypoints   更新预设/顺序/禁用/覆盖/生效画布（reset=true 恢复默认）

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

func handleKeypoints(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		cfgSnap, flows := keypointConfigHTTP()
		pid := strings.TrimSpace(r.URL.Query().Get("persona"))
		if pid == "" {
			pid = currentPersona().ID
		}
		var flow *CanvasFlow
		if cid := strings.TrimSpace(r.URL.Query().Get("canvas")); cid != "" {
			if f := findCanvasFlow(flows, cid); f != nil {
				cp := cloneCanvasFlow(*f)
				flow = &cp
			}
		}
		plan := resolveKeypointPlanWith(pid, flow)
		personas := make([]map[string]interface{}, 0, len(builtInPersonas))
		for i := range builtInPersonas {
			p := &builtInPersonas[i]
			personas = append(personas, map[string]interface{}{
				"id": p.ID, "name": p.Name, "icon": p.Icon, "description": p.Description,
			})
		}
		flowSummaries := make([]map[string]interface{}, 0, len(flows))
		for _, f := range flows {
			flowSummaries = append(flowSummaries, map[string]interface{}{
				"id": f.ID, "name": f.Name, "persona": f.Persona, "active": f.ID == cfgSnap.ActiveCanvas,
				"nodeCount": len(f.Nodes), "edgeCount": len(f.Edges),
			})
		}
		kernel.WriteJSON(w, map[string]interface{}{
			"ok": true, "moduleEnabled": moduleEnabledByID("keypointOrchestration"),
			"registry": keypointRegistry, "config": cfgSnap, "plan": plan,
			"personas": personas, "modes": gatewayPolicyPresets(),
			"canvasFlows":  flowSummaries,
			"securityNote": "security.inbound / tool.guard / model.execute / audit.trace 为安全锁定关键点，不可关闭或后移",
		})
		return
	}
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		Reset bool `json:"reset"`
		KeypointCfg
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	got, errs := applyKeypointConfig(req.KeypointCfg, req.Reset)
	if len(errs) > 0 {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]interface{}{
			"ok": false, "error": "关键点配置未通过校验", "errors": errs,
		})
		return
	}
	auditLog("KEYPOINT_CONFIG", "admin", "preset="+pickStr(got.Preset, "auto")+" activeCanvas="+pickStr(got.ActiveCanvas, "-"))
	plan := resolveKeypointPlan("")
	kernel.WriteJSON(w, map[string]interface{}{
		"ok": true, "success": true, "config": got, "plan": plan,
	})
}
