package main

// mesh_api.go —— v5.4 Mesh 控制面最小 API。
//
// 只暴露两件事：sidecar 是否真的可执行；一次 DRF 放置请求。后者优先交给
// Rust tsg-meshd（独立进程），失败或未安装时回退 Go 单机调度，并在响应里
// 明确 engine 字段，避免把回退结果伪装成跨机组网已生效。

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/mesh"
)

func handleMeshStatus(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	path := mesh.LocateRustSidecar()
	sidecar := mesh.RustSidecar{Path: path}
	status := map[string]interface{}{
		"platform":     mesh.Platform(),
		"available":    false,
		"path":         path,
		"enabled":      meshEnabled(),
		"autoDiscover": meshAutoDiscover(),
	}
	if running, addr := meshDiscoverySnapshot(); running {
		status["discovery"] = map[string]interface{}{"running": true, "addr": addr}
	} else {
		status["discovery"] = map[string]interface{}{"running": false}
		if msg := meshDiscoveryError(); msg != "" {
			status["discovery"].(map[string]interface{})["error"] = msg
		}
	}
	if path != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if version, err := sidecar.Version(ctx); err == nil {
			status["available"] = true
			status["version"] = version
		} else {
			status["error"] = err.Error()
		}
	}
	kernel.WriteJSON(w, status)
}

func handleMeshSchedule(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	var req mesh.WireRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid JSON: " + err.Error()})
		return
	}
	now := time.Now()
	if req.NowMS > 0 {
		now = time.UnixMilli(req.NowMS)
	}

	engine := "go"
	path := mesh.LocateRustSidecar()
	response := map[string]interface{}{"engine": engine}
	if path != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if result, err := (mesh.RustSidecar{Path: path}).Schedule(ctx, req); err == nil {
			response["engine"] = "rust"
			response["assignments"] = result.Assignments
			response["rejects"] = result.Rejects
			kernel.WriteJSON(w, response)
			return
		} else {
			response["fallbackReason"] = err.Error()
		}
	}

	jobs := make([]mesh.Job, 0, len(req.Jobs))
	for _, j := range req.Jobs {
		jobs = append(jobs, j.ToJob())
	}
	assignments, rejects := mesh.Schedule(jobs, req.Offers, now)
	response["assignments"] = assignments
	response["rejects"] = rejects
	kernel.WriteJSON(w, response)
}
