package main

// ===================== v5.0 运维面补接线 =====================
//
// 这一组端点把此前"写完但没挂路由"的只读能力接到管理面：
//   GET  /api/admin/runtime/languages   跨平台运行时能力探测（langprobe）
//   GET  /api/admin/tools/catalog       工具目录（内置 + 自定义 + MCP 计数）
//   GET  /api/admin/kb/backup/export    知识库备份导出（解密内容，admin 限权）
//   GET  /api/admin/v32/pool            连接池指标（原有）
//   POST /api/admin/v32/pool/tune       连接池运行时调参
//
// 所有端点都在 /api/admin 下，自动落 admin.read / admin.write 分类，
// 由 rbacCheck 与审计链统一覆盖，不新开鉴权旁路。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

// handleRuntimeLanguages 返回运行时语言探测报告（首次调用触发探测并缓存）。
func handleRuntimeLanguages(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	rep := getCapabilityReport()
	kernel.WriteJSON(w, map[string]interface{}{
		"version":   version,
		"available": rep.Available,
		"missing":   rep.Missing,
		"selected":  rep.Selected,
		"adapters":  rep.Adapters,
		"recommend": rep.Recommend,
	})
}

// handleToolsCatalog 返回网关认可的工具目录。
// 与 tools_allowlist.go 共用同一注册表，保证"页面上看到的"就是"模型能用的"。
func handleToolsCatalog(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	reg := toolAllowRegistry()
	items := make([]map[string]interface{}, 0, len(reg))
	for name, e := range reg {
		items = append(items, map[string]interface{}{
			"name":        name,
			"source":      e.Source,
			"fingerprint": e.Fingerprint,
		})
	}
	// 稳定排序：同源按名字，跨源先内置后自定义再 MCP
	sortToolCatalog(items)

	custom := customToolDescriptions()
	kernel.WriteJSON(w, map[string]interface{}{
		"version": version,
		"total":   len(items),
		"tools":   items,
		"custom":  custom,
		"mcpPins": mcpPinSnapshot(),
	})
}

func sortToolCatalog(items []map[string]interface{}) {
	rank := func(s string) int {
		switch s {
		case "builtin":
			return 0
		case "custom":
			return 1
		default:
			return 2
		}
	}
	// 小集合，插入排序足够；避免额外依赖 sort.Slice 的反射开销。
	for i := 1; i < len(items); i++ {
		for j := i; j > 0; j-- {
			a, b := items[j-1], items[j]
			ra, _ := a["source"].(string)
			rb, _ := b["source"].(string)
			na, _ := a["name"].(string)
			nb, _ := b["name"].(string)
			if rank(ra) > rank(rb) || (rank(ra) == rank(rb) && na > nb) {
				items[j-1], items[j] = items[j], items[j-1]
			} else {
				break
			}
		}
	}
}

// handleKBBackupExport 导出知识库备份（返回文件名 + 内容，admin 限权 + 审计）。
func handleKBBackupExport(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	if kb == nil {
		kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "知识库未初始化"})
		return
	}
	name, data, err := kb.ExportBackupForCloud(LevelPublic)
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	auditLog("KB_BACKUP_EXPORT", userFromRequestSafe(r), fmt.Sprintf("file=%s bytes=%d", name, len(data)))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// handleV32PoolTune 连接池运行时调参（admin.write）。
// body: {"adaptive":true|false,"maxIdlePerHost":32}
func handleV32PoolTune(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		Adaptive       *bool `json:"adaptive"`
		MaxIdlePerHost *int  `json:"maxIdlePerHost"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid body: " + err.Error()})
		return
	}
	if req.Adaptive != nil {
		poolSetAdaptiveEnabled(*req.Adaptive)
	}
	if req.MaxIdlePerHost != nil {
		n := *req.MaxIdlePerHost
		if n < 5 || n > 200 {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "maxIdlePerHost 必须在 5-200"})
			return
		}
		poolSetMaxIdleConnsPerHost(n)
	}
	auditLog("POOL_TUNE", userFromRequestSafe(r),
		fmt.Sprintf("adaptive=%v maxIdle=%v reusePct=%.2f", req.Adaptive, req.MaxIdlePerHost, poolReuseRatePct()))
	kernel.WriteJSON(w, poolStats())
}

// handleAdminMCPStatus 汇总 MCP 外部服务器与已批准 pin 数量（只读，不拉起进程）。
func handleAdminMCPStatus(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	snap := mcpPinSnapshot()
	servers := 0
	pins := 0
	if m, ok := snap["servers"].(map[string]interface{}); ok {
		servers = len(m)
		for _, v := range m {
			if list, ok := v.([]map[string]string); ok {
				pins += len(list)
			}
		}
	}
	names := strings.TrimSpace(externalServerNames())
	kernel.WriteJSON(w, map[string]interface{}{
		"configured":    names,
		"pinnedServers": servers,
		"pinnedTools":   pins,
		"updatedAt":     snap["updatedAt"],
		"pinFileHint":   "mcp-tool-pins.json",
	})
}
