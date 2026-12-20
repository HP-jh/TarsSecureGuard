package main

// audit_external_anchor.go —— v5.8.2 可选审计外部锚定的根包门面。
// 签名、JSONL 日志、HTTP 投递与状态视图在 internal/auditanchor；这里只负责
// 读取根包配置/审计密钥/本地锚点，并暴露 HTTP 接口与后台 worker。
// 默认关闭，不改变本地审计链和既有验签行为。

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/auditanchor"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

var (
	auditExternalAnchorMu      sync.Mutex
	auditExternalAnchorLastRun atomic.Int64 // unixnano of last attempt
)

func auditExternalAnchorPath() string {
	if v := os.Getenv("TSG_AUDIT_EXTERNAL_ANCHOR_PATH"); v != "" {
		return v
	}
	return filepath.Join(appDir(), "state", "audit-external-anchors.jsonl")
}

func auditExternalAnchorConfig() auditanchor.Config {
	cfgMu.RLock()
	a := cfg.Audit.Anchor
	cfgMu.RUnlock()
	return auditanchor.Config{Enabled: a.Enabled, URL: strings.TrimSpace(a.URL), IntervalMinutes: a.IntervalMinutes}
}

func auditExternalAnchorService() *auditanchor.Service {
	return &auditanchor.Service{
		Dir:     filepath.Dir(auditExternalAnchorPath()),
		Version: version,
		Config:  auditExternalAnchorConfig,
		GetKey:  auditKeyForWrite,
		GetAnchor: func() (auditanchor.AnchorInfo, bool, string) {
			auditAnchorMu.Lock()
			defer auditAnchorMu.Unlock()
			l, ok, aborted := auditAnchorLastLocked()
			return auditanchor.AnchorInfo{Day: l.Day, Seq: l.Seq, Root: l.Root, At: l.At, Mac: l.Mac}, ok, aborted
		},
	}
}

func externalAnchorCreate() (auditanchor.Checkpoint, bool, auditanchor.Delivery, error) {
	conf := auditExternalAnchorConfig()
	if !conf.Enabled {
		return auditanchor.Checkpoint{}, false, auditanchor.Delivery{}, errors.New("审计外部锚定未启用（audit.anchor.enabled=false）")
	}
	if err := auditanchor.ValidURL(conf.URL); err != nil {
		return auditanchor.Checkpoint{}, false, auditanchor.Delivery{}, err
	}
	auditExternalAnchorMu.Lock()
	defer auditExternalAnchorMu.Unlock()
	auditExternalAnchorLastRun.Store(time.Now().UnixNano())
	return auditExternalAnchorService().Create()
}

func externalAnchorStatusView() map[string]interface{} {
	return auditExternalAnchorService().StatusView()
}

// externalAnchorDue 报告是否到达下一次检查点间隔。
func externalAnchorDue(intervalMin int, now time.Time) bool {
	last := auditExternalAnchorLastRun.Load()
	if last == 0 {
		return true
	}
	return now.Sub(time.Unix(0, last)) >= time.Duration(intervalMin)*time.Minute
}

// externalAnchorWorker 周期检查配置与间隔；默认关闭时不读写任何文件。
func externalAnchorWorker() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for now := range t.C {
		conf := auditExternalAnchorConfig()
		iv := conf.IntervalMinutes
		if iv <= 0 {
			iv = 60
		}
		if !conf.Enabled || !externalAnchorDue(iv, now) {
			continue
		}
		if _, _, _, err := externalAnchorCreate(); err != nil {
			logMsg("[AUDIT-ANCHOR] 外部锚定检查点失败: " + err.Error())
		}
	}
}

// handleAuditExternalAnchor：GET 状态（全局审计视野）/ POST 立即生成并投递（global_admin）。
func handleAuditExternalAnchor(w http.ResponseWriter, r *http.Request) {
	id, ok := identityFromRequest(r)
	if !ok || (!id.Global && id.Role != "global_admin" && id.Role != "global_auditor") {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "审计外部锚定需要全局审计视野（global_admin / global_auditor）"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		kernel.WriteJSON(w, map[string]interface{}{"success": true, "externalAnchor": externalAnchorStatusView()})
	case http.MethodPost:
		if !id.Global && id.Role != "global_admin" {
			kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "生成/投递外部锚点需要 global_admin"})
			return
		}
		cp, created, delivery, err := externalAnchorCreate()
		if err != nil {
			kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		status := http.StatusOK
		if !delivery.OK {
			status = http.StatusBadGateway
		}
		kernel.WriteJSONStatus(w, status, map[string]interface{}{
			"success":        delivery.OK,
			"created":        created,
			"checkpoint":     cp,
			"delivery":       delivery,
			"externalAnchor": externalAnchorStatusView(),
		})
	default:
		kernel.WriteJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed: GET or POST"})
	}
}
