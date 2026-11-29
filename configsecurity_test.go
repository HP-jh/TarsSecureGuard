package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// v5.4.1 回归：全新安装（无 config.json）首次 loadConfig + saveConfig 后，
// 落盘的审计开关与 PII 脱敏开关必须是 true。此前默认 true 只在"读到配置
// 且键缺失"的分支补，首次安装把零值 false 固化，审计链默认静默关闭。
func TestFreshInstallDefaultsAuditAndPIIOn(t *testing.T) {
	dir := t.TempDir()
	oldPath := configPath
	configPath = filepath.Join(dir, "config.json")
	defer func() { configPath = oldPath }()

	cfgMu.Lock()
	cfg = Config{}
	cfgMu.Unlock()
	loadConfig()
	cfgMu.RLock()
	auditOn := cfg.Security.AuditLogEnabled
	piiOn := cfg.Security.PIIMaskEnabled
	cfgMu.RUnlock()
	if !auditOn || !piiOn {
		t.Fatalf("fresh install defaults: audit=%v pii=%v, want true/true", auditOn, piiOn)
	}

	saveConfig()
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var disk struct {
		Security struct {
			AuditLogEnabled bool `json:"auditLogEnabled"`
			PIIMaskEnabled  bool `json:"piimaskEnabled"`
		} `json:"security"`
	}
	if err := json.Unmarshal(data, &disk.Security); err == nil && json.Unmarshal(data, &disk) == nil {
		if !disk.Security.AuditLogEnabled || !disk.Security.PIIMaskEnabled {
			t.Fatalf("persisted config: audit=%v pii=%v, want true/true", disk.Security.AuditLogEnabled, disk.Security.PIIMaskEnabled)
		}
	}

	// 显式 false 必须仍然生效（用户关闭权不受影响）
	explicit := []byte(`{"security":{"auditLogEnabled":false,"piimaskEnabled":false}}`)
	if err := os.WriteFile(configPath, explicit, 0o600); err != nil {
		t.Fatal(err)
	}
	loadConfig()
	cfgMu.RLock()
	auditOff := cfg.Security.AuditLogEnabled
	piiOff := cfg.Security.PIIMaskEnabled
	cfgMu.RUnlock()
	if auditOff || piiOff {
		t.Fatalf("explicit false overridden: audit=%v pii=%v", auditOff, piiOff)
	}
}
