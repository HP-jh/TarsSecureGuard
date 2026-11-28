package main

// configschema_test.go —— 配置版本化验收。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigMigrationsChainValid(t *testing.T) {
	if err := ValidateConfigMigrations(); err != nil {
		t.Fatalf("迁移链自检失败: %v", err)
	}
}

func TestMigrateLegacyConfigStampsVersion(t *testing.T) {
	legacy := []byte(`{"cloud":{"openai":{"apiKey":"sk-123456"}},"unknownField":{"keep":"me"}}`)
	out, ver, err := migrateConfigData(legacy)
	if err != nil {
		t.Fatalf("迁移失败: %v", err)
	}
	if ver != currentSchemaVersion {
		t.Fatalf("迁移后版本应为 %d，得到 %d", currentSchemaVersion, ver)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("迁移输出不是合法 JSON: %v", err)
	}
	// 未知字段必须保留：老二进制不认识的新字段不该被抹掉
	if _, ok := m["unknownField"]; !ok {
		t.Fatal("未知字段在迁移中被丢弃")
	}
	// 0→1 的补位：审计开关被写实为 true
	sec := m["security"].(map[string]interface{})
	if sec["auditLogEnabled"] != true {
		t.Fatalf("auditLogEnabled 应补为 true，得到 %v", sec["auditLogEnabled"])
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	cur := []byte(`{"schemaVersion":1,"security":{"auditLogEnabled":false}}`)
	out, ver, err := migrateConfigData(cur)
	if err != nil || ver != 1 {
		t.Fatalf("已是当前版本应原样通过: %v/%d", err, ver)
	}
	if string(out) != string(cur) {
		t.Fatal("同版本配置不应被重新序列化（会打乱用户排版）")
	}
}

func TestMigrateRejectsFutureVersion(t *testing.T) {
	future := []byte(`{"schemaVersion":99,"cloud":{}}`)
	if _, _, err := migrateConfigData(future); err == nil || !strings.Contains(err.Error(), "高于") {
		t.Fatalf("未来版本必须拒绝加载，得到 %v", err)
	}
}

func TestMigrateRejectsBrokenJSON(t *testing.T) {
	if _, _, err := migrateConfigData([]byte("{not json")); err == nil {
		t.Fatal("坏 JSON 应报错")
	}
	if _, _, err := migrateConfigData([]byte(`{"schemaVersion":"x"}`)); err == nil {
		t.Fatal("非数字 schemaVersion 应报错")
	}
}

func TestApplyConfigSchemaBacksUp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	legacy := []byte(`{"cloud":{"openai":{"apiKey":"sk-old"}}}`)
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	out, changed, err := applyConfigSchema(legacy, path)
	if err != nil || !changed {
		t.Fatalf("历史配置应触发迁移: %v changed=%v", err, changed)
	}
	if !strings.Contains(string(out), `"schemaVersion": 1`) {
		t.Fatalf("迁移输出缺版本号: %s", out)
	}
	matches, _ := filepath.Glob(path + ".bak-schema-*")
	if len(matches) == 0 {
		t.Fatal("迁移前必须留备份")
	}
	bak, _ := os.ReadFile(matches[0])
	if string(bak) != string(legacy) {
		t.Fatal("备份内容必须是原文件")
	}
}

func TestSaveConfigWritesVersion(t *testing.T) {
	dir := t.TempDir()
	oldPath := configPath
	configPath = filepath.Join(dir, "config.json")
	defer func() { configPath = oldPath }()

	cfgMu.Lock()
	cfg.SchemaVersion = 0
	cfgMu.Unlock()
	saveConfig()

	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"schemaVersion": 1`) {
		t.Fatalf("落盘必须带当前版本号: %s", data)
	}
}
