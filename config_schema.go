package main

// configschema.go —— config.json 的版本化与迁移链。
//
// 问题：config.json 支持热重载，但没有版本字段。字段一旦改名/改语义，
// 老配置文件被新二进制加载时会发生什么，没有任何机制保证。
//
// 规则（三条，缺一不可）：
//  1. 每个 config.json 都带 schemaVersion；缺省视为 0（历史配置）；
//  2. 迁移只能向前（from → from+1），逐级串行执行，不允许跳级；
//  3. 遇到"未来版本"（schemaVersion > 当前）直接拒绝启动——那是新二进制
//     写的配置，老二进制若照常加载并回写，会把新字段整个抹掉。
//
// 迁移在 runMigrations 里以 map[string]interface{} 做（保留未知字段：
// 老二进制不认识的新字段不该被丢掉）。迁移失败即拒绝启动，且原文件已有备份。

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sort"
	"time"
)

// currentSchemaVersion 当前二进制认识的配置版本。加一个迁移就 +1。
const currentSchemaVersion = 1

// configLoadErr loadConfig 期间记录 schema 级失败（迁移失败/未来版本）。
// 由 main 在加载后检查并拒绝启动——不在 loadConfig 里直接 exit，测试才能跑。
var configLoadErr error

// configMigration 一次单级迁移。
type configMigration struct {
	From int
	To   int
	Name string
	// Fn 就地把 m 改到位；返回错误即中止整条链（fail-closed）。
	Fn func(m map[string]interface{}) error
}

// configMigrations 迁移链，必须按 From 升序且首尾相接。
var configMigrations = []configMigration{
	{
		From: 0, To: 1, Name: "baseline-stamp",
		// 0 → 1：历史上所有"无版本"配置都按 v1 语义解释（v4.x 的字段布局）。
		// 这里只做一件事：把审计日志开关补齐——老配置若整个缺 security.auditLogEnabled，
		// 旧代码按"默认开启"处理，但落盘后会是 false，迁移期一次性写实，避免后续歧义。
		Fn: func(m map[string]interface{}) error {
			sec, ok := m["security"].(map[string]interface{})
			if !ok {
				sec = map[string]interface{}{}
				m["security"] = sec
			}
			if _, exists := sec["auditLogEnabled"]; !exists {
				sec["auditLogEnabled"] = true
			}
			return nil
		},
	},
}

// ValidateConfigMigrations 自检迁移链（编译期常量，测试与启动时都可调用）。
func ValidateConfigMigrations() error {
	if len(configMigrations) == 0 {
		if currentSchemaVersion != 0 {
			return fmt.Errorf("schemaVersion=%d 但没有登记任何迁移", currentSchemaVersion)
		}
		return nil
	}
	sorted := append([]configMigration(nil), configMigrations...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].From < sorted[j].From })
	for i, m := range sorted {
		if m.To != m.From+1 {
			return fmt.Errorf("迁移 %s 只能升一级（%d→%d）", m.Name, m.From, m.To)
		}
		if i > 0 && m.From != sorted[i-1].To {
			return fmt.Errorf("迁移链在 %d→%d 处断开", sorted[i-1].To, m.From)
		}
	}
	if last := sorted[len(sorted)-1].To; last != currentSchemaVersion {
		return fmt.Errorf("迁移链止于 %d，但 currentSchemaVersion=%d", last, currentSchemaVersion)
	}
	return nil
}

// configSchemaOf 读原始 JSON 的 schemaVersion（缺省 0）。
func configSchemaOf(m map[string]interface{}) (int, error) {
	v, ok := m["schemaVersion"]
	if !ok || v == nil {
		return 0, nil
	}
	switch n := v.(type) {
	case float64:
		return int(n), nil
	case json.Number:
		i, err := n.Int64()
		return int(i), err
	default:
		return 0, fmt.Errorf("schemaVersion 类型非法: %T", v)
	}
}

// migrateConfigData 迁移一份配置字节。返回迁移后的字节与最终版本。
// 未发生迁移时原样返回（不重新序列化，避免把用户手写的格式/注释性排版打乱）。
func migrateConfigData(data []byte) ([]byte, int, error) {
	var m map[string]interface{}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, 0, fmt.Errorf("配置不是合法 JSON: %w", err)
	}
	ver, err := configSchemaOf(m)
	if err != nil {
		return nil, 0, err
	}
	if ver > currentSchemaVersion {
		return nil, ver, fmt.Errorf("配置版本 %d 高于本二进制支持的 %d（疑似新版本写出的配置），拒绝加载以免字段被回写覆盖", ver, currentSchemaVersion)
	}
	if ver == currentSchemaVersion {
		return data, ver, nil
	}

	for _, mig := range configMigrations {
		if mig.From < ver {
			continue
		}
		if err := mig.Fn(m); err != nil {
			return nil, ver, fmt.Errorf("迁移 %s（%d→%d）失败: %w", mig.Name, mig.From, mig.To, err)
		}
		ver = mig.To
		m["schemaVersion"] = ver
	}
	if ver != currentSchemaVersion {
		return nil, ver, fmt.Errorf("迁移后版本 %d 仍不等于目标 %d", ver, currentSchemaVersion)
	}

	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, ver, err
	}
	return out, ver, nil
}

// exitOnConfigLoadErr 启动期检查：schema 级失败一律拒绝启动。
// 拒绝启动比"带着默认值跑"安全——默认密钥/默认安全模式不是用户配置的意图。
func exitOnConfigLoadErr() {
	if configLoadErr != nil {
		log.Fatalf("[config] 拒绝启动：%v（原配置未被修改；如为版本回退，请先改 schemaVersion 或恢复备份）", configLoadErr)
	}
}

// backupConfigFile 迁移前备份原文件（迁移是不可逆的，原文件必须留一份）。
func backupConfigFile(path string, data []byte) (string, error) {
	if path == "" {
		return "", nil
	}
	dst := fmt.Sprintf("%s.bak-schema-%s", path, time.Now().Format("20060102-150405"))
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		return "", err
	}
	return dst, nil
}

// applyConfigSchema 在 loadConfig 里调用：迁移 + 按需备份 + 内存副本带上版本号。
// 返回值 data 供后续 json.Unmarshal 使用；changed 表示是否发生过迁移（需要回写）。
func applyConfigSchema(raw []byte, path string) (data []byte, changed bool, err error) {
	if err := ValidateConfigMigrations(); err != nil {
		return nil, false, err
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	migrated, ver, err := migrateConfigData(raw)
	if err != nil {
		return nil, false, err
	}
	if len(migrated) == 0 || string(migrated) == string(raw) {
		return raw, false, nil
	}
	if _, bakErr := backupConfigFile(path, raw); bakErr != nil {
		return nil, false, fmt.Errorf("迁移前备份失败（拒绝继续以免无法回滚）: %w", bakErr)
	}
	auditLog("CONFIG_SCHEMA_MIGRATE", "system", fmt.Sprintf("schema 迁移到 v%d（原文件已备份）", ver))
	return migrated, true, nil
}
