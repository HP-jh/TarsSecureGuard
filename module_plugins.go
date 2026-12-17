package main

// 模块与插件扩展（v5.5.97）。
//
// 在既有 two 层模块体系上补齐用户可感知的“设置 → 模块 / 插件”能力：
//   - 不可变模块：安全底座与核心入口在注册表层直接锁定，配置/API/热重载都不能关；
//   - 内置功能模块：可在设置页直接开关（沿用 modules.go 的依赖拓扑与落盘管线）；
//   - 外部插件模块：复用 sidecarHub（modules.d/<id>.json + SHA-256 钉扎），
//     manifest 可声明 description/category/settings，前端按 schema 自动渲染设置表单，
//     设置保存在 config.json 的 sidecar.modules.<id>.config 并经 /init 热下发。
//
// 铁律：外部插件的启用/设置不绕过既有钉扎、低权限与 WAF/RBAC 代理链。

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

// immutableModuleReasons 不可变模块及原因。security-core 单独在 modules.go 中展示；
// 这里覆盖注册表里的安全/核心底座，任何配置、API 与热重载都不能把它们关掉。
var immutableModuleReasons = map[string]string{
	"chatApi":       "核心对话入口（/v1 兼容层），关闭会中断模型调用安全链",
	"localModels":   "本地模型生命周期底座，模型管理与兼容入口依赖它",
	"semanticGuard": "安全防护模块（语义护栏），不可关闭",
}

func moduleLockReason(id string) string { return immutableModuleReasons[id] }

var (
	errModuleImmutable  = errors.New("模块强制加载，不可关闭")
	errModuleUnknown    = errors.New("未知模块")
	errPluginUnknown    = errors.New("未知插件模块")
	errPluginSettingBad = errors.New("插件设置校验失败")
)

func pluginModuleConfigKey(id string) string { return "plugin:" + id }

func copyPluginModuleFlags(dst, src map[string]bool) {
	for k, v := range src {
		if strings.HasPrefix(k, "plugin:") {
			dst[k] = v
		}
	}
}

// moduleSettingSchema 外部插件在 manifest 中声明的单个设置项。
// type 支持 string / text / password / number / boolean / select。
type moduleSettingSchema struct {
	Key         string                `json:"key"`
	Label       string                `json:"label,omitempty"`
	Type        string                `json:"type,omitempty"`
	Description string                `json:"description,omitempty"`
	Placeholder string                `json:"placeholder,omitempty"`
	Default     interface{}           `json:"default,omitempty"`
	Options     []moduleSettingOption `json:"options,omitempty"`
	Min         *float64              `json:"min,omitempty"`
	Max         *float64              `json:"max,omitempty"`
	Sensitive   bool                  `json:"sensitive,omitempty"`
}

type moduleSettingOption struct {
	Value interface{} `json:"value"`
	Label string      `json:"label,omitempty"`
}

func normalizePluginSettingsSchema(in []moduleSettingSchema) []moduleSettingSchema {
	out := make([]moduleSettingSchema, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		s.Key = strings.TrimSpace(s.Key)
		if s.Key == "" || seen[s.Key] || len(out) >= 64 {
			continue
		}
		seen[s.Key] = true
		s.Type = strings.ToLower(strings.TrimSpace(s.Type))
		switch s.Type {
		case "string", "text", "password", "number", "boolean", "select":
		default:
			s.Type = "string"
		}
		if s.Label == "" {
			s.Label = s.Key
		}
		if s.Type == "password" {
			s.Sensitive = true
		}
		if sensitiveSchemaKeys[strings.ToLower(s.Key)] {
			s.Sensitive = true
		}
		out = append(out, s)
	}
	return out
}

func settingKeyIsSensitive(key string, schema []moduleSettingSchema) bool {
	if sensitiveSchemaKeys[strings.ToLower(key)] {
		return true
	}
	for _, s := range schema {
		if s.Key == key {
			return s.Sensitive || s.Type == "password"
		}
	}
	return false
}

// externalModuleView 设置页插件条目的展示模型。
type externalModuleView struct {
	ID             string
	Name           string
	Version        string
	Description    string
	Category       string
	DefaultEnabled bool
	Enabled        bool
	Running        bool
	State          string
	LastError      string
	RejectedReason string
	SettingsSchema []moduleSettingSchema
	Settings       map[string]interface{}
	Config         json.RawMessage
}

func parsePluginConfigMap(raw json.RawMessage) map[string]interface{} {
	out := map[string]interface{}{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return out
	}
	var m map[string]interface{}
	if json.Unmarshal(raw, &m) == nil && m != nil {
		return m
	}
	return out
}

func sanitizePluginSettings(schema []moduleSettingSchema, raw map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(schema))
	for _, s := range schema {
		v, ok := raw[s.Key]
		if !ok {
			if s.Default != nil {
				out[s.Key] = s.Default
			} else if s.Type == "boolean" {
				out[s.Key] = false
			} else {
				out[s.Key] = ""
			}
			continue
		}
		if settingKeyIsSensitive(s.Key, schema) {
			if fmt.Sprint(v) != "" && v != nil {
				out[s.Key] = "[已隐藏]"
			} else {
				out[s.Key] = ""
			}
			continue
		}
		out[s.Key] = v
	}
	return out
}

func pluginModuleEnabled(cfgMods map[string]bool, id string, man sidecarManifest) bool {
	if v, ok := cfgMods[pluginModuleConfigKey(id)]; ok {
		return v
	}
	if man.Enabled != nil {
		return *man.Enabled
	}
	return true
}

// pluginRuntimeEnabled 读取当前配置快照，供 sidecarScan 决定是否拉起。
func pluginRuntimeEnabled(id string, man sidecarManifest) bool {
	cfgMu.RLock()
	mods := cfg.Modules
	cfgMu.RUnlock()
	return pluginModuleEnabled(mods, id, man)
}

func readPluginManifests() []struct {
	Man    sidecarManifest
	Raw    []byte
	Schema []moduleSettingSchema
} {
	dir := sidecarHubDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	type item = struct {
		Man    sidecarManifest
		Raw    []byte
		Schema []moduleSettingSchema
	}
	out := make([]item, 0)
	seen := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil || len(raw) == 0 {
			continue
		}
		var man sidecarManifest
		if json.Unmarshal(raw, &man) != nil || !sidecarIDRe.MatchString(man.ID) || len(man.Command) == 0 || seen[man.ID] {
			continue
		}
		seen[man.ID] = true
		schemaSrc := man.Settings
		if len(schemaSrc) == 0 && len(man.SettingsSchema) > 0 {
			schemaSrc = man.SettingsSchema
		}
		out = append(out, item{Man: man, Raw: raw, Schema: normalizePluginSettingsSchema(schemaSrc)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Man.ID < out[j].Man.ID })
	return out
}

func pluginManifestByID(id string) (sidecarManifest, []moduleSettingSchema, bool) {
	for _, it := range readPluginManifests() {
		if it.Man.ID == id {
			schemaSrc := it.Man.Settings
			if len(schemaSrc) == 0 && len(it.Man.SettingsSchema) > 0 {
				schemaSrc = it.Man.SettingsSchema
			}
			return it.Man, it.Schema, true
		}
	}
	return sidecarManifest{}, nil, false
}

func externalModuleList() []map[string]interface{} {
	manifests := readPluginManifests()
	cfgMu.RLock()
	cfgMods := map[string]bool{}
	for k, v := range cfg.Modules {
		cfgMods[k] = v
	}
	cfgMu.RUnlock()
	pins := v3Config().Sidecar.Modules

	hubMu.Lock()
	mods := make(map[string]*sidecarModule, len(hubMods))
	for id, m := range hubMods {
		cp := *m
		mods[id] = &cp
	}
	rejected := make(map[string]sidecarRejected, len(hubRejected))
	for id, r := range hubRejected {
		rejected[id] = r
	}
	hubMu.Unlock()

	out := make([]map[string]interface{}, 0, len(manifests))
	for _, it := range manifests {
		man := it.Man
		schema := it.Schema
		enabled := pluginModuleEnabled(cfgMods, man.ID, man)
		rawCfg := pins[man.ID].Config
		values := sanitizePluginSettings(schema, parsePluginConfigMap(rawCfg))
		state := "stopped"
		lastErr := ""
		running := false
		if m, ok := mods[man.ID]; ok {
			state = m.State
			lastErr = m.LastErr
			running = m.State == "running"
		}
		rejReason := ""
		if r, ok := rejected[man.ID]; ok {
			rejReason = r.Reason
			if state == "stopped" {
				state = "rejected"
			}
		}
		name := man.Name
		if name == "" {
			name = man.ID
		}
		desc := man.Description
		if desc == "" {
			desc = "外部插件模块（modules.d/" + man.ID + "）"
		}
		cat := strings.TrimSpace(man.Category)
		if cat == "" {
			cat = "tools"
		}
		gw := gatewaySpecOrLegacy(man.Gateway)
		out = append(out, map[string]interface{}{
			"id": pluginModuleConfigKey(man.ID), "pluginId": man.ID, "name": name,
			"description": desc, "version": man.Version,
			"category": cat, "enabled": enabled, "default": man.Enabled == nil || *man.Enabled,
			"locked": false, "lockReason": "", "source": "plugin", "plugin": true,
			"deps": []string{}, "hasWorker": false, "running": running, "state": state,
			"lastError": lastErr, "rejectedReason": rejReason,
			"settingsSchema": schema, "settings": values,
			"configurable": len(schema) > 0,
			"gateway":      gw,
			"capabilities": gw.Capabilities,
			"meshRoles":    gw.MeshRoles,
		})
	}
	return out
}

func setPluginModuleEnabled(id string, enabled bool) error {
	if _, _, ok := pluginManifestByID(id); !ok {
		return fmt.Errorf("%w: %s", errPluginUnknown, id)
	}
	cfgMu.Lock()
	next := map[string]bool{}
	for k, v := range cfg.Modules {
		next[k] = v
	}
	next[pluginModuleConfigKey(id)] = enabled
	cfg.Modules = next
	publishCfgLocked()
	cfgMu.Unlock()
	if err := saveConfigChecked(); err != nil {
		return fmt.Errorf("保存配置失败: %w", err)
	}
	markConfigLoaded()
	sidecarHotRescan()
	return nil
}

func validatePluginSettings(schema []moduleSettingSchema, in, existing map[string]interface{}) (map[string]interface{}, error) {
	byKey := make(map[string]moduleSettingSchema, len(schema))
	for _, s := range schema {
		byKey[s.Key] = s
	}
	out := map[string]interface{}{}
	for k, v := range existing {
		out[k] = v
	}
	for k, v := range in {
		s, ok := byKey[k]
		if !ok {
			return nil, fmt.Errorf("%w: 插件未声明设置项: %s", errPluginSettingBad, k)
		}
		if s.Sensitive || s.Type == "password" {
			str, _ := v.(string)
			if str == "" || str == "[已隐藏]" {
				continue // 留空表示保持已保存的敏感值不变
			}
			v = str
		}
		switch s.Type {
		case "boolean":
			b, ok := v.(bool)
			if !ok {
				return nil, fmt.Errorf("%w: 设置项 %s 需要布尔值", errPluginSettingBad, k)
			}
			out[k] = b
		case "number":
			f, ok := toFloat64(v)
			if !ok || math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, fmt.Errorf("%w: 设置项 %s 需要数字", errPluginSettingBad, k)
			}
			if s.Min != nil && f < *s.Min {
				return nil, fmt.Errorf("%w: 设置项 %s 小于最小值 %v", errPluginSettingBad, k, *s.Min)
			}
			if s.Max != nil && f > *s.Max {
				return nil, fmt.Errorf("%w: 设置项 %s 大于最大值 %v", errPluginSettingBad, k, *s.Max)
			}
			out[k] = f
		case "select":
			str := fmt.Sprint(v)
			matched := false
			for _, opt := range s.Options {
				if fmt.Sprint(opt.Value) == str {
					out[k] = opt.Value
					matched = true
					break
				}
			}
			if !matched {
				return nil, fmt.Errorf("%w: 设置项 %s 的值不在可选项内", errPluginSettingBad, k)
			}
		case "text":
			str, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("%w: 设置项 %s 需要文本", errPluginSettingBad, k)
			}
			if utf8.RuneCountInString(str) > 16384 {
				return nil, fmt.Errorf("%w: 设置项 %s 过长", errPluginSettingBad, k)
			}
			out[k] = str
		default: // string / password
			str, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("%w: 设置项 %s 需要字符串", errPluginSettingBad, k)
			}
			if utf8.RuneCountInString(str) > 2048 {
				return nil, fmt.Errorf("%w: 设置项 %s 过长", errPluginSettingBad, k)
			}
			out[k] = str
		}
	}
	return out, nil
}

func toFloat64(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

// setPluginModuleSettings 校验并落盘插件设置，随后热重载下发到模块 /init。
func setPluginModuleSettings(id string, in map[string]interface{}) (map[string]interface{}, error) {
	man, schema, ok := pluginManifestByID(id)
	if !ok {
		return nil, fmt.Errorf("%w: %s", errPluginUnknown, id)
	}
	if len(schema) == 0 {
		if len(in) > 0 {
			return nil, fmt.Errorf("%w: 插件 %s 未在 manifest 中声明 settings schema", errPluginSettingBad, id)
		}
		return map[string]interface{}{}, nil
	}
	pin := v3Config().Sidecar.Modules[id]
	existing := parsePluginConfigMap(pin.Config)
	merged, err := validatePluginSettings(schema, in, existing)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(merged)
	if err != nil {
		return nil, fmt.Errorf("编码插件设置失败: %w", err)
	}
	withConfigSnapshot(func() {
		if cfg.V3Config.Sidecar.Modules == nil {
			cfg.V3Config.Sidecar.Modules = map[string]SidecarPin{}
		}
		if v3cfg.Sidecar.Modules == nil {
			v3cfg.Sidecar.Modules = map[string]SidecarPin{}
		}
		p := cfg.V3Config.Sidecar.Modules[id]
		p.Config = json.RawMessage(raw)
		cfg.V3Config.Sidecar.Modules[id] = p
		v3cfg.Sidecar.Modules[id] = p
		publishCfgLocked()
	})
	if err := saveConfigChecked(); err != nil {
		return nil, fmt.Errorf("保存配置失败: %w", err)
	}
	markConfigLoaded()
	sidecarHotRescan()
	_ = man
	return sanitizePluginSettings(schema, merged), nil
}

// handleModuleSettings POST /api/admin/modules/settings
// body: {"id":"plugin:<id>","settings":{...}}，按插件 manifest 的 schema 校验并热应用。
func handleModuleSettings(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var body struct {
		ID       string                 `json:"id"`
		Settings map[string]interface{} `json:"settings"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	id := strings.TrimPrefix(strings.TrimSpace(body.ID), "plugin:")
	if id == "" {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "id 不能为空"})
		return
	}
	applied, err := setPluginModuleSettings(id, body.Settings)
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	uname, _, _ := userFromRequest(r)
	auditLog("PLUGIN_SETTINGS_UPDATE", uname, fmt.Sprintf("插件 %s 设置已更新（%d 项）", id, len(body.Settings)))
	kernel.WriteJSON(w, map[string]interface{}{
		"success": true, "id": pluginModuleConfigKey(id), "settings": applied,
	})
}
