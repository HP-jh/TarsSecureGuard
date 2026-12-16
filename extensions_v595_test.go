package main

// v5.5.95 新能力测试：模块锁定 / 外部插件设置 schema / 知识库 Markdown 导入导出。

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupModulePluginTestEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	oldPath := configPath
	oldCfg := cfg
	oldV3 := v3Config()
	modMu.Lock()
	oldStates := map[string]bool{}
	for k, v := range modStates {
		oldStates[k] = v
	}
	modMu.Unlock()
	hubMu.Lock()
	oldMods := hubMods
	oldRej := hubRejected
	oldRejK := hubRejectedK
	hubMods = map[string]*sidecarModule{}
	hubRejected = map[string]sidecarRejected{}
	hubRejectedK = map[string]string{}
	hubMu.Unlock()

	configPath = filepath.Join(dir, "config.json")
	if err := os.MkdirAll(filepath.Join(dir, "modules.d", "demo"), 0o755); err != nil {
		t.Fatal(err)
	}
	artifact := filepath.Join(dir, "modules.d", "demo", "demo.sh")
	if err := os.WriteFile(artifact, []byte("#!/bin/sh\necho hi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	man := map[string]interface{}{
		"id": "demo", "name": "Demo Plugin", "version": "1.2.3",
		"description": "用于测试的演示插件", "category": "tools",
		"artifact": "demo.sh", "command": []string{artifact},
		"settings": []map[string]interface{}{
			{"key": "apiKey", "label": "API Key", "type": "password", "sensitive": true},
			{"key": "timeout", "label": "超时", "type": "number", "min": 1, "max": 120, "default": 10},
			{"key": "enabled", "label": "启用增强", "type": "boolean", "default": false},
			{"key": "mode", "label": "模式", "type": "select", "options": []map[string]interface{}{{"value": "fast", "label": "速度优先"}, {"value": "safe", "label": "稳定优先"}}},
			{"key": "note", "label": "备注", "type": "text"},
		},
	}
	raw, _ := json.Marshal(man)
	if err := os.WriteFile(filepath.Join(dir, "modules.d", "demo.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	cfgMu.Lock()
	cfg.Modules = map[string]bool{}
	cfg.V3Config.Sidecar.Modules = map[string]SidecarPin{}
	publishCfgLocked()
	cfgMu.Unlock()
	loadV3Config([]byte(`{"sidecar":{"modules":{}}}`))

	t.Cleanup(func() {
		configPath = oldPath
		cfgMu.Lock()
		cfg = oldCfg
		publishCfgLocked()
		cfgMu.Unlock()
		b, _ := json.Marshal(oldV3)
		loadV3Config(b)
		modMu.Lock()
		modStates = oldStates
		modMu.Unlock()
		hubMu.Lock()
		hubMods = oldMods
		hubRejected = oldRej
		hubRejectedK = oldRejK
		hubMu.Unlock()
	})
	return dir
}

func TestImmutableModuleLockReason(t *testing.T) {
	for _, id := range []string{"semanticGuard", "chatApi", "localModels"} {
		if moduleLockReason(id) == "" {
			t.Fatalf("模块 %s 应被锁定", id)
		}
		if err := setModuleEnabled(id, false); err == nil {
			t.Fatalf("锁定模块 %s 不应允许关闭", id)
		}
		if !moduleEnabledByID(id) && id == "semanticGuard" {
			t.Fatal("semanticGuard 应保持开启")
		}
	}
	if moduleLockReason("webSearch") != "" {
		t.Fatal("普通工具模块不应被锁定")
	}
}

func TestPluginModuleListToggleAndSettings(t *testing.T) {
	setupModulePluginTestEnv(t)
	list := externalModuleList()
	if len(list) != 1 {
		t.Fatalf("应发现 1 个外部插件，实际 %d", len(list))
	}
	item := list[0]
	if item["id"] != "plugin:demo" || item["source"] != "plugin" || item["name"] != "Demo Plugin" {
		t.Fatalf("插件展示字段不对: %+v", item)
	}
	if item["enabled"] != true || item["description"] != "用于测试的演示插件" {
		t.Fatalf("插件默认启用或描述错误: %+v", item)
	}
	schema, ok := item["settingsSchema"].([]moduleSettingSchema)
	if !ok || len(schema) != 5 {
		t.Fatalf("settingsSchema 应解析出 5 项: %#v", item["settingsSchema"])
	}
	if err := setPluginModuleEnabled("demo", false); err != nil {
		t.Fatalf("停用插件失败: %v", err)
	}
	cfgMu.RLock()
	disabled, ok := cfg.Modules["plugin:demo"]
	cfgMu.RUnlock()
	if !ok || disabled {
		t.Fatal("插件停用开关未写入 cfg.Modules")
	}
	applyModulesFromConfig()
	cfgMu.RLock()
	preserved, ok := cfg.Modules["plugin:demo"]
	cfgMu.RUnlock()
	if !ok || preserved {
		t.Fatal("applyModulesFromConfig 抹掉了 plugin:demo 开关")
	}
	if err := setPluginModuleEnabled("demo", true); err != nil {
		t.Fatalf("启用插件失败: %v", err)
	}

	applied, err := setPluginModuleSettings("demo", map[string]interface{}{
		"apiKey": "super-secret", "timeout": float64(30), "enabled": true, "mode": "fast", "note": "hello",
	})
	if err != nil {
		t.Fatalf("保存插件设置失败: %v", err)
	}
	if applied["apiKey"] != "[已隐藏]" {
		t.Fatalf("敏感字段应脱敏返回: %v", applied["apiKey"])
	}
	if applied["timeout"] != float64(30) || applied["mode"] != "fast" || applied["note"] != "hello" {
		t.Fatalf("设置返回值不对: %+v", applied)
	}
	pin := v3Config().Sidecar.Modules["demo"]
	rawCfg := parsePluginConfigMap(pin.Config)
	if rawCfg["apiKey"] != "super-secret" || rawCfg["timeout"] != float64(30) {
		t.Fatalf("落盘配置不对: %+v", rawCfg)
	}
	if _, err := setPluginModuleSettings("demo", map[string]interface{}{"timeout": float64(0)}); err == nil {
		t.Fatal("低于 min 的数字应被拒绝")
	}
	if _, err := setPluginModuleSettings("demo", map[string]interface{}{"unknown": "x"}); err == nil {
		t.Fatal("未声明的设置项应被拒绝")
	}
	if _, err := setPluginModuleSettings("demo", map[string]interface{}{"apiKey": "", "note": "next"}); err != nil {
		t.Fatalf("更新非敏感字段失败: %v", err)
	}
	if got := parsePluginConfigMap(v3Config().Sidecar.Modules["demo"].Config); got["apiKey"] != "super-secret" {
		t.Fatalf("留空敏感字段应保留旧值: %+v", got)
	}
	// HTTP 入口同样做输入校验
	req := httptest.NewRequest(http.MethodPost, "/api/admin/modules/settings", strings.NewReader(`{"id":"plugin:demo","settings":{"mode":"unknown"}}`))
	req.RemoteAddr = "127.0.0.1:40123"
	w := httptest.NewRecorder()
	handleModuleSettings(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("非法 select 值应返回 400，实际 %d %s", w.Code, w.Body.String())
	}
	// 设置清单读取时敏感字段不泄露
	for _, it := range externalModuleList() {
		vals, _ := it["settings"].(map[string]interface{})
		if vals["apiKey"] == "super-secret" {
			t.Fatal("externalModuleList 泄露了敏感设置明文")
		}
	}
}

func readZipFiles(t *testing.T, b64 string) map[string]string {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("base64 解码失败: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("zip 解析失败: %v", err)
	}
	out := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("打开 zip 文件 %s 失败: %v", f.Name, err)
		}
		content, _ := io.ReadAll(rc)
		_ = rc.Close()
		out[f.Name] = string(content)
	}
	return out
}

func TestKBMarkdownImportAndExport(t *testing.T) {
	kbTestServer(t)
	importBody := map[string]interface{}{
		"files": []map[string]string{
			{
				"name": "gateway.md",
				"content": "---\n" +
					"title: 网关笔记\n" +
					"tags: [alpha, beta]\n" +
					"category: policy\n" +
					"level: 1\n" +
					"aliases:\n  - 网关\n" +
					"---\n\n# 标题\n\n正文含 [[Other Note|别名]] 和 #gamma 标签，以及 **加粗**。\n",
			},
			{"name": "plain.md", "content": "# 另一条\n\n普通 Markdown 内容。\n"},
		},
	}
	raw, _ := json.Marshal(importBody)
	req := httptest.NewRequest(http.MethodPost, "/api/kb/markdown/import", bytes.NewReader(raw))
	req.RemoteAddr = "127.0.0.1:40124"
	w := httptest.NewRecorder()
	handleKBMarkdownImport(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("导入 Markdown 失败: %d %s", w.Code, w.Body.String())
	}
	var imp struct {
		Count   int `json:"count"`
		Entries []struct {
			ID    string   `json:"id"`
			Links []string `json:"links"`
			Tags  []string `json:"tags"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &imp); err != nil || imp.Count != 2 {
		t.Fatalf("导入结果不对: %s", w.Body.String())
	}
	entry, err := kb.Get(imp.Entries[0].ID)
	if err != nil {
		t.Fatalf("取回导入条目失败: %v", err)
	}
	if entry.Format != "markdown" || len(entry.Links) == 0 || entry.Links[0] != "Other Note" {
		t.Fatalf("Markdown 元数据未保存: %+v", entry)
	}
	if !containsStr(entry.Tags, "alpha") || !containsStr(entry.Tags, "gamma") {
		t.Fatalf("frontmatter/#tag 标签未解析: %v", entry.Tags)
	}

	exportReq := func(target string) (*httptest.ResponseRecorder, map[string]interface{}) {
		b, _ := json.Marshal(map[string]string{"target": target})
		r := httptest.NewRequest(http.MethodPost, "/api/kb/markdown/export", bytes.NewReader(b))
		r.RemoteAddr = "127.0.0.1:40125"
		rec := httptest.NewRecorder()
		handleKBMarkdownExport(rec, r)
		var out map[string]interface{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, out
	}
	rec, out := exportReq("obsidian")
	if rec.Code != http.StatusOK {
		t.Fatalf("Obsidian 导出失败: %d %s", rec.Code, rec.Body.String())
	}
	obsFiles := readZipFiles(t, out["base64"].(string))
	if _, ok := obsFiles[".obsidian/app.json"]; !ok {
		t.Fatal("Obsidian 导出缺少 .obsidian/app.json")
	}
	foundNote := false
	for name, content := range obsFiles {
		if strings.Contains(content, "tsg_id: \""+entry.ID+"\"") {
			foundNote = true
			if !strings.Contains(content, "tags:") || !strings.Contains(content, "[[Other Note|别名]]") {
				t.Fatalf("Obsidian 导出笔记缺少 frontmatter tags 或 wikilink: %s", name)
			}
		}
	}
	if !foundNote {
		t.Fatal("Obsidian 导出 zip 中找不到导入的笔记")
	}

	rec, out = exportReq("notion")
	if rec.Code != http.StatusOK {
		t.Fatalf("Notion 导出失败: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(out["instructions"].(string), "Notion") {
		t.Fatalf("Notion 导出应带导入说明: %v", out["instructions"])
	}
	notionFiles := readZipFiles(t, out["base64"].(string))
	if _, ok := notionFiles[".obsidian/app.json"]; ok {
		t.Fatal("Notion 导出不应包含 .obsidian 配置")
	}
	foundNotion := false
	for name, content := range notionFiles {
		if strings.Contains(content, "网关笔记") && strings.Contains(content, "[别名](Other Note.md)") {
			foundNotion = true
			if strings.Contains(content, "---\n") || !strings.Contains(content, "> TSG 知识条目") {
				t.Fatalf("Notion 导出不应保留 YAML frontmatter，且应有元数据引用块: %s\n%s", name, content)
			}
		}
	}
	if !foundNotion {
		t.Fatal("Notion 导出 zip 中找不到转换后的笔记")
	}
	rec, _ = exportReq("unknown")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("未知导出目标应返回 400，实际 %d", rec.Code)
	}
}

func TestKBIngestRejectsBuiltinEdit(t *testing.T) {
	kbTestServer(t)
	entries := kb.List("", LevelPublic)
	if len(entries) == 0 {
		t.Fatal("缺少内置条目")
	}
	var builtinID string
	for _, e := range entries {
		if e.Builtin {
			builtinID = e.ID
			break
		}
	}
	if builtinID == "" {
		t.Fatal("没有内置条目可供测试")
	}
	body, _ := json.Marshal(map[string]interface{}{"id": builtinID, "title": "覆盖", "content": "不应覆盖", "category": "policy"})
	req := httptest.NewRequest(http.MethodPost, "/api/kb/ingest", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:40126"
	w := httptest.NewRecorder()
	handleKBUnifiedIngest(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("覆盖内置条目应返回 409，实际 %d %s", w.Code, w.Body.String())
	}
}
