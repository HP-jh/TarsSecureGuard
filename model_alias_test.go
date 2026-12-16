package main

// v4.10.1 测试套件 — Model Alias + Protocol Translator（Sticky Router 已于 v5.0 移除，由 provider 熔断替代）

import (
	"testing"
)

// ===================== Model Alias Tests =====================

func TestResolveModelAlias(t *testing.T) {
	cfgMu.Lock()
	defer cfgMu.Unlock()
	// 构造测试配置
	cfg.V4101Config.ModelAliases = []ModelAlias{
		{Alias: "c37", Target: "claude-3-7-sonnet-20250219", ProviderID: "anthropic"},
		{Alias: "gpt4", Target: "gpt-4o", ProviderID: ""},
		{Alias: "ds", Target: "deepseek-chat", ProviderID: "deepseek"},
	}
	initModelAliases()

	cases := []struct {
		input   string
		wantT   string
		wantPID string
		wantOk  bool
	}{
		{"c37", "claude-3-7-sonnet-20250219", "anthropic", true},
		{"C37", "claude-3-7-sonnet-20250219", "anthropic", true}, // 大小写不敏感
		{"gpt4", "gpt-4o", "", true},
		{"ds", "deepseek-chat", "deepseek", true},
		{"unknown", "unknown", "", false},
		{"", "", "", false},
	}
	for _, c := range cases {
		t.Run(c.input, func(t *testing.T) {
			gotT, gotPID, gotOk := resolveModelAlias(c.input)
			if gotOk != c.wantOk {
				t.Fatalf("ok: got %v, want %v", gotOk, c.wantOk)
			}
			if gotOk {
				if gotT != c.wantT {
					t.Fatalf("target: got %s, want %s", gotT, c.wantT)
				}
				if gotPID != c.wantPID {
					t.Fatalf("providerID: got %s, want %s", gotPID, c.wantPID)
				}
			}
		})
	}
}

func TestResolveModelByPrefix(t *testing.T) {
	cases := []struct {
		model     string
		wantPID   string
		wantProto string
	}{
		{"claude-3-sonnet", "anthropic", "anthropic"},
		{"gemini-1.5-pro", "google-gemini", "gemini"},
		{"models/gemini-1.5-flash", "google-gemini", "gemini"},
		{"gpt-4o", "", "openai-compat"},
		{"deepseek-chat", "", "openai-compat"},
	}
	for _, c := range cases {
		t.Run(c.model, func(t *testing.T) {
			pid, proto := resolveModelByPrefix(c.model)
			if pid != c.wantPID || proto != c.wantProto {
				t.Fatalf("got pid=%s proto=%s, want pid=%s proto=%s", pid, proto, c.wantPID, c.wantProto)
			}
		})
	}
}

func TestExpandModelAlias(t *testing.T) {
	if err := loadProviderRegistry(); err != nil {
		t.Fatalf("loadProviderRegistry: %v", err)
	}
	cfgMu.Lock()
	defer cfgMu.Unlock()
	cfg.V4101Config.ModelAliases = []ModelAlias{
		{Alias: "c37", Target: "claude-3-7-sonnet-20250219", ProviderID: "anthropic"},
	}
	initModelAliases()

	cases := []struct {
		input     string
		wantModel string
		wantPID   string
		wantProto string
	}{
		{"c37", "claude-3-7-sonnet-20250219", "anthropic", ""},
		{"anthropic/claude-3", "anthropic/claude-3", "", ""},
		{"gemini-1.5-pro", "gemini-1.5-pro", "google-gemini", "gemini"},
		{"gpt-4o", "gpt-4o", "", "openai-compat"},
	}
	for _, c := range cases {
		t.Run(c.input, func(t *testing.T) {
			m, pid, proto := expandModelAlias(c.input)
			if m != c.wantModel || pid != c.wantPID || proto != c.wantProto {
				t.Fatalf("got model=%s pid=%s proto=%s, want model=%s pid=%s proto=%s",
					m, pid, proto, c.wantModel, c.wantPID, c.wantProto)
			}
		})
	}
}

// ===================== Protocol Translator Helpers =====================

func TestExtractGeminiModelFromPath(t *testing.T) {
	cases := []struct {
		path string
		want string
	}{
		{"/v1beta/models/gemini-1.5-pro:generateContent", "gemini-1.5-pro"},
		{"/v1beta/models/gemini-1.5-flash-latest:generateContent", "gemini-1.5-flash-latest"},
		{"/v1beta/models/unknown", "unknown"},
		{"/other/path", ""},
	}
	for _, c := range cases {
		t.Run(c.path, func(t *testing.T) {
			got := extractGeminiModelFromPath(c.path)
			if got != c.want {
				t.Fatalf("got %s, want %s", got, c.want)
			}
		})
	}
}
