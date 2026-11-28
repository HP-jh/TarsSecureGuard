package main

// chatroute_test.go v4.3.2：出站路由决策层穷举测试。
//
// 改造前没有任何测试覆盖这段决策（全仓 500 个测试函数，路由选择零覆盖），
// 因为它和包级全局绑死。抽出 chatRouteProbe 后可以纯表驱动验证。
//
// 覆盖矩阵 = decideChatRoute 的全部分支：
//   前缀路由 (lmstudio/ ollama/) × 2
//   未指定模型 (auto/local/空/cloud-default) × 4 个探测组合
//   显式模型 (provider / gguf / cloud / lms / ollama / 已加载兜底 / 全无) × 7

import (
	"strings"
	"testing"
)

// fakeProbe 可控探测桩
type fakeProbe struct {
	running     bool
	current     string
	lms         bool
	ollama      bool
	gguf        map[string]bool
	cloud       map[string]bool
	providerHit map[string][2]string // model → {pid, rest}
}

func (f fakeProbe) LocalModelState() (bool, string) { return f.running, f.current }
func (f fakeProbe) LMSReachable() bool              { return f.lms }
func (f fakeProbe) OllamaReachable() bool           { return f.ollama }
func (f fakeProbe) GGUFExists(m string) bool        { return f.gguf[m] }
func (f fakeProbe) IsCloudModel(m string) bool      { return f.cloud[m] }
func (f fakeProbe) SplitProviderModel(m string) (string, string, bool) {
	if v, ok := f.providerHit[m]; ok {
		return v[0], v[1], true
	}
	return "", "", false
}

func TestDecideChatRoute(t *testing.T) {
	cases := []struct {
		name         string
		model        string
		probe        fakeProbe
		wantBackend  string
		wantTarget   string
		wantProvider bool
		wantErrSub   string // 非空表示应报错且错误文案含该子串
	}{
		// ---- 前缀路由 ----
		{
			name:        "显式 lmstudio 前缀",
			model:       "lmstudio/qwen2.5-7b",
			probe:       fakeProbe{},
			wantBackend: "lmstudio", wantTarget: "qwen2.5-7b",
		},
		{
			name:        "显式 ollama 前缀",
			model:       "ollama/llama3.2",
			probe:       fakeProbe{},
			wantBackend: "ollama", wantTarget: "llama3.2",
		},

		// ---- 未指定模型 ----
		{
			name:        "auto + 本地模型已运行 → llama 用当前模型",
			model:       "auto",
			probe:       fakeProbe{running: true, current: "qwen2.5-3b"},
			wantBackend: "llama", wantTarget: "qwen2.5-3b",
		},
		{
			name:        "空模型名 + 仅 LM Studio 可达",
			model:       "",
			probe:       fakeProbe{lms: true},
			wantBackend: "lmstudio", wantTarget: "",
		},
		{
			name:        "local + 仅 Ollama 可达",
			model:       "local",
			probe:       fakeProbe{ollama: true},
			wantBackend: "ollama", wantTarget: "",
		},
		{
			name:        "cloud-default + 全不可用 → 报错",
			model:       "cloud-default",
			probe:       fakeProbe{},
			wantBackend: "llama", wantErrSub: "无可用后端",
		},

		// ---- 显式模型 ----
		{
			name:  "provider 前缀优先于其它判定",
			model: "anthropic/claude-sonnet-4-5",
			probe: fakeProbe{
				providerHit: map[string][2]string{"anthropic/claude-sonnet-4-5": {"anthropic", "claude-sonnet-4-5"}},
				cloud:       map[string]bool{"anthropic/claude-sonnet-4-5": true}, // 即使也算云端，provider 优先
			},
			wantBackend: "anthropic", wantTarget: "claude-sonnet-4-5", wantProvider: true,
		},
		{
			name:        "本地 GGUF 文件存在 → llama",
			model:       "qwen2.5-3b",
			probe:       fakeProbe{gguf: map[string]bool{"qwen2.5-3b": true}},
			wantBackend: "llama", wantTarget: "qwen2.5-3b",
		},
		{
			name:        "云端模型 → cloud",
			model:       "gpt-4o-mini",
			probe:       fakeProbe{cloud: map[string]bool{"gpt-4o-mini": true}},
			wantBackend: "cloud", wantTarget: "gpt-4o-mini",
		},
		{
			name:        "非 GGUF 非云端 + LM Studio 可达",
			model:       "my-custom-model",
			probe:       fakeProbe{lms: true},
			wantBackend: "lmstudio", wantTarget: "my-custom-model",
		},
		{
			name:        "非 GGUF 非云端 + 仅 Ollama 可达",
			model:       "my-custom-model",
			probe:       fakeProbe{ollama: true},
			wantBackend: "ollama", wantTarget: "my-custom-model",
		},
		{
			name:  "全都不认识 + 已加载模型文件在 → 回落当前模型",
			model: "unknown-model",
			probe: fakeProbe{
				running: true, current: "qwen2.5-3b",
				gguf: map[string]bool{"qwen2.5-3b": true},
			},
			wantBackend: "llama", wantTarget: "qwen2.5-3b",
		},
		{
			name:        "彻底找不到 → 报错并保留原模型名于文案",
			model:       "totally-unknown",
			probe:       fakeProbe{},
			wantBackend: "llama", wantErrSub: "totally-unknown",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := decideChatRoute(c.model, c.probe)
			if c.wantErrSub != "" {
				if got.err == nil {
					t.Fatalf("期望报错，实际无错（backend=%s target=%s）", got.backend, got.target)
				}
				if !strings.Contains(got.err.Error(), c.wantErrSub) {
					t.Fatalf("错误文案应含 %q，实际 %q", c.wantErrSub, got.err.Error())
				}
				if got.backend != c.wantBackend {
					t.Errorf("错误路径 backend 应为 %s（错误标签），实际 %s", c.wantBackend, got.backend)
				}
				return
			}
			if got.err != nil {
				t.Fatalf("不应报错，实际 %v", got.err)
			}
			if got.backend != c.wantBackend {
				t.Errorf("backend: want %s got %s", c.wantBackend, got.backend)
			}
			if got.target != c.wantTarget {
				t.Errorf("target: want %q got %q", c.wantTarget, got.target)
			}
			if got.provider != c.wantProvider {
				t.Errorf("provider: want %v got %v", c.wantProvider, got.provider)
			}
		})
	}
}

// TestChatBackendRegistry 注册表完整性：决策可能产出的每个 backend 都必须有实现
func TestChatBackendRegistry(t *testing.T) {
	for _, name := range []string{"llama", "lmstudio", "ollama", "cloud"} {
		b := chatBackendByName(name)
		if b == nil {
			t.Errorf("后端 %q 未注册实现", name)
			continue
		}
		if b.Name() != name {
			t.Errorf("后端 %q 的 Name() 返回 %q，注册键与自报不一致会导致审计标签错乱", name, b.Name())
		}
	}
	if b := chatBackendByName("no-such-backend"); b != nil {
		t.Error("未注册的 backend 应返回 nil，以便回落 legacy 分支")
	}
}
