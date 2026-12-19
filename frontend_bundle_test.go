package main

import (
	"strings"
	"testing"
)

// frontendSource 返回"整个网页前端"的合并文本（v5.5.83）。
//
// 背景：前端在 v5.5.67 前是 index.html 一个文件，测试普遍直接读它并断言
// `strings.Contains(html, …)`。v5.5.83 把样式与脚本拆成 app.css / app.1…app.8，
// 入口只剩骨架。这些断言的意图是"前端里有这段"，不是"入口文件里有这段"，
// 所以统一改读整包：入口 + 样式 + 全部脚本。
//
// loading.html 是桌面壳专用的过渡页，不属于网页前端，显式排除。
func frontendSource(t *testing.T) string {
	t.Helper()
	entries, err := frontendFS.ReadDir("frontend")
	if err != nil {
		t.Fatalf("读取前端目录失败：%v", err)
	}
	var b strings.Builder
	found := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".html") && name != "index.html" {
			continue
		}
		data, err := frontendFS.ReadFile("frontend/" + name)
		if err != nil {
			t.Fatalf("读取前端文件 %s 失败：%v", name, err)
		}
		b.Write(data)
		b.WriteString("\n")
		found++
	}
	if found < 3 {
		t.Fatalf("前端文件太少（%d），拆分可能没生效", found)
	}
	return b.String()
}

// TestFrontendBundleIsSplit 锁住"已拆开"这件事本身：
// 入口不再有内联样式/脚本，脚本按序加载，每个文件都在 800 行以内。
// 没有这条，下一次改动很容易把东西又塞回 index.html，拆分等于白做。
func TestFrontendBundleIsSplit(t *testing.T) {
	raw, err := frontendFS.ReadFile("frontend/index.html")
	if err != nil {
		t.Fatalf("读取入口失败：%v", err)
	}
	s := string(raw)
	if strings.Contains(s, "<style>") {
		t.Error("入口里仍有内联 <style>，样式应放 frontend/app.css")
	}
	if strings.Contains(s, "<script>") {
		t.Error("入口里仍有内联 <script>，脚本应拆成 frontend/app.N.name.js")
	}
	if !strings.Contains(s, `<link rel="stylesheet" href="/app.css">`) {
		t.Error("入口没有引用 /app.css")
	}
	// 脚本必须按序号顺序引用：作用域共享，顺序错了就是 TDZ 报错
	want := []string{"app.1.core.js", "app.2.dashboard.js", "app.3.chat-models.js", "app.3b.models-policy.js",
		"app.4.security.js", "app.5.settings-hub.js", "app.6.chrome.js",
		"app.7.defense-ops.js", "app.8.data-init.js", "app.9.network.js", "app.10.extensions.js", "app.11.canvas.js", "app.12.canvas-panel.js", "app.13.orchestration-extra.js",
		"app.14.kb-workspace.js", "app.14b.kb-graph3d.js", "app.15.voice-dictation.js",
		"app.16.gesture.js", "app.17.qr.js", "app.18.mesh-ui.js", "app.19b.mindmap3d.js", "app.19.mindmap.js", "app.20.mcpdiscover.js"}
	last := -1
	for _, name := range want {
		i := strings.Index(s, `<script src="/`+name+`"></script>`)
		if i < 0 {
			t.Errorf("入口缺少脚本 %s", name)
			continue
		}
		if i < last {
			t.Errorf("脚本 %s 顺序不对（脚本共享全局作用域，顺序即依赖）", name)
		}
		last = i
	}
	for _, name := range want {
		data, err := frontendFS.ReadFile("frontend/" + name)
		if err != nil {
			t.Errorf("读取 %s 失败：%v", name, err)
			continue
		}
		if n := strings.Count(string(data), "\n"); n > 800 {
			t.Errorf("%s 有 %d 行（上限 800）：拆分的意义是不再出现新的巨石文件", name, n)
		}
		if !strings.HasPrefix(string(data), "'use strict';") {
			t.Errorf("%s 开头不是 'use strict';，IIFE 拆开后严格模式要显式声明", name)
		}
	}
	for _, p := range []string{"/app.3b.models-policy.js", "/app.11.canvas.js", "/app.12.canvas-panel.js", "/app.13.orchestration-extra.js",
		"/app.14.kb-workspace.js", "/app.14b.kb-graph3d.js", "/app.15.voice-dictation.js",
		"/app.16.gesture.js", "/app.17.qr.js", "/app.18.mesh-ui.js", "/app.19b.mindmap3d.js", "/app.19.mindmap.js", "/app.20.mcpdiscover.js"} {
		if _, _, ok := frontendAsset(p); !ok {
			t.Errorf("frontendAsset 未放行合法分节脚本 %s", p)
		}
	}
	for _, p := range []string{"/app.0.bad.js", "/../config.json", "/app.12.CANVAS.js"} {
		if _, _, ok := frontendAsset(p); ok {
			t.Errorf("frontendAsset 不应放行 %s", p)
		}
	}
}
