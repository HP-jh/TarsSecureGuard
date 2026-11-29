package main

// secprofile_test.go —— v5.5 安全分档的行为契约。
//
// 重点不是"三档都测一遍"，而是钉住两条不能破的约定：
//  1. balanced + 默认配置 = v5.4 既有行为（chat 扫 messages、工具扫参数、其余不动）；
//  2. 无论用户怎么调档，chat 端点的 body 扫描永远不关（注入面不能放）。

import "testing"

func TestSecClassOfPath(t *testing.T) {
	cases := map[string]string{
		"/api/admin/security/profile": secClassAdmin,
		"/api/chat/completions":       secClassChat,
		"/v1/chat/completions":        secClassChat,
		"/mcp":                        secClassTools,
		"/api/tools/bash":             secClassTools,
		"/api/search":                 secClassSearch,
		"/health":                     secClassOther,
		"/api/mesh/status":            secClassOther,
	}
	for path, want := range cases {
		if got := secClassOfPath(path); got != want {
			t.Errorf("%s → %s，期望 %s", path, got, want)
		}
	}
}

func TestSecPlanBalancedKeepsLegacy(t *testing.T) {
	// balanced + normal：与 v5.4 完全一致
	if p := secPlanFor(secClassChat, secProfileBalanced, "normal", nil); !p.Scan || !p.Chat || p.Deep || p.ChatNormal {
		t.Fatalf("chat 应为 messages 深度扫描，实际 %+v", p)
	}
	if p := secPlanFor(secClassTools, secProfileBalanced, "normal", nil); !p.Scan || p.Chat || p.Deep {
		t.Fatalf("tools 应为参数值扫描，实际 %+v", p)
	}
	// search/other 在 balanced 下走"只扫可疑字段"，不是完全不看 body
	for _, c := range []string{secClassSearch, secClassOther} {
		if p := secPlanFor(c, secProfileBalanced, "normal", nil); p.Scan || !p.Fields {
			t.Fatalf("%s 在 balanced+normal 下应为字段级扫描，实际 %+v", c, p)
		}
	}
	// admin 保持不动：合法路径/地址多，误伤代价高
	if p := secPlanFor(secClassAdmin, secProfileBalanced, "normal", nil); p.Scan || p.Fields {
		t.Fatalf("admin 不应做 body 扫描，实际 %+v", p)
	}
}

func TestSecPlanStrictModeCoversAll(t *testing.T) {
	for _, c := range []string{secClassChat, secClassSearch, secClassAdmin, secClassOther} {
		if p := secPlanFor(c, secProfileBalanced, "strict", nil); !p.Scan || !p.Deep {
			t.Fatalf("%s 在 mode=strict 下应全文深度扫描，实际 %+v", c, p)
		}
	}
	if p := secPlanFor(secClassOther, secProfileStrict, "normal", nil); !p.Scan || !p.Deep {
		t.Fatalf("strict profile 应盖过 mode=normal，实际 %+v", p)
	}
}

func TestSecPlanRelaxedNeverDropsChat(t *testing.T) {
	// relaxed 的卖点是"少误报"，不是"关安全"：chat 与工具面都必须继续扫
	if p := secPlanFor(secClassChat, secProfileRelaxed, "normal", nil); !p.Scan || !p.Chat || !p.ChatNormal {
		t.Fatalf("relaxed 下 chat 仍必须扫 messages（降为 normal 规则），实际 %+v", p)
	}
	if p := secPlanFor(secClassTools, secProfileRelaxed, "normal", nil); !p.Scan {
		t.Fatalf("relaxed 下工具参数仍必须扫，实际 %+v", p)
	}
	// 其余端点跳过 body（但 URL/头/方法检查仍在，wafCheck 的前 6 步不受影响）
	if p := secPlanFor(secClassSearch, secProfileRelaxed, "normal", nil); p.Scan || p.Fields {
		t.Fatalf("relaxed 下 search 应完全跳过 body，实际 %+v", p)
	}
	// profile 显式选择优先于 mode=strict
	if p := secPlanFor(secClassSearch, secProfileRelaxed, "strict", nil); p.Scan {
		t.Fatalf("relaxed 应盖过 mode=strict，实际 %+v", p)
	}
}

func TestSecPlanOverrides(t *testing.T) {
	ov := map[string]string{secClassSearch: secProfileStrict}
	if p := secPlanFor(secClassSearch, secProfileBalanced, "normal", ov); !p.Scan || !p.Deep {
		t.Fatalf("覆盖 search=strict 应深度扫描，实际 %+v", p)
	}
	// 非法值不生效，回落默认
	ov = map[string]string{secClassSearch: "bogus"}
	if p := secPlanFor(secClassSearch, secProfileBalanced, "normal", ov); p.Scan {
		t.Fatalf("非法覆盖值应被忽略，实际 %+v", p)
	}
}

func TestSecProfileValidation(t *testing.T) {
	for _, p := range []string{secProfileBalanced, secProfileStrict, secProfileRelaxed} {
		if !validSecProfile(p) {
			t.Fatalf("%s 应合法", p)
		}
	}
	for _, p := range []string{"", "off", "STRICT", "loose"} {
		if validSecProfile(p) {
			t.Fatalf("%q 不应合法", p)
		}
	}
	for _, c := range []string{secClassAdmin, secClassChat, secClassTools, secClassSearch, secClassOther} {
		if !validSecClass(c) {
			t.Fatalf("%s 应合法", c)
		}
	}
	if validSecClass("static") {
		t.Fatal("static 不属于当前路由类集合")
	}
}
