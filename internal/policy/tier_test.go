package policy

// tier_test.go —— v5.5.58 权限三档：推导规则必须有测试锁死。
// 重点不是覆盖率，而是三条红线：
//   - 未知一律不得放行（ParseTier 未知 → Admin；RoleCeiling 未知 → None）；
//   - 注解只能加严：destructiveHint=false 不能把 delete_* 降档；
//   - 越界路径、私网地址无条件抬到 L3，与名字无关。

import "testing"

func bp(b bool) *bool { return &b }

func TestRoleCeiling(t *testing.T) {
	cases := map[string]Tier{
		"global_admin":   TierAdmin,
		"admin":          TierOperate,
		"team_lead":      TierOperate,
		"agent":          TierOperate,
		"user":           TierObserve,
		"readonly":       TierObserve,
		"auditor":        TierObserve,
		"global_auditor": TierObserve,
		"verifier":       TierObserve,
		"":               TierNone,
		"ghost":          TierNone,
	}
	for role, want := range cases {
		if got := RoleCeiling(role); got != want {
			t.Errorf("RoleCeiling(%q) = %s, want %s", role, got, want)
		}
	}
}

func TestParseTierAliasesAndFailClosed(t *testing.T) {
	aliases := []struct {
		in   string
		want Tier
	}{
		{"L1", TierObserve}, {"observe", TierObserve}, {"只读", TierObserve},
		{"L2", TierOperate}, {"write", TierOperate}, {"动", TierOperate},
		{"L3", TierAdmin}, {"admin", TierAdmin}, {"管", TierAdmin},
		{"l0", TierNone}, {"none", TierNone},
	}
	for _, c := range aliases {
		got, ok := ParseTier(c.in)
		if !ok || got != c.want {
			t.Errorf("ParseTier(%q) = %s,%v want %s,true", c.in, got, ok, c.want)
		}
	}
	if got, ok := ParseTier("随便写的"); ok || got != TierAdmin {
		t.Errorf("未知档位必须 fail-closed 到 L3：got %s,%v", got, ok)
	}
}

func TestTierOrder(t *testing.T) {
	if MaxTier(TierObserve, TierAdmin) != TierAdmin {
		t.Error("MaxTier 取严错误")
	}
	if MinTier(TierOperate, TierObserve) != TierObserve {
		t.Error("MinTier 取小错误")
	}
	if TierNone.String() != "L0_none" || TierAdmin.Label() != "管" {
		t.Error("档位字符串是审计契约，不得改")
	}
}

// TestInferToolTierRealTools 用本机真实工具名做 fixture（filesystem/fetch/github/notion）。
// 改这些名字的档位必须有理由，否则本测试拦下来。
func TestInferToolTierRealTools(t *testing.T) {
	cases := []struct {
		facts ToolFacts
		want  Tier
		code  string
	}{
		{ToolFacts{Name: "read_file", Server: "filesystem"}, TierObserve, TierRuleNameRead},
		{ToolFacts{Name: "list_directory", Server: "filesystem"}, TierObserve, TierRuleNameRead},
		{ToolFacts{Name: "write_file", Server: "filesystem"}, TierOperate, TierRuleNameWrite},
		{ToolFacts{Name: "edit_file", Server: "filesystem"}, TierOperate, TierRuleNameWrite},
		{ToolFacts{Name: "move_file", Server: "filesystem"}, TierOperate, TierRuleNameWrite},
		{ToolFacts{Name: "delete_file", Server: "filesystem"}, TierAdmin, TierRuleNameAdmin},
		{ToolFacts{Name: "fetch", Server: "fetch"}, TierObserve, TierRuleNameRead},
		{ToolFacts{Name: "search_code", Server: "github"}, TierObserve, TierRuleNameRead},
		{ToolFacts{Name: "get_file_contents", Server: "github"}, TierObserve, TierRuleNameRead},
		{ToolFacts{Name: "create_or_update_file", Server: "github"}, TierOperate, TierRuleNameWrite},
		{ToolFacts{Name: "delete_file", Server: "github"}, TierAdmin, TierRuleNameAdmin},
		{ToolFacts{Name: "merge_pull_request", Server: "github"}, TierAdmin, TierRuleNameAdmin},
		{ToolFacts{Name: "notion_fetch", Server: "notion"}, TierObserve, TierRuleNameRead},
		{ToolFacts{Name: "notion_update_page", Server: "notion"}, TierOperate, TierRuleNameWrite},
		{ToolFacts{Name: "notion_delete_pages", Server: "notion"}, TierAdmin, TierRuleNameAdmin},
		// 驼峰与点号写法也要能拆
		{ToolFacts{Name: "deleteFile", Server: "x"}, TierAdmin, TierRuleNameAdmin},
		{ToolFacts{Name: "notion.delete-pages", Server: "notion"}, TierAdmin, TierRuleNameAdmin},
	}
	for _, c := range cases {
		got := InferToolTier(c.facts)
		if got.Tier != c.want {
			t.Errorf("%s/%s 档位 = %s, want %s（rule=%s）", c.facts.Server, c.facts.Name, got.Tier, c.want, got.Code)
		}
		if got.Code != c.code {
			t.Errorf("%s/%s 理由码 = %s, want %s", c.facts.Server, c.facts.Name, got.Code, c.code)
		}
	}
}

// TestAnnotationsOnlyTighten 注解只许加严：destructiveHint=false 不得把删除降档，
// readOnlyHint=true 只在名字也像读时生效。
func TestAnnotationsOnlyTighten(t *testing.T) {
	cases := []struct {
		name string
		f    ToolFacts
		want Tier
	}{
		{"delete+destructive=false 仍 L3", ToolFacts{Name: "delete_file", Destructive: bp(false)}, TierAdmin},
		{"write+readOnly=true 仍 L2", ToolFacts{Name: "write_file", ReadOnly: bp(true)}, TierOperate},
		{"read+readOnly=true 是 L1", ToolFacts{Name: "read_file", ReadOnly: bp(true)}, TierObserve},
		{"无注解无命中 默认 L2", ToolFacts{Name: "add_numbers"}, TierOperate},
		{"openWorld 写 → L3", ToolFacts{Name: "sync_doc", OpenWorld: bp(true), ReadOnly: bp(false)}, TierAdmin},
		{"destructive 注解 → L3", ToolFacts{Name: "purge_cache", Destructive: bp(true)}, TierAdmin},
		{"服务器底档 L3 抬档", ToolFacts{Name: "list_dir", ServerFloor: TierAdmin}, TierAdmin},
		{"服务器底档不降档", ToolFacts{Name: "delete_file", ServerFloor: TierObserve}, TierAdmin},
	}
	for _, c := range cases {
		if got := InferToolTier(c.f); got.Tier != c.want {
			t.Errorf("%s: got %s want %s (rule=%s)", c.name, got.Tier, c.want, got.Code)
		}
	}
}

// TestScopeNarrowingEscalates 越界与私网是无条件 L3，不受名字影响。
func TestScopeNarrowingEscalates(t *testing.T) {
	bounds := []string{`D:\`, `C:\Users\user\Desktop`, `C:\Users\user\Documents`, `C:\Users\user\Downloads`}

	inBound := InferToolTier(ToolFacts{Name: "read_file", Server: "filesystem",
		Bounds: bounds, Paths: []string{`D:\work\a.txt`}})
	if inBound.Tier != TierObserve {
		t.Errorf("范围内读取 = %s, want L1", inBound.Tier)
	}

	out := InferToolTier(ToolFacts{Name: "read_file", Server: "filesystem",
		Bounds: bounds, Paths: []string{`C:\Windows\System32\config`}})
	if out.Tier != TierAdmin || out.Code != TierRulePathOutside {
		t.Errorf("越界读取 = %s/%s, want L3/%s", out.Tier, out.Code, TierRulePathOutside)
	}

	for _, u := range []string{
		"http://127.0.0.1:18889/api/status",
		"http://169.254.169.254/latest/meta-data",
		"https://10.0.0.5/admin",
		"http://localhost/x",
	} {
		got := InferToolTier(ToolFacts{Name: "fetch", URLs: []string{u}})
		if got.Tier != TierAdmin || got.Code != TierRuleURLPrivate {
			t.Errorf("%s = %s/%s, want L3/%s", u, got.Tier, got.Code, TierRuleURLPrivate)
		}
	}

	pub := InferToolTier(ToolFacts{Name: "fetch", URLs: []string{"https://example.com/doc"}})
	if pub.Tier != TierObserve {
		t.Errorf("公网抓取 = %s, want L1", pub.Tier)
	}
}

// TestGrantTakesMin 授予档必须取小：user 调删除 → 授予 L1，不够 L3。
func TestGrantTakesMin(t *testing.T) {
	req := InferToolTier(ToolFacts{Name: "delete_file", Server: "filesystem"})
	ceil := RoleCeiling("user")
	if grant := MinTier(ceil, req.Tier); grant >= req.Tier {
		t.Errorf("user 调 delete_file 授予 %s，不应达到要求档 %s", grant, req.Tier)
	}
	ceil = RoleCeiling("global_admin")
	if grant := MinTier(ceil, req.Tier); grant != TierAdmin {
		t.Errorf("global_admin 调 delete_file 授予 %s，应满足 L3", grant)
	}
}
