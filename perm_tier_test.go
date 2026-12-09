package main

// perm_tier_test.go —— v5.5.58 接线层的红线测试。
// 推导规则在 internal/policy 已测过；这里只测"接线有没有接对"：
//   - 只对外部工具生效，内置 tars_* 一律不碰；
//   - observe 只记不拦；off 完全不参与；
//   - auto 下 user 干 L3 被拒、干 L2 要确认、global_admin 干 L3 放行；
//   - 服务器根路径来自 config，越界立即拒；
//   - 确认一次后 30 分钟内不再弹。

import (
	"github.com/HP-jh/TarsSecureGuard/internal/policy"
	"strings"
	"testing"
	"time"
)

func withPermTier(t *testing.T, c PermTierCfg, fn func()) {
	t.Helper()
	cfgMu.Lock()
	old := cfg.PermTier
	cfg.PermTier = c
	cfgMu.Unlock()
	defer func() {
		cfgMu.Lock()
		cfg.PermTier = old
		cfgMu.Unlock()
		permTierMu.Lock()
		permTierGrants = map[string]time.Time{}
		permTierMu.Unlock()
	}()
	fn()
}

func TestPermTierIgnoresBuiltinTools(t *testing.T) {
	withPermTier(t, PermTierCfg{Mode: "auto", L3: "deny"}, func() {
		for _, n := range []string{"tars_status", "tars_file_write", "kb.search", "conn_httpbin"} {
			if n == "conn_httpbin" {
				continue // conn 前缀参与分档，下面单独测
			}
			if err := permTierGate(Identity{Name: "u", Role: "user"}, n, nil); err != nil {
				t.Errorf("内置工具 %s 不应被分档拦截: %v", n, err)
			}
		}
	})
}

func TestPermTierObserveNeverBlocks(t *testing.T) {
	withPermTier(t, PermTierCfg{Mode: "observe"}, func() {
		before := permTierWouldBlock
		err := permTierGate(Identity{Name: "u", Role: "user"}, "mcp:filesystem:delete_file", nil)
		if err != nil {
			t.Fatalf("观察期不得阻断: %v", err)
		}
		if permTierWouldBlock == before {
			t.Fatal("观察期必须计数，否则提示卡没有数据")
		}
	})
}

func TestPermTierOffDoesNothing(t *testing.T) {
	withPermTier(t, PermTierCfg{Mode: "off"}, func() {
		if err := permTierGate(Identity{Name: "u", Role: "user"}, "mcp:filesystem:delete_file", nil); err != nil {
			t.Fatalf("off 模式不应有任何判定: %v", err)
		}
	})
}

func TestPermTierAutoDenyL3ForOrdinaryUser(t *testing.T) {
	withPermTier(t, PermTierCfg{Mode: "auto", L3: "deny"}, func() {
		err := permTierGate(Identity{Name: "u", Role: "user"}, "mcp:filesystem:delete_file", nil)
		if err == nil || !strings.Contains(err.Error(), "权限档不足") {
			t.Fatalf("user 调删除必须拒，got %v", err)
		}
	})
}

func TestPermTierAutoConfirmL2ForOrdinaryUser(t *testing.T) {
	withPermTier(t, PermTierCfg{Mode: "auto", L3: "deny"}, func() {
		err := permTierGate(Identity{Name: "u", Role: "user"}, "mcp:filesystem:write_file", nil)
		req, ok := err.(*gkConfirmationRequired)
		if !ok {
			t.Fatalf("user 调写应返回确认要求，got %T %v", err, err)
		}
		if req.Token == "" || req.Reason == "" {
			t.Fatal("确认要求必须带令牌与理由")
		}
	})
}

func TestPermTierAdminPasses(t *testing.T) {
	withPermTier(t, PermTierCfg{Mode: "auto", L3: "deny"}, func() {
		id := Identity{Name: "root", Role: "global_admin"}
		if err := permTierGate(id, "mcp:filesystem:delete_file", nil); err != nil {
			t.Fatalf("global_admin 的 L3 应放行: %v", err)
		}
		// admin（L2）干 L3：默认仍拒（L3 只给 global_admin）
		if err := permTierGate(Identity{Name: "a", Role: "admin"}, "mcp:github:delete_file", nil); err == nil {
			t.Fatal("admin 的 L3 应被拒（L3 属全局安全面）")
		}
	})
}

func TestPermTierL3ConfirmModeAllowsAfterToken(t *testing.T) {
	withPermTier(t, PermTierCfg{Mode: "auto", L3: "confirm"}, func() {
		id := Identity{Name: "a", Role: "admin"}
		err := permTierGate(id, "mcp:github:delete_file", nil)
		req, ok := err.(*gkConfirmationRequired)
		if !ok {
			t.Fatalf("l3=confirm 应要求确认，got %v", err)
		}
		args := map[string]interface{}{"confirm_token": req.Token}
		if err := permTierGate(id, "mcp:github:delete_file", args); err != nil {
			t.Fatalf("携带有效令牌应放行: %v", err)
		}
		// 30 分钟记忆：不带令牌也不再弹
		if err := permTierGate(id, "mcp:github:delete_file", map[string]interface{}{}); err != nil {
			t.Fatalf("确认后 30 分钟内应免问: %v", err)
		}
	})
}

func TestPermTierPathBoundsFromConfig(t *testing.T) {
	withPermTier(t, PermTierCfg{Mode: "auto", L3: "deny"}, func() {
		cfgMu.Lock()
		old := cfg.MCP.ExternalServers
		cfg.MCP.ExternalServers = []ExtServer{{
			Name: "filesystem", Enabled: true,
			Args: []string{`D:\AI-Tools\node_modules\server-filesystem\dist\index.js`,
				`D:\`, `C:\Users\u\Desktop`},
		}}
		cfgMu.Unlock()
		defer func() {
			cfgMu.Lock()
			cfg.MCP.ExternalServers = old
			cfgMu.Unlock()
		}()

		bounds := serverBounds("filesystem")
		if len(bounds) != 2 || bounds[0] != `D:\` {
			t.Fatalf("根路径必须跳过 args[0] 脚本路径，got %v", bounds)
		}
		// 范围内读取：L1，user 直接过
		if err := permTierGate(Identity{Name: "u", Role: "user"}, "mcp:filesystem:read_file",
			map[string]interface{}{"path": `D:\work\a.txt`}); err != nil {
			t.Fatalf("范围内读取应放行: %v", err)
		}
		// 越界读取：抬到 L3，user 被拒
		err := permTierGate(Identity{Name: "u", Role: "user"}, "mcp:filesystem:read_file",
			map[string]interface{}{"path": `C:\Windows\System32\config\SAM`})
		if err == nil || !strings.Contains(err.Error(), "权限档不足") {
			t.Fatalf("越界路径必须拒，got %v", err)
		}
	})
}

func TestPermTierFetchPrivateURL(t *testing.T) {
	withPermTier(t, PermTierCfg{Mode: "auto", L3: "deny"}, func() {
		err := permTierGate(Identity{Name: "u", Role: "user"}, "mcp:fetch:fetch",
			map[string]interface{}{"url": "http://127.0.0.1:18889/api/status"})
		if err == nil {
			t.Fatal("抓本机回环必须拒（SSRF 面）")
		}
		if err := permTierGate(Identity{Name: "u", Role: "user"}, "mcp:fetch:fetch",
			map[string]interface{}{"url": "https://example.com/doc"}); err != nil {
			t.Fatalf("公网抓取（L1）应放行: %v", err)
		}
	})
}

func TestPermTierStatsShape(t *testing.T) {
	withPermTier(t, PermTierCfg{Mode: "auto", L3: "deny"}, func() {
		st := permTierStats()
		if st["mode"] != "auto" || st["l3"] != "deny" {
			t.Fatalf("状态字段口径不对: %v", st)
		}
		if _, ok := st["wouldBlock"]; !ok {
			t.Fatal("提示卡依赖 wouldBlock 计数")
		}
	})
}

func TestRoleCeilingMatchesRBAC(t *testing.T) {
	// 角色上限必须与矩阵口径一致，否则会出现"矩阵放行但档位拒"的诡异行为。
	cases := map[string]policy.Tier{
		"global_admin": policy.TierAdmin,
		"admin":        policy.TierOperate,
		"team_lead":    policy.TierOperate,
		"user":         policy.TierObserve,
		"auditor":      policy.TierObserve,
	}
	for role, want := range cases {
		if got := policy.RoleCeiling(role); got != want {
			t.Errorf("%s 上限 = %s, want %s", role, got, want)
		}
	}
}
