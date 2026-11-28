package main

// agentcap_test.go —— R6 验收测试（能力表 + RBAC 矩阵）。
//
// 验收点：
//   1. 验证者能力表显式只读——写类命令一律 allowed=false；
//   2. 验证者在 RBAC 矩阵里不是"未知角色"，且管理面写接口被硬拒；
//   3. agent 角色同样在矩阵里有明确行，不会因为缺行被误判。

import (
	"net/http"
	"testing"

	"github.com/HP-jh/TarsSecureGuard/internal/shell"
)

func TestVerifierCapabilityTableIsReadOnly(t *testing.T) {
	if agentShell == nil {
		initAgentShell()
	}
	caps := agentShell.CapabilitiesFor(shell.RoleVerifier)
	if len(caps) == 0 {
		t.Fatal("能力表为空")
	}
	writeCommands := 0
	for _, c := range caps {
		req, _ := c["required"].(string)
		allowed, _ := c["allowed"].(bool)
		if req != "observe" {
			writeCommands++
			if allowed {
				t.Fatalf("验证者不该获得 %v 的权限", c["name"])
			}
		} else if !allowed {
			t.Fatalf("验证者应可执行只读命令 %v", c["name"])
		}
	}
	if writeCommands == 0 {
		t.Fatal("能力表里应当存在写类命令（否则这条测试失去意义）")
	}
}

func TestVerifierRBACRowExists(t *testing.T) {
	id := Identity{Name: "v1", Role: shell.RoleVerifier}
	// 只读接口允许
	if ok, why := rbacCheck(id, http.MethodGet, "/api/agent/capabilities"); !ok {
		t.Fatalf("验证者应能读能力表: %s", why)
	}
	// 管理面写接口硬拒
	if ok, why := rbacCheck(id, http.MethodPost, "/api/admin/config"); ok || why == "" {
		t.Fatalf("验证者写管理面应被拒并给原因，ok=%v why=%q", ok, why)
	}
	// 会话接口拒绝（验证者不走对话，避免被当成产出者）
	if ok, why := rbacCheck(id, http.MethodPost, "/api/chat"); ok {
		t.Fatalf("验证者不应能调对话接口: %s", why)
	}
}

func TestAgentRBACRowExists(t *testing.T) {
	id := Identity{Name: "bot", Role: shell.RoleAgent}
	if ok, why := rbacCheck(id, http.MethodPost, "/api/agent/shell"); !ok {
		t.Fatalf("agent 必须能调受限 shell: %s", why)
	}
	if ok, why := rbacCheck(id, http.MethodPost, "/api/admin/config"); ok {
		t.Fatalf("agent 不应能调管理面写接口: %s", why)
	}
}
