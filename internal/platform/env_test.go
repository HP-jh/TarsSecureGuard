package platform

import (
	"strings"
	"testing"
)

// TestMinimalEnvDropsSecrets 锁定子进程环境策略：凭据类变量绝不继承，
// 显式 extra 才允许进入。这是 MCP / sidecar / 系统命令三条子进程链的共同底线。
func TestMinimalEnvDropsSecrets(t *testing.T) {
	t.Setenv("AWS_SECRET_ACCESS_KEY", "AKIA-SECRET-CANARY")
	t.Setenv("OPENAI_API_KEY", "sk-canary")
	t.Setenv("GITHUB_TOKEN", "ghp-canary")
	t.Setenv("TSG_SIDECAR_TOKEN", "sidecar-canary")

	for _, kv := range MinimalEnv("TSG_SIDECAR_ID=demo") {
		for _, canary := range []string{"AKIA-SECRET-CANARY", "sk-canary", "ghp-canary", "sidecar-canary"} {
			if strings.Contains(kv, canary) {
				t.Fatalf("MinimalEnv 泄漏了凭据：%s", kv)
			}
		}
		if kv == "TSG_SIDECAR_ID=demo" {
			return // extra 已正确追加，且前面的凭据检查全部通过
		}
	}
	t.Fatal("MinimalEnv 未追加显式 extra")
}

func TestMinimalEnvKeepsPath(t *testing.T) {
	t.Setenv("PATH", "/usr/bin:/bin")
	env := MinimalEnv()
	found := false
	for _, kv := range env {
		if kv == "PATH=/usr/bin:/bin" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("MinimalEnv 丢了 PATH，子进程将无法定位系统工具")
	}
}
