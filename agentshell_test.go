package main

import "testing"

func TestLevelForRole(t *testing.T) {
	// 管理员族可读全部
	if levelForRole("global_admin") != LevelConfidential || levelForRole("auditor") != LevelConfidential {
		t.Fatal("管理员族应可读到 L3")
	}
	// 智能体只到 L1
	if levelForRole("agent") != LevelInternal {
		t.Fatal("agent 应止步 L1")
	}
	// fail-closed：未知角色只给 L0
	if levelForRole("hacker") != LevelPublic || levelForRole("") != LevelPublic {
		t.Fatal("未知角色必须 fail-closed 到 L0")
	}
}

func TestAgentShellRegistered(t *testing.T) {
	if agentShell == nil {
		// main() 未跑时（测试环境）手动构造，验证注册表完整性
		initAgentShell()
	}
	cmds := agentShell.Commands()
	for _, want := range []string{"help", "version", "kb.search", "kb.add", "kb.delete",
		"sys.info", "net.ports", "proc.list", "svc.list", "fw.status"} {
		if _, ok := cmds[want]; !ok {
			t.Fatalf("命令 %s 未注册", want)
		}
	}
}
