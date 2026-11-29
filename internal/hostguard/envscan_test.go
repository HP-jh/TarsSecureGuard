package hostguard

import "testing"

func TestSecretEnvMatcher(t *testing.T) {
	env := []string{
		"PATH=/usr/bin",
		"HOME=/home/user",
		"GITHUB_TOKEN=ghp_xxx",
		"AWS_SECRET_ACCESS_KEY=xxx",
		"OPENAI_API_KEY=sk-xxx",
		"TSG_KEY=abc",
		"DB_PASSWORD=hunter2",
		"SSH_PUBLIC_KEY=ssh-ed25519 AAA", // 公钥不是秘密
		"EMPTY_TOKEN=",                   // 值为空的预留变量不算泄漏
		"KEYBOARD_LAYOUT=us",             // 含 KEY 但不是密钥名
		"MONKEY_KING=1",
	}
	got := MatchSecretEnv(env)
	want := []string{"GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "OPENAI_API_KEY", "TSG_KEY", "DB_PASSWORD"}
	if len(got) != len(want) {
		t.Fatalf("命中集合不对: got=%v want=%v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("第 %d 项不对: got=%v want=%v", i, got, want)
		}
	}
}

func TestSecretEnvNoValueLeak(t *testing.T) {
	names := MatchSecretEnv([]string{"API_TOKEN=super-secret-value"})
	if len(names) != 1 || names[0] != "API_TOKEN" {
		t.Fatalf("应只返回变量名: %v", names)
	}
	for _, n := range names {
		if n == "super-secret-value" {
			t.Fatal("变量值被返回了")
		}
	}
}
