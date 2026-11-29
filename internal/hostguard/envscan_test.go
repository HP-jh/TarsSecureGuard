package hostguard

import (
	"fmt"
	"strings"
	"testing"
)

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

func TestSecretEnvPostureAttach(t *testing.T) {
	r := Report{Findings: []Finding{{ID: "BASELINE_OK", Level: "info", Title: "未发现高风险项"}}}
	AttachEnvScan(&r, EnvScan{UID: 1000, PIDsScanned: 9, Matches: []EnvMatch{
		{PID: 42, Binary: "/usr/bin/agent", Vars: []string{"OPENAI_API_KEY", "DB_PASSWORD"}},
		{PID: 77, Binary: "/usr/bin/mcp", Vars: []string{"OPENAI_API_KEY", "GITHUB_TOKEN"}},
	}})
	if r.EnvScan == nil || r.EnvScan.PIDsScanned != 9 {
		t.Fatalf("扫描结果应写入报告: %+v", r.EnvScan)
	}
	var got *Finding
	for i := range r.Findings {
		if r.Findings[i].ID == "ENV_SECRET_EXPOSED" {
			got = &r.Findings[i]
		}
		if r.Findings[i].ID == "BASELINE_OK" {
			t.Fatal("有命中时不该保留 BASELINE_OK")
		}
	}
	if got == nil || got.Level != "high" {
		t.Fatalf("应有 high 级 ENV_SECRET_EXPOSED，得到 %+v", r.Findings)
	}
	for _, v := range []string{"OPENAI_API_KEY", "DB_PASSWORD", "GITHUB_TOKEN", "42", "77"} {
		if !strings.Contains(got.Detail, v) {
			t.Errorf("结论应提到 %s: %s", v, got.Detail)
		}
	}
}

func TestSecretEnvPostureClean(t *testing.T) {
	r := Report{}
	AttachEnvScan(&r, EnvScan{UID: 1000, PIDsScanned: 12})
	if r.EnvScan == nil || r.EnvScan.PIDsScanned != 12 {
		t.Fatalf("扫到了进程就要留证据: %+v", r.EnvScan)
	}
	if len(r.Findings) != 0 {
		t.Fatalf("干净扫描不该产生结论: %+v", r.Findings)
	}
	// 一个进程都没读到，不能当成干净基线
	r2 := Report{}
	AttachEnvScan(&r2, EnvScan{UID: 1000, Notes: "权限不足"})
	if r2.EnvScan != nil {
		t.Fatal("没扫到进程时不能写入报告，避免制造虚假基线")
	}
}

func TestSecretEnvNameCap(t *testing.T) {
	var vars []string
	for i := 0; i < 12; i++ {
		vars = append(vars, fmt.Sprintf("SVC%d_API_KEY", i))
	}
	r := Report{}
	AttachEnvScan(&r, EnvScan{PIDsScanned: 1, Matches: []EnvMatch{{PID: 7, Vars: vars}}})
	f := r.Findings[0]
	if strings.Count(f.Detail, "SVC") > 8 {
		t.Errorf("变量名列表应截断到 8 个: %s", f.Detail)
	}
	if !strings.Contains(f.Detail, "等 12 个") {
		t.Errorf("截断后应说明总数: %s", f.Detail)
	}
}
