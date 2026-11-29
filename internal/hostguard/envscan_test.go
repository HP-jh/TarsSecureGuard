package hostguard

import (
	"encoding/json"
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

func TestSecretEnvRedactStable(t *testing.T) {
	name := "DOUBAO_OFFICE_USER_ACCESS_TOKEN"
	a := RedactEnvName(name, "host-a")
	b := RedactEnvName(name, "host-a")
	if a != b {
		t.Fatalf("同盐必须稳定: %s vs %s", a, b)
	}
	if strings.Contains(a, "DOUBAO") || strings.Contains(strings.ToUpper(a), strings.ToUpper(name)) {
		t.Fatalf("脱敏后不应出现原始变量名: %s", a)
	}
	if !strings.HasPrefix(a, "token#") {
		// 名字里是 ACCESS_TOKEN 而非 ACCESS_KEY，归类到 token 才正确。
		t.Errorf("类别应保留为 token#，得到 %s", a)
	}
	if !strings.HasPrefix(RedactEnvName("STRIPE_ACCESS_KEY", ""), "access_key#") {
		t.Errorf("ACCESS_KEY 应归类 access_key#，得到 %s", RedactEnvName("STRIPE_ACCESS_KEY", ""))
	}
	if RedactEnvName(name, "host-b") == a {
		t.Error("换盐应换哈希")
	}
	if RedactEnvName("TSG_KEY", "")[:4] != "key#" {
		t.Errorf("结尾 _KEY 应归到 key#")
	}
}

func TestSecretEnvRedactReport(t *testing.T) {
	es := EnvScan{PIDsScanned: 3, Matches: []EnvMatch{
		{PID: 9, Binary: "/usr/bin/agent", Vars: []string{"OPENAI_API_KEY", "DB_PASSWORD", "OPENAI_API_KEY"}},
	}}
	re := RedactEnvScan(es, "s1")
	if !re.Redacted {
		t.Fatal("应标记 redacted")
	}
	if len(re.Matches[0].Vars) != 2 {
		t.Fatalf("重复变量名应去重: %+v", re.Matches[0].Vars)
	}
	b, _ := json.Marshal(re)
	if strings.Contains(string(b), "OPENAI_API_KEY") || strings.Contains(string(b), "DB_PASSWORD") {
		t.Fatalf("序列化后不应含原始名: %s", b)
	}
	r := Report{}
	AttachEnvScan(&r, re)
	if len(r.Findings) != 1 || !strings.Contains(r.Findings[0].Detail, "已脱敏") {
		t.Fatalf("结论里应说明已脱敏: %+v", r.Findings)
	}
	if strings.Contains(r.Findings[0].Detail, "OPENAI_API_KEY") {
		t.Fatal("结论里不应出现原始变量名")
	}
}
