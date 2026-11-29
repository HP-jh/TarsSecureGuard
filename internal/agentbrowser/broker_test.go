package agentbrowser

import (
	"os"
	"strings"
	"testing"
	"time"
)

func tempBroker(t *testing.T, p Policy) *Broker {
	t.Helper()
	if p.Root == "" {
		p.Root = t.TempDir()
	}
	b, err := NewBroker(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBrowserIsolatedProfiles(t *testing.T) {
	p := Policy{AllowDomains: []string{"example.com"}, MaxSessions: 1}
	b := tempBroker(t, p)
	s1, err := b.Open("home:writer")
	if err != nil {
		t.Fatal(err)
	}
	s2, err := b.Open("home:reader")
	if err != nil {
		t.Fatal(err)
	}
	if s1.ProfileDir == s2.ProfileDir {
		t.Fatal("不同智能体必须拿到不同 profile 目录")
	}
	for _, s := range []*Session{s1, s2} {
		st, err := os.Stat(s.ProfileDir)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o700 {
			t.Fatalf("profile 目录权限应为 0700，实得 %v", st.Mode().Perm())
		}
		args := strings.Join(s.Args(), " ")
		if !strings.Contains(args, "--user-data-dir="+s.ProfileDir) {
			t.Fatalf("启动参数必须钉住独立 profile: %s", args)
		}
	}
	if _, err := b.Open("home:writer"); err == nil {
		t.Fatal("同一 agent 超过会话上限必须被拒")
	}
}

func TestBrowserNavigationPolicy(t *testing.T) {
	p := Policy{AllowDomains: []string{"example.com", "*.docs.example.com"}}
	cases := []struct {
		url string
		ok  bool
	}{
		{"https://example.com/a", true},
		{"https://sub.docs.example.com/x", true},
		{"http://docs.example.com/x", false}, // 裸域不在 *. 规则内
		{"https://evil.com/", false},
		{"file:///etc/passwd", false},
		{"javascript:alert(1)", false},
		{"https://user:pass@example.com/", false},
		{"https://127.0.0.1/", false},
		{"http://localhost:8080/", false},
		{"https://example.com.evil.com/", false},
	}
	for _, c := range cases {
		err := CheckURL(p, c.url)
		if c.ok && err != nil {
			t.Errorf("应允许 %s: %v", c.url, err)
		}
		if !c.ok && err == nil {
			t.Errorf("应拒绝 %s", c.url)
		}
	}
	// 放开私网只是解除"私网一律拒"，仍然要过域名白名单（两道闸，不是一道）
	p.AllowPrivate = true
	p.AllowDomains = []string{"127.0.0.1", "10.0.0.5"}
	if err := CheckURL(p, "http://127.0.0.1:11434/"); err != nil {
		t.Errorf("显式放开私网后应允许回环: %v", err)
	}
	if err := CheckURL(p, "http://10.0.0.5/"); err != nil {
		t.Errorf("显式放开私网后应允许私网: %v", err)
	}
}

func TestBrowserAgentNameTraversal(t *testing.T) {
	b := tempBroker(t, Policy{AllowDomains: []string{"example.com"}})
	for _, bad := range []string{"", "../evil", "a/b", "a b", "..", ".hidden/x"} {
		if _, err := b.Open(bad); err == nil {
			t.Errorf("非法智能体名 %q 必须被拒", bad)
		}
	}
}

func TestBrowserQuotaAndTTL(t *testing.T) {
	now := time.Now()
	p := Policy{AllowDomains: []string{"example.com"}, MaxPages: 2, SessionTTL: time.Minute,
		Now: func() time.Time { return now }}
	b := tempBroker(t, p)
	s, err := b.Open("home:agent")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Navigate(s.ID, "https://example.com/1"); err != nil {
		t.Fatal(err)
	}
	if err := b.Navigate(s.ID, "https://example.com/2"); err != nil {
		t.Fatal(err)
	}
	if err := b.Navigate(s.ID, "https://example.com/3"); err == nil {
		t.Fatal("页面配额用尽后必须拒绝")
	}
	s2, err := b.Open("home:other")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if err := b.Navigate(s.ID, "https://example.com/4"); err == nil {
		t.Fatal("过期会话不能再导航")
	}
	if n := b.GC(); n < 1 {
		t.Fatalf("GC 应回收未关闭的过期会话，实得 %d", n)
	}
	if err := b.Navigate(s2.ID, "https://example.com/1"); err == nil {
		t.Fatal("被 GC 的会话不能再导航")
	}
}
