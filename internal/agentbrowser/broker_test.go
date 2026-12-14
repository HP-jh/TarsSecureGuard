package agentbrowser

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func publicResolver(host string) ([]net.IP, error) {
	return []net.IP{net.ParseIP("93.184.216.34")}, nil
}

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
	p := Policy{AllowDomains: []string{"example.com"}, MaxSessions: 1, Resolver: publicResolver}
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
		// Windows 没有 POSIX 权限位：MkdirAll 的 mode 被忽略，Stat 恒返回 0666/0777。
		if runtime.GOOS != "windows" && st.Mode().Perm() != 0o700 {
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
	p := Policy{AllowDomains: []string{"example.com", "*.docs.example.com"}, Resolver: publicResolver}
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
	p.AllowDomains = []string{"127.0.0.1", "10.0.0.5", "example.com"}
	if err := CheckURL(p, "http://127.0.0.1:11434/"); err != nil {
		t.Errorf("显式放开私网后应允许回环: %v", err)
	}
	if err := CheckURL(p, "http://10.0.0.5/"); err != nil {
		t.Errorf("显式放开私网后应允许私网: %v", err)
	}
}

func TestBrowserAgentNameTraversal(t *testing.T) {
	b := tempBroker(t, Policy{AllowDomains: []string{"example.com"}, Resolver: publicResolver})
	for _, bad := range []string{"", "../evil", "a/b", "a b", "..", ".hidden/x"} {
		if _, err := b.Open(bad); err == nil {
			t.Errorf("非法智能体名 %q 必须被拒", bad)
		}
	}
}

func TestBrowserQuotaAndTTL(t *testing.T) {
	now := time.Now()
	p := Policy{AllowDomains: []string{"example.com"}, MaxPages: 2, SessionTTL: time.Minute,
		Now: func() time.Time { return now }, Resolver: publicResolver}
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

func TestBrowserDNSResolutionChecked(t *testing.T) {
	now := time.Now()
	pinTo := func(ip string) func(string) ([]net.IP, error) {
		return func(host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP(ip)}, nil
		}
	}
	// 白名单域名解析到私网：必须拒（DNS rebinding 的入口）
	p := Policy{AllowDomains: []string{"example.com"}, Resolver: pinTo("127.0.0.1")}
	if err := CheckURL(p, "https://example.com/a"); err == nil {
		t.Fatal("域名解析到回环必须被拒")
	}
	if err := CheckURL(p, "https://example.com/a"); !strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("拒绝原因应指出解析结果: %v", err)
	}
	// IPv4-mapped IPv6 也算私网
	p.Resolver = pinTo("::ffff:10.0.0.9")
	if err := CheckURL(p, "https://example.com/a"); err == nil {
		t.Fatal("IPv4-mapped 私网必须被拒")
	}
	// 解析失败按拒绝处理（fail closed）
	p.Resolver = func(host string) ([]net.IP, error) { return nil, errors.New("dns down") }
	if err := CheckURL(p, "https://example.com/a"); err == nil {
		t.Fatal("解析失败必须按拒绝处理")
	}
	// 元数据端点
	if err := CheckURL(Policy{AllowDomains: []string{"169.254.169.254"}, Resolver: pinTo("93.184.216.34")},
		"http://169.254.169.254/latest/meta-data/"); err == nil {
		t.Fatal("云元数据端点必须被拒")
	}

	// 成功路径：解析出的 IP 要被钉进浏览器参数
	p.Resolver = pinTo("93.184.216.34")
	b := tempBroker(t, Policy{AllowDomains: []string{"example.com"}, Resolver: pinTo("93.184.216.34"),
		Now: func() time.Time { return now }})
	sess, err := b.Open("home:agent")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Navigate(sess.ID, "https://example.com/pricing"); err != nil {
		t.Fatalf("公网解析应放行: %v", err)
	}
	if got := sess.Pins["example.com"]; got != "93.184.216.34" {
		t.Fatalf("应钉住校验过的 IP，实得 %q", got)
	}
	args := strings.Join(sess.Args(), " ")
	if !strings.Contains(args, "--host-resolver-rules=MAP example.com 93.184.216.34") {
		t.Fatalf("浏览器参数应钉死域名→IP: %s", args)
	}
}

func TestBrowserResolverLockedByDefaultDeny(t *testing.T) {
	now := time.Now()
	pin := func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("93.184.216.34")}, nil }

	// 打开解析锁后，未经过 Navigate 的域名在浏览器里必须解析不出来。
	b := tempBroker(t, Policy{AllowDomains: []string{"example.com", "docs.example.com"},
		LockResolve: true, Resolver: pin, Now: func() time.Time { return now }})
	sess, err := b.Open("home:agent")
	if err != nil {
		t.Fatal(err)
	}
	if !sess.LockResolve {
		t.Fatal("会话应继承解析锁")
	}
	if err := b.Navigate(sess.ID, "https://example.com/a"); err != nil {
		t.Fatal(err)
	}
	args := strings.Join(sess.Args(), " ")
	if !strings.Contains(args, "MAP example.com 93.184.216.34") {
		t.Fatalf("钉住的域名要先于 catch-all 生效: %s", args)
	}
	if !strings.Contains(args, "MAP * ~NOTFOUND") {
		t.Fatalf("解析锁打开时必须有 catch-all 拒绝: %s", args)
	}
	// 白名单里但没导航过的域名不在规则里，命中 catch-all -> 拒绝（默认拒绝）。
	if strings.Contains(args, "MAP docs.example.com") {
		t.Fatalf("未校验的域名不应被钉住: %s", args)
	}

	// 关闭时保持旧行为：只有 MAP 规则，不引入 catch-all（否则老部署的
	// 静态资源域名会被一起挡掉）。
	plain := tempBroker(t, Policy{AllowDomains: []string{"example.com"}, Resolver: pin,
		Now: func() time.Time { return now }})
	s2, err := plain.Open("home:agent")
	if err != nil {
		t.Fatal(err)
	}
	if err := plain.Navigate(s2.ID, "https://example.com/a"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(s2.Args(), " "), "~NOTFOUND") {
		t.Fatal("未开解析锁时不应注入 catch-all")
	}

	// 配置自相矛盾要当场拒，不能等页面全打不开才发现。
	for _, bad := range []Policy{
		{AllowDomains: []string{"*.example.com"}, LockResolve: true},
		{AllowDomains: nil, LockResolve: true},
	} {
		bad.Root = t.TempDir()
		if _, err := NewBroker(bad); err == nil {
			t.Fatalf("非法配置应被拒: %+v", bad)
		}
	}
}

func TestBrowserDownloadQuota(t *testing.T) {
	now := time.Now()
	b := tempBroker(t, Policy{AllowDomains: []string{"example.com"}, Resolver: publicResolver,
		MaxDownloadFiles: 2, MaxDownloadBytes: 4096, Now: func() time.Time { return now }})
	s, err := b.Open("home:agent")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Navigate(s.ID, "https://example.com/a"); err != nil {
		t.Fatalf("空下载目录应放行: %v", err)
	}

	// 文件数超配额：下载目录是 agent 自己写的地方，不设上限等于把磁盘交出去。
	for _, n := range []string{"1.pdf", "2.pdf", "3.pdf"} {
		if err := os.WriteFile(filepath.Join(s.DownloadDir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	err = b.Navigate(s.ID, "https://example.com/b")
	if err == nil || !strings.Contains(err.Error(), "文件数超配额") {
		t.Fatalf("文件数超限必须拒绝继续导航: %v", err)
	}

	// 字节数超配额（先清空文件数问题）
	for _, n := range []string{"1.pdf", "2.pdf"} {
		if err := os.Remove(filepath.Join(s.DownloadDir, n)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(s.DownloadDir, "big.bin"), make([]byte, 8192), 0o600); err != nil {
		t.Fatal(err)
	}
	err = b.Navigate(s.ID, "https://example.com/c")
	if err == nil || !strings.Contains(err.Error(), "字节超配额") {
		t.Fatalf("字节超限必须拒绝: %v", err)
	}

	// 符号链接不计入：不跟随，避免借链接把统计指向任意路径。
	if err := os.WriteFile(filepath.Join(s.DownloadDir, "big.bin"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hostname", filepath.Join(s.DownloadDir, "link")); err != nil {
		t.Skip("不支持创建符号链接")
	}
	if _, _, err := b.DownloadUsage(s.ID); err != nil {
		t.Fatal(err)
	}
	if err := b.Navigate(s.ID, "https://example.com/d"); err != nil {
		t.Fatalf("符号链接不应计入配额: %v", err)
	}

	// 过期回收时下载目录清空，profile 保留给取证。
	later := now.Add(31 * time.Minute)
	b.p.Now = func() time.Time { return later }
	if n := b.GC(); n != 1 {
		t.Fatalf("应回收 1 个过期会话，实得 %d", n)
	}
	left, err := os.ReadDir(s.DownloadDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("过期会话的下载目录必须清空，剩 %d 个条目", len(left))
	}
	if _, err := os.Stat(s.ProfileDir); err != nil {
		t.Fatalf("profile 应保留供取证: %v", err)
	}
}
