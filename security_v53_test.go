package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestOnboardingFromLoopbackOnly(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:1234": true,
		"[::1]:1234":     true,
		"192.168.1.8:80": false,
		"203.0.113.9:80": false,
		"":               false,
	}
	for addr, want := range cases {
		r := httptest.NewRequest(http.MethodPost, "/api/onboarding/apikey", nil)
		r.RemoteAddr = addr
		if got := onboardingFromLoopback(r); got != want {
			t.Fatalf("RemoteAddr=%q got=%v want=%v", addr, got, want)
		}
	}
}

func TestOnboardingKeyValidation(t *testing.T) {
	good := "0123456789abcdef0123456789abcdef"
	if !validOnboardingKey(good) {
		t.Fatal("合法 32 字节 key 被拒")
	}
	for _, bad := range []string{
		"", "short", apiKeyDefault, "CHANGE-ME-GENERATE-UUID",
		good + " ", good + "\n", "0123456789abcdef0123456789abcde\x7f",
	} {
		if validOnboardingKey(bad) {
			t.Fatalf("非法 key 被接受: %q", bad)
		}
	}
}

func TestWSEventsIsNotPublic(t *testing.T) {
	if isPublicRoute("/ws/events") {
		t.Fatal("/ws/events 不能是公共路由：它推送拦截事件与来源 IP")
	}
	for _, p := range []string{"/i18n.js", "/api/i18n/bundle", "/api/i18n/stream", "/api/i18n/languages"} {
		if !isPublicRoute(p) {
			t.Fatalf("%s 应是公共只读资源", p)
		}
	}
}

func TestWSEventsRejectsAnonymousAndDoesNotWildcardCORS(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/ws/events", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	rr := httptest.NewRecorder()
	handleWSEvents(rr, r)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("匿名 SSE 应 403，实际 %d", rr.Code)
	}
	if acao := rr.Header().Get("Access-Control-Allow-Origin"); acao != "" {
		t.Fatalf("SSE 不应回通配 CORS，实际 %q", acao)
	}
}

func TestRedactedQuery(t *testing.T) {
	got := redactedQuery("key=secret&lang=zh&token=abc")
	if got != "key=<redacted>&lang=<redacted>&token=<redacted>" {
		t.Fatalf("query 脱敏结果 = %q", got)
	}
	if redactedQuery("") != "" {
		t.Fatal("空 query 应为空串")
	}
	if redactedQuery("%zz") != "<unparsed-query>" {
		t.Fatalf("非法 query 未兜底: %q", redactedQuery("%zz"))
	}
}

func TestObsidianRequiresAdminWrite(t *testing.T) {
	for _, p := range []string{"/api/obsidian/sync", "/api/v1/interop/receive-command"} {
		if got := routeClass(p); got != "admin.write" {
			t.Fatalf("%s 应归 admin.write，实际 %q", p, got)
		}
	}
}

func TestPathAllowedRejectsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skip("当前平台不支持符号链接，跳过")
	}
	old := allowedRoots
	allowedRoots = []string{root}
	defer func() { allowedRoots = old }()

	if isPathAllowed(filepath.Join(link, "secret.txt"), false) {
		t.Fatal("允许根内的符号链接逃逸到了根外，路径守卫被绕过")
	}
	if !isPathAllowed(filepath.Join(root, "inside.txt"), true) {
		t.Fatal("根内新建目标不应被误杀")
	}
}
