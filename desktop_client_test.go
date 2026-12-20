package main

import (
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 二次启动唤醒不能使用 Go 默认 UA（go-http-client 会命中本机 WAF 扫描器规则）。
func TestDesktopTryWakeSelfUA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua := r.Header.Get("User-Agent")
		if scannerUAMatch(ua) != "" || !strings.HasPrefix(ua, "TarsSecureGuard-Desktop/") {
			http.Error(w, "blocked-by-waf-rule", http.StatusForbidden)
			return
		}
		kernel.WriteJSON(w, map[string]any{"ok": true, "url": "http://127.0.0.1:18889/?dt=test"})
	}))
	defer srv.Close()
	addr, ok := srv.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("测试服务不是 TCP 监听")
	}
	if got := desktopTryWake(addr.Port); got != "http://127.0.0.1:18889/?dt=test" {
		t.Fatalf("唤醒失败，got=%q", got)
	}
}

func TestDesktopLockHeartbeatRefreshesMtime(t *testing.T) {
	t.Setenv("TSG_APP_DIR", "")
	t.Setenv("TSG_DESKTOP", "1")
	oldNoBrowser, oldDisable, oldForce := noBrowser, desktopDisable, desktopForce
	oldTick := desktopLockHeartbeatTick
	oldOwned, oldPath := desktopLockOwned, desktopLockPath
	defer func() {
		desktopReleaseInstance()
		noBrowser, desktopDisable, desktopForce = oldNoBrowser, oldDisable, oldForce
		desktopLockHeartbeatTick = oldTick
		desktopLockOwned, desktopLockPath = oldOwned, oldPath
	}()
	noBrowser, desktopDisable, desktopForce = false, false, false
	desktopLockHeartbeatTick = 40 * time.Millisecond
	if running, _ := desktopClaimInstance(); running {
		t.Fatal("首次启动不应判定已有实例")
	}
	lockPath := filepath.Join(appDir(), ".tsg-desktop.lock")
	old := time.Now().Add(-20 * time.Second)
	if err := os.Chtimes(lockPath, old, old); err != nil {
		t.Fatalf("回退锁时间失败: %v", err)
	}
	time.Sleep(160 * time.Millisecond)
	fi, err := os.Stat(lockPath)
	if err != nil {
		t.Fatalf("读取锁文件失败: %v", err)
	}
	if !fi.ModTime().After(old.Add(50 * time.Millisecond)) {
		t.Fatalf("锁心跳未刷新 mtime: old=%v now=%v", old, fi.ModTime())
	}
}
