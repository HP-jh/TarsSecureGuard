// v4.7.3 HTTP server 性能加固测试：ReadHeaderTimeout 防 Slowloris
package main

import (
	"os"
	"strings"
	"testing"
)

// TestV472VersionBumped 版本号必须已升至 5.5.71
func TestV472VersionBumped(t *testing.T) {
	if version != "5.5.71" {
		t.Fatalf("version expected 5.5.71, got %s", version)
	}
}

// TestV472ReadHeaderTimeoutConfigured server.go 中必须显式设置
// http.Server.ReadHeaderTimeout，防止 Slowloris 慢连接攻击消耗资源
func TestV472ReadHeaderTimeoutConfigured(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatalf("读取 server.go 失败: %v", err)
	}
	s := string(src)
	if !strings.Contains(s, "ReadHeaderTimeout:") {
		t.Error("HTTP server 未配置 ReadHeaderTimeout（防 Slowloris 必需）")
	}
	if !strings.Contains(s, "ReadHeaderTimeout: 10 * time.Second") {
		t.Error("ReadHeaderTimeout 应设为 10s（平衡 Slowloris 防护与合法慢客户端容忍）")
	}
}
