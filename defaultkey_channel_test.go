package main

// v5.5.63 实验分支：默认密钥通道的生命周期测试。
//
// 要证的三件事：
//  1. 引导完成 → 默认密钥立即失效，且配置落盘为 defaultKeyAllowed=false；
//  2. 关通道时若密钥还是占位值，必须先轮换出真钥，不能把用户锁在门外；
//  3. 已经是真密钥 + 已关闭时重复调用是幂等的，不会反复写盘/写审计。

import (
	"os"
	"path/filepath"
	"testing"
)

func withTempConfig(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	saved := configPath
	configPath = filepath.Join(dir, "config.json")
	t.Cleanup(func() { configPath = saved })
}

func readSecurityFlags(t *testing.T) (allow bool, key string) {
	t.Helper()
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	allow = cfg.Security.DefaultKeyAllowed != nil && *cfg.Security.DefaultKeyAllowed
	return allow, cfg.Security.APIKey
}

func TestCloseDefaultKeyRotatesWhenPlaceholder(t *testing.T) {
	withTempConfig(t)
	savedKey, savedAllow := cfg.Security.APIKey, cfg.Security.DefaultKeyAllowed
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.Security.APIKey, cfg.Security.DefaultKeyAllowed = savedKey, savedAllow
		cfgMu.Unlock()
	})

	yes := true
	cfgMu.Lock()
	cfg.Security.APIKey = apiKeyDefault
	cfg.Security.DefaultKeyAllowed = &yes
	cfgMu.Unlock()

	changed, note := closeDefaultKeyChannel("测试：引导完成")
	if !changed {
		t.Fatal("占位密钥 + 通道开启时，关闭必须发生变更")
	}
	if note == "" {
		t.Fatal("变更应带说明（用户要知道新密钥在哪）")
	}
	allow, key := readSecurityFlags(t)
	if allow {
		t.Fatal("关闭后 defaultKeyAllowed 必须为 false")
	}
	if key == apiKeyDefault || key == "" || key == "CHANGE-ME-GENERATE-UUID" {
		t.Fatalf("关闭前必须轮换出真密钥，实际 %q", key)
	}
	// 落盘也要是关的：只改内存等于重启就复活
	b, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("配置未落盘：%v", err)
	}
	if !containsJSONFalse(string(b)) {
		t.Fatalf("落盘配置里 defaultKeyAllowed 不是 false：%s", string(b))
	}
}

func TestCloseDefaultKeyKeepsRealKey(t *testing.T) {
	withTempConfig(t)
	savedKey, savedAllow := cfg.Security.APIKey, cfg.Security.DefaultKeyAllowed
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.Security.APIKey, cfg.Security.DefaultKeyAllowed = savedKey, savedAllow
		cfgMu.Unlock()
	})

	yes := true
	cfgMu.Lock()
	cfg.Security.APIKey = "sk-real-key-0123456789abcdef012345"
	cfg.Security.DefaultKeyAllowed = &yes
	cfgMu.Unlock()

	if changed, _ := closeDefaultKeyChannel("测试：已设真钥"); !changed {
		t.Fatal("通道开启时应发生关闭")
	}
	allow, key := readSecurityFlags(t)
	if allow {
		t.Fatal("应已关闭")
	}
	if key != "sk-real-key-0123456789abcdef012345" {
		t.Fatalf("已有真密钥时不应轮换，实际 %q", key)
	}
}

func TestCloseDefaultKeyIdempotent(t *testing.T) {
	withTempConfig(t)
	savedKey, savedAllow := cfg.Security.APIKey, cfg.Security.DefaultKeyAllowed
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.Security.APIKey, cfg.Security.DefaultKeyAllowed = savedKey, savedAllow
		cfgMu.Unlock()
	})

	no := false
	cfgMu.Lock()
	cfg.Security.APIKey = "sk-real-key-0123456789abcdef012345"
	cfg.Security.DefaultKeyAllowed = &no
	cfgMu.Unlock()

	if changed, _ := closeDefaultKeyChannel("测试：重复关闭"); changed {
		t.Fatal("已关闭且密钥正常时不应再变更（否则每次引导都写一次盘）")
	}
}

func TestDefaultKeyChannelState(t *testing.T) {
	savedKey, savedAllow := cfg.Security.APIKey, cfg.Security.DefaultKeyAllowed
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.Security.APIKey, cfg.Security.DefaultKeyAllowed = savedKey, savedAllow
		cfgMu.Unlock()
	})

	yes := true
	cfgMu.Lock()
	cfg.Security.APIKey = apiKeyDefault
	cfg.Security.DefaultKeyAllowed = &yes
	cfgMu.Unlock()
	if open, detail := defaultKeyChannelState(); !open || detail == "" {
		t.Fatalf("占位密钥 + 通道开启应报 open=true，实际 %v/%q", open, detail)
	}

	no := false
	cfgMu.Lock()
	cfg.Security.APIKey = "sk-real-key-0123456789abcdef012345"
	cfg.Security.DefaultKeyAllowed = &no
	cfgMu.Unlock()
	if open, detail := defaultKeyChannelState(); open || detail == "" {
		t.Fatalf("关闭且真钥时应报 open=false，实际 %v/%q", open, detail)
	}
}

func containsJSONFalse(s string) bool {
	const pat = `"defaultKeyAllowed": false`
	if len(s) < len(pat) {
		return false
	}
	for i := 0; i+len(pat) <= len(s); i++ {
		if s[i:i+len(pat)] == pat {
			return true
		}
	}
	return false
}
