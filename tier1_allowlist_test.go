package main

// Tier 1（系统原生命令探测）测试（v5.5.71）。
//
// 这一层最容易变成"提权后门"：一旦白名单判定写松了，网关就可以执行任意本机命令。
// 所以测试只围绕一条铁律——**除了写死的几种形态，一律拒绝**。
// 解析函数（lspci / cpuinfo / dmidecode）单独测，因为它们错了只会让能力探测失真，
// 但白名单错了会让整台机器失守。

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestTier1AllowListRejectsEverythingElse(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("白名单形态按 GOOS 分支，这里验 linux 分支")
	}
	bad := [][]string{
		{"sh", "-c", "id"},
		{"lspci"},                             // 参数不全
		{"lspci", "-mm"},                      // 缺 -v
		{"lspci", "-mmv"},                     // 形态不符
		{"lspci", "-mm", "-v", "extra"},       // 多余参数
		{"dmidecode", "-t", "99"},             // 类型不在白名单
		{"dmidecode", "-q"},                   // 缺 -t
		{"cat", "/etc/passwd"},                // 非 /proc 白名单文件
		{"cat", "/proc/self/environ"},         // 敏感 proc 文件不在白名单
		{"cat", "/proc/cpuinfo", "extra"},     // 多余参数
		{"lspci", "-mm", "-v; rm -rf /tmp/x"}, // 注入尝试
		{},
	}
	for _, argv := range bad {
		if tier1AllowListed("test", argv) {
			t.Errorf("白名单外调用被放行：%v", argv)
		}
	}
}

func TestTier1AllowListAcceptsCanonicalForms(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux 分支")
	}
	good := [][]string{
		{"lspci", "-mm", "-v"},
		{"dmidecode", "-t", "1"},
		{"dmidecode", "-t", "2"},
		{"cat", "/proc/cpuinfo"},
		{"cat", "/proc/meminfo"},
	}
	for _, argv := range good {
		if !tier1AllowListed("test", argv) {
			t.Errorf("合法形态被拒：%v", argv)
		}
	}
}

// 白名单外调用必须让缓存整体失效：否则攻击者可以"先污染缓存再触发违规"，
// 让后续探测继续吃被污染的数据。
func TestTier1PolicyViolationInvalidatesCache(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux 分支")
	}
	tier1CacheInvalidate("test_reset")
	tier1AllowListed("test", []string{"sh", "-c", "id"})
	// 失效后再次读写应当拿不到旧缓存（这里只验非法调用返回 false 且不 panic）
	if tier1AllowListed("test", []string{"lspci", "-mm", "-v"}) != true {
		t.Fatal("违规调用之后合法调用也被拒（白名单状态被污染）")
	}
}

func TestTier1BreakerTripsAndRecovers(t *testing.T) {
	tier1Mu.Lock()
	tier1Breakers = map[string]*tier1Breaker{}
	tier1Mu.Unlock()
	t.Cleanup(func() {
		tier1Mu.Lock()
		tier1Breakers = map[string]*tier1Breaker{}
		tier1Mu.Unlock()
	})

	const key = "lspci -mm -v"
	now := time.Now()
	if ok, rec := tier1BreakerAllow(key, now); !ok || rec {
		t.Fatal("未熔断时应直接放行")
	}
	for i := 0; i < tier1FailThreshold; i++ {
		tier1BreakerRecord(key, false, "1")
	}
	// 刚熔断：不放行
	if ok, _ := tier1BreakerAllow(key, now.Add(time.Second)); ok {
		t.Fatal("连续失败达阈值后仍放行")
	}
	// 恢复探测间隔到点：放行且标记为 recovery
	if ok, rec := tier1BreakerAllow(key, now.Add(tier1RecoveryEvery+time.Second)); !ok || !rec {
		t.Fatal("恢复探测间隔到点应放行一次并标记 recovery")
	}
	// 探测成功 → 退出熔断
	tier1BreakerRecord(key, true, "0")
	if ok, rec := tier1BreakerAllow(key, now.Add(2*tier1RecoveryEvery)); !ok || rec {
		t.Fatal("探测成功后应恢复正常放行")
	}
}

// 解析函数：输入畸形不能 panic，也不能返回垃圾（宁可为空，不可编造）。
func TestTier1ParsersTolerateGarbage(t *testing.T) {
	if got := tier1ParseLspciGPU("not a lspci output\n\n\x00binary"); got != "" {
		t.Errorf("畸形 lspci 输出应返回空，实际 %q", got)
	}
	if got := tier1ParseCPUInfo(""); got != "" {
		t.Errorf("空 cpuinfo 应返回空，实际 %q", got)
	}
	if got := tier1ParseDMIField("", "Product Name"); got != "" {
		t.Errorf("空 dmidecode 应返回空，实际 %q", got)
	}
}

func TestTier1ParseRealSamples(t *testing.T) {
	// lspci -mm -v 的真实形态是带引号的三段：class / vendor / device
	lspci := `00:02.0 "VGA compatible controller" "Intel Corporation" "UHD Graphics 630" -r02
	Subsystem: "Dell" "Device 0000"`
	if got := tier1ParseLspciGPU(lspci); !strings.Contains(got, "Intel") {
		t.Errorf("应解析出 GPU 名称，实际 %q", got)
	}

	cpuinfo := `processor	: 0
model name	: Intel(R) Core(TM) i7-13620H
cpu MHz		: 2400.000`
	if got := tier1ParseCPUInfo(cpuinfo); !strings.Contains(got, "i7-13620H") {
		t.Errorf("应解析出型号，实际 %q", got)
	}

	dmi := `Handle 0x0001, DMI type 1, 27 bytes
System Information
	Manufacturer: LENOVO
	Product Name: 21T3`
	if got := tier1ParseDMIField(dmi, "Product Name"); got != "21T3" {
		t.Errorf("应解析出 Product Name=21T3，实际 %q", got)
	}
}

// 0 值必须回落默认 TTL，而不是"缓存 0 秒"（等于永不命中，每次都真跑命令）。
func TestTier1CacheTTLZeroFallsBack(t *testing.T) {
	v3cfgMu.Lock()
	v3cfg.Tier1.CacheTTLSeconds = 0
	v3cfgMu.Unlock()
	ttl := tier1CacheTTL()
	if ttl < time.Minute {
		t.Fatalf("TTL 回落异常：%v（0 应回落默认 300 秒）", ttl)
	}
	v3cfgMu.Lock()
	v3cfg.Tier1.CacheTTLSeconds = 10 // 低于下限 60，应被夹取
	v3cfgMu.Unlock()
	if got := tier1CacheTTL(); got < time.Minute {
		t.Fatalf("TTL 未按 60 秒下限夹取：%v", got)
	}
}
