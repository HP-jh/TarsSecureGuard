// 测试公共夹具：保证用例之间不共享全局配置状态。
//
// CODE_STANDARD §9 要求「每个测试必须能单独跑通，不许依赖其它测试留下的全局状态」。
// 早期用例直接 `cfg = Config{}` 然后走人，后跑的用例（例如 WAF 头扫描）就会读到
// WAF 关闭的零值配置——2026-12-02 文件改名把执行顺序一变，这个隐藏依赖立刻暴露。
package main

import "testing"

// resetConfigForTest 快照当前全局 cfg，清零后在测试结束时原样恢复。
// 调用后测试内可以自由改 cfg，不会再污染后续用例。
func resetConfigForTest(t *testing.T) {
	t.Helper()
	cfgMu.Lock()
	saved := cfg
	cfg = Config{}
	cfgMu.Unlock()
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg = saved
		cfgMu.Unlock()
		invalidateSecretCache()
		publishCfg()
	})
}

// withWAFEnabled 确保 WAF 开关为开，测试结束后恢复原值。
func withWAFEnabled(t *testing.T) {
	t.Helper()
	cfgMu.Lock()
	saved := cfg.Security.WAFEnabled
	cfg.Security.WAFEnabled = true
	cfgMu.Unlock()
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.Security.WAFEnabled = saved
		cfgMu.Unlock()
	})
}
