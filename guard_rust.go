package main

// guard_rust.go —— Rust 守卫面 sidecar 的**策略侧**（传输侧已搬进 internal/platform）。
//
// 这里只回答三个只有网关才知道的问题：
//   1. 现在启用影子对拍吗（读配置）；
//   2. 多长的文本值得送 sidecar（阈值在 platform，判断在根包）；
//   3. 对拍不一致时记哪一条审计。
// 连接、协议、超时、重连都在 platform.RustGuard* 里，那边不认识 cfg、也不写审计。

import (
	"fmt"
	"sync"

	"github.com/HP-jh/TarsSecureGuard/internal/platform"
)

// rustGuardEnabled 是否启用 Rust 影子对拍（默认关；只在实验/对比时开）。
func rustGuardEnabled() bool {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return cfg.Security.RustGuardShadow != nil && *cfg.Security.RustGuardShadow
}

// rustGuardScan 调 sidecar 做一次 WAF 判定（薄委托，测试与影子对拍脚本沿用旧名）。
func rustGuardScan(text string, strict bool) (string, error) {
	return platform.RustGuardScan(text, strict)
}

// rustGuardPII 调 sidecar 做一次 PII 脱敏（薄委托）。
func rustGuardPII(text string) (string, error) {
	return platform.RustGuardPII(text)
}

var rustGuardOnce sync.Once

// rustGuardCompare 长文本影子对拍。失败只记一条"不可用"，绝不影响返回。
func rustGuardCompare(b []byte, goHit string, strict bool) {
	if !rustGuardEnabled() || len(b) <= platform.RustGuardMinBytes {
		return
	}
	rustGuardOnce.Do(func() {
		auditLogT("GUARD_RUST_COMPARE_ACTIVE", "*", "", "system", "长文本影子对拍已生效（只记录不阻断）")
	})
	hit, err := platform.RustGuardScan(string(b), strict)
	if err != nil {
		auditLogT("GUARD_RUST_UNAVAILABLE", "*", "", "system", fmt.Sprintf("bytes=%d err=%v", len(b), err))
		return
	}
	if hit != goHit {
		auditLogT("GUARD_RUST_DIFF", "*", "", "system",
			fmt.Sprintf("bytes=%d go=%q rust=%q", len(b), goHit, hit))
	}
}
