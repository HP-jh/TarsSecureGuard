//go:build windows

package platform

import "errors"

// Windows 侧还没有 UDS 传输（sidecarhub 在 Windows 用回环+token），
// 先显式返回未就绪，让调用方回退 Go——不留半实现。
func dialRustGuard() (*rustGuard, error) {
	return nil, errors.New("Windows 下 Rust 守卫 sidecar 尚未接线")
}
