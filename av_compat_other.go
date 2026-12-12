//go:build !windows

package main

// 非 Windows 平台：安全软件兼容检测为空实现（Linux/macOS 安全软件生态不同）。
// 与 Windows 侧一样保持只读：不碰防火墙、不改 SELinux 策略、不写任何信任库。
func scanAVCompatPlatform(status *AVCompatStatus) {
	// Linux/macOS 不做系统级修改，manualSteps 已给出通用处置方法
}
