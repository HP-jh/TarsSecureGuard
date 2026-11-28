//go:build !linux && !windows

package sandbox

// sandbox_other.go —— 其他平台显式降级。
// macOS/FreeBSD 的资源限制需要 libproc 或 launchd，不在 v5.0 范围内；
// 这里返回明确原因，调用方据此决定是否允许执行，而不是假装隔离成功。

func constrainPlatform(pid int, spec Spec) (Handle, []string, string) {
	return &NoopHandle{pid: pid, reason: "当前平台未实现资源约束（仅 linux/windows）"}, nil,
		"当前平台未实现资源约束（仅 linux/windows）"
}
