//go:build !windows

package platform

import "os/exec"

// ApplyHiddenWindow 在非 Windows 平台上为无操作（HideWindow 仅 Windows 支持）
func ApplyHiddenWindow(cmd *exec.Cmd) {
	// no-op
}
