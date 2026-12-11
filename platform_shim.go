package main

import (
	"syscall"

	"github.com/HP-jh/TarsSecureGuard/internal/platform"
)

// hideWindowAttr 平台实现的薄委托（Windows 隐藏窗口 / 其它平台无操作）。
func hideWindowAttr() *syscall.SysProcAttr { return platform.HideWindowAttr() }
