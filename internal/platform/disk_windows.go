//go:build windows

package platform

import (
	"fmt"
	"syscall"
	"unsafe"
)

// HideWindowAttr 隐藏子进程窗口（Windows 专用）
func HideWindowAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true}
}

// GetDiskUsage Windows 实现：调用 kernel32.dll GetDiskFreeSpaceExW
func GetDiskUsage(path string) (DiskUsage, error) {
	var du DiskUsage
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return du, err
	}
	dll := syscall.NewLazyDLL("kernel32.dll")
	proc := dll.NewProc("GetDiskFreeSpaceExW")
	r, _, cerr := proc.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(unsafe.Pointer(&du.Free)),
		uintptr(unsafe.Pointer(&du.Total)),
		0,
	)
	if r == 0 {
		if cerr != nil {
			return du, cerr
		}
		return du, fmt.Errorf("GetDiskFreeSpaceEx failed")
	}
	return du, nil
}
