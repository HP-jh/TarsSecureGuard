package platform

// ===================== v4.7.0 系统日志（跨平台）=====================
//
// 目标：加深与系统的交互，关键事件写入系统级日志。
// 策略：平台抽象接口 + 各平台具体实现；失败静默跳过，不影响主流程。
//
// v5.5.79：从根包搬进来。这里只管"把一行写进系统日志"这一件事；
// "顺带写文件日志和内存日志"属于网关的策略，留在根包的 syslogAuto 里。
// 这个分界就是本次试点的目的：适配器只碰操作系统，不碰网关的其它日志通道。

import (
	"fmt"
	"sync"
)

// SyslogLevel 日志级别
type SyslogLevel int

const (
	SyslogInfo SyslogLevel = iota
	SyslogWarn
	SyslogError
	SyslogAudit
)

var (
	syslogMu      sync.Mutex
	syslogEnabled = true
)

// SyslogEnabled 系统日志当前是否可用（平台初始化失败会置 false）
func SyslogEnabled() bool {
	syslogMu.Lock()
	defer syslogMu.Unlock()
	return syslogEnabled
}

// SyslogInit 初始化系统日志（各平台实现）
func SyslogInit() {
	syslogMu.Lock()
	defer syslogMu.Unlock()
	syslogInitPlatform()
}

// SyslogWrite 写一条系统日志（各平台实现）
func SyslogWrite(level SyslogLevel, msg string) {
	syslogMu.Lock()
	defer syslogMu.Unlock()
	if !syslogEnabled {
		return
	}
	syslogWritePlatform(level, msg)
}

// SyslogClose 关闭系统日志句柄（各平台实现）
func SyslogClose() {
	syslogMu.Lock()
	defer syslogMu.Unlock()
	syslogClosePlatform()
}

// SyslogWrap 拼上 "事件名 + 明细" 再写一条——纯格式约定，不含业务。
func SyslogWrap(level SyslogLevel, event, detail string) {
	SyslogWrite(level, fmt.Sprintf("[%s] %s", event, detail))
}
