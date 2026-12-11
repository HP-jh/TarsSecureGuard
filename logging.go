package main

import (
	"path/filepath"

	"github.com/HP-jh/TarsSecureGuard/internal/platform"
)

// ===================== 日志文件持久化：根包只剩"目录从哪来" =====================
//
// 句柄常开、按天轮转、失败静默跳过这些机制已在 v5.5.76 搬进 internal/platform。
// 这里保留两件事，都是只有根包知道的：
//   1. 日志目录 = exe 同目录下的 logs/（依赖 appDir，属部署形态）；
//   2. 老短名入口（fileLog / closeLogFileHandles）——调用点遍及审计、WAF、退出链，
//      一次改限定名没有收益，留薄委托。写路径本身不再碰任何根包状态。

func initFileLogging() {
	platform.InitFileLogging(filepath.Join(appDir(), "logs"))
}

func fileLog(prefix, line string) {
	platform.FileLog(prefix, line)
}

func closeLogFileHandles() {
	platform.CloseFileLogHandles()
}
