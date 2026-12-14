package main

// 审计链的测试隔离（v5.5.84）。
//
// 背景：auditV2Dir 是包级缓存，链在第一次写入时打开文件句柄并一直持有。
// 只改 TSG_APP_DIR 不会让链换目录；测试结束 t.TempDir() 清理时，句柄还开着，
// Windows 上 RemoveAll 直接失败。平时顺序固定看不出来，-shuffle 一换顺序就炸。
// 凡是要把 appDir 指到临时目录的测试，进测试时重置一次、退出时再重置一次。

import "testing"

func isolateAuditForTest(t *testing.T) {
	t.Helper()
	if err := auditChain.Reset(); err != nil {
		t.Fatalf("重置审计链: %v", err)
	}
	auditV2Dir = ""
	t.Cleanup(func() {
		_ = auditChain.Reset()
		auditV2Dir = ""
	})
}
