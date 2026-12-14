//go:build linux

// 这些用例依赖 collect_linux.go 里的解析函数，只能在 Linux 上编译。
// 放在单独文件里，是为了让 hostguard_test.go 剩下的跨平台用例在 Windows 上照常跑。

package hostguard

import "testing"

func TestParseProcNetTCP(t *testing.T) {
	// 探针结果因机器而异，这里只确认解码函数本身。
	if got := decodeProcAddr("0100007F"); got != "127.0.0.1" {
		t.Fatalf("IPv4 解码错误: %s", got)
	}
	if got := decodeProcAddr("00000000000000000000000001000000"); got != "0:0:0:0:0:0:0:1" {
		t.Fatalf("IPv6 回环解码错误: %s", got)
	}
}
