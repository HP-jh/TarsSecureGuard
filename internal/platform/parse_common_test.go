package platform

import "testing"

func TestParseSSOutput(t *testing.T) {
	out := `Netid State  Recv-Q Send-Q   Local Address:Port    Peer Address:Port Process
udp   UNCONN 0      0              0.0.0.0:5353         0.0.0.0:*     users:(("avahi-daemon",pid=812,fd=12))
tcp   LISTEN 0      4096         127.0.0.1:18889      0.0.0.0:*     users:(("tars",pid=1234,fd=7))
tcp   LISTEN 0      128             [::]:22               [::]:*     users:(("sshd",pid=901,fd=3))`
	res := parseSSOrNetstat(out)
	if len(res) != 3 {
		t.Fatalf("期望 3 条，得到 %d", len(res))
	}
	if res[1].Port != 18889 || res[1].Addr != "127.0.0.1" || res[1].PID != 1234 || res[1].Process != "tars" {
		t.Fatalf("18889 条目解析错误: %+v", res[1])
	}
	if res[2].Port != 22 || res[2].Addr != "::" {
		t.Fatalf("IPv6 条目解析错误: %+v", res[2])
	}
}

func TestParseNetstatOutput(t *testing.T) {
	out := `Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      901/sshd
udp        0      0 0.0.0.0:68              0.0.0.0:*                           700/dhclient`
	res := parseSSOrNetstat(out)
	if len(res) != 2 {
		t.Fatalf("期望 2 条，得到 %d: %+v", len(res), res)
	}
	if res[0].PID != 901 || res[0].Process != "sshd" {
		t.Fatalf("netstat PID/进程名解析错误: %+v", res[0])
	}
}

func TestSplitAddrPort(t *testing.T) {
	cases := []struct{ in, addr, port string }{
		{"0.0.0.0:18889", "0.0.0.0", "18889"},
		{"[::1]:8080", "::1", "8080"},
		{"*:9000", "*", "9000"}, // 通配监听：地址保留为 *，端口有效
		{"1.2.3.4", "", ""},     // 无端口
	}
	for _, c := range cases {
		addr, port, ok := splitAddrPort(c.in)
		if c.port == "" {
			if ok {
				t.Fatalf("%s 不应被解析成功", c.in)
			}
			continue
		}
		if !ok || addr != c.addr || port != c.port {
			t.Fatalf("%s → (%s,%s,%v)", c.in, addr, port, ok)
		}
	}
}

func TestParseTasklistCSV(t *testing.T) {
	out := `"System Idle Process","0","0","0","0 K"
"chrome.exe","4321","Console","1","512,344 K","Running","DESKTOP\me","0:00:12"`
	res := parseTasklistCSV(out, 10)
	if len(res) != 2 {
		t.Fatalf("期望 2 条，得到 %d", len(res))
	}
	if res[1].Name != "chrome.exe" || res[1].PID != 4321 || res[1].User != `DESKTOP\me` {
		t.Fatalf("解析错误: %+v", res[1])
	}
}

func TestParseWevtutilText(t *testing.T) {
	out := `Event[0]:
  Log Name: Security
  Date: 2026-11-28T10:00:00.000
  Event ID: 4625
  Level: Information
  Description: 账户登录失败

Event[1]:
  Date: 2026-11-28T10:01:00.000
  Event ID: 4672
  Level: Warning
  Description: 分配特殊特权`
	res := parseWevtutilText(out, 10)
	if len(res) != 2 {
		t.Fatalf("期望 2 条，得到 %d", len(res))
	}
	if res[0].ID != "4625" || res[1].ID != "4672" || res[1].Level != "warning" {
		t.Fatalf("事件解析错误: %+v", res)
	}
}

func TestParseGetprop(t *testing.T) {
	out := `[init.svc.adbd]: [running]
[init.svc.surfaceflinger]: [running]
[ro.build.version.release]: [14]
[ro.build.version.sdk]: [34]`
	m := parseGetprop(out)
	if m["init.svc.adbd"] != "running" || m["ro.build.version.release"] != "14" {
		t.Fatalf("属性解析错误: %v", m)
	}
}

func TestParseProcNet(t *testing.T) {
	out := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1
   1: 00000000:0050 00000000:0000 01 00000000:00000000 00:00000000 00000000  1000        0 12346 1`
	res := parseProcNet(out, "tcp")
	if len(res) != 1 {
		t.Fatalf("只应保留 LISTEN(0A) 条目，得到 %d", len(res))
	}
	if res[0].Port != 8080 || res[0].Addr != "127.0.0.1" {
		t.Fatalf("解析错误: %+v", res[0])
	}
}

func TestHexIP(t *testing.T) {
	if got := hexIP("0100007F"); got != "127.0.0.1" {
		t.Fatalf("0100007F → %s", got)
	}
	if got := hexIP("00000000"); got != "0.0.0.0" {
		t.Fatalf("00000000 → %s", got)
	}
}

func TestParseISOish(t *testing.T) {
	if tm := parseISOish("2026-11-28T10:00:00.000"); tm.IsZero() {
		t.Fatal("应能解析毫秒级 ISO 时间")
	}
	if tm := parseISOish("不是时间"); !tm.IsZero() {
		t.Fatal("非法输入应返回零值")
	}
}
