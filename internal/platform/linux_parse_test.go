//go:build linux && !android

package platform

import "testing"

func TestParseSystemctl(t *testing.T) {
	out := `  ssh.service                loaded active running OpenBSD Secure Shell server
  cron.service               loaded active running Regular background program processing daemon
  broken.service             loaded failed failed  Something crashed
  stopped.service            loaded inactive dead  Not running`
	res := parseSystemctl(out)
	if len(res) != 4 {
		t.Fatalf("期望 4 条，得到 %d", len(res))
	}
	if res[0].Name != "ssh" || res[0].Status != "running" {
		t.Fatalf("running 解析错误: %+v", res[0])
	}
	if res[2].Status != "failed" || res[3].Status != "stopped" {
		t.Fatalf("状态映射错误: %+v / %+v", res[2], res[3])
	}
}

func TestParseJournal(t *testing.T) {
	out := `2026-11-28T10:00:00+0800 host sshd[1234]: Failed password for root from 1.2.3.4
2026-11-28T10:01:00+0800 host sudo[88]: pam_unix(sudo:session): session opened`
	res := parseJournal(out)
	if len(res) != 2 {
		t.Fatalf("期望 2 条，得到 %d", len(res))
	}
	if res[0].ID != "sshd" || res[0].Level != "warn" {
		t.Fatalf("失败登录应被标为 warn: %+v", res[0])
	}
	if res[0].Time.IsZero() {
		t.Fatal("时间未解析")
	}
}

func TestLinuxProviderLive(t *testing.T) {
	// 在真实 Linux 环境做一次只读采集，确认不 panic、字段合法
	p := linuxProvider{}
	info, err := p.SystemInfo(nil)
	if err != nil {
		t.Fatalf("SystemInfo 失败: %v", err)
	}
	if info.OS != "linux" || info.Arch == "" {
		t.Fatalf("字段异常: %+v", info)
	}
	if _, err := p.ListeningPorts(nil); err != nil {
		t.Logf("端口采集不可用（环境限制，非失败）: %v", err)
	}
}
