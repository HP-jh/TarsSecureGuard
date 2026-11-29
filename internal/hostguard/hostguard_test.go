package hostguard

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestSignAndVerifyRoundTrip(t *testing.T) {
	pub, priv, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	r := Report{Schema: SchemaVersion, Platform: "linux", GeneratedAt: "2026-11-29T00:00:00Z", Firewall: FirewallState{Framework: "nftables", Known: true, Enabled: true, DefaultOutbound: "deny"}}
	sig, digest, err := SignReport(r, priv)
	if err != nil {
		t.Fatal(err)
	}
	if len(digest) != 64 {
		t.Fatalf("digest 长度异常: %q", digest)
	}
	b, _ := CanonicalJSON(r)
	if err := VerifyReport(b, sig, pub); err != nil {
		t.Fatalf("验签失败: %v", err)
	}
	// 改一个字节必须失败
	tampered := strings.Replace(string(b), `"deny"`, `"allow"`, 1)
	if err := VerifyReport([]byte(tampered), sig, pub); err == nil {
		t.Fatal("被改动的报告居然验签通过")
	}
}

func TestWrongKeyRejects(t *testing.T) {
	_, priv, _ := NewKey()
	pub2, _, _ := NewKey()
	r := Report{Schema: SchemaVersion}
	sig, _, _ := SignReport(r, priv)
	b, _ := CanonicalJSON(r)
	if err := VerifyReport(b, sig, pub2); err == nil {
		t.Fatal("错误公钥验签通过")
	}
}

func TestCanaryAllowAgainstLocalListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	res := Canary(ln.Addr().String(), false, time.Second)
	if !res.Pass || !res.Connected {
		t.Fatalf("本地监听应可连: %+v", res)
	}
}

func TestCanaryBlockOnClosedPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // 端口关闭，连接应失败
	res := Canary(addr, true, 500*time.Millisecond)
	if !res.Pass {
		t.Fatalf("关闭端口应判定为已阻断: %+v", res)
	}
}

func TestFindingsEgressDefaultAllow(t *testing.T) {
	r := Report{Schema: SchemaVersion, Platform: "linux", Firewall: FirewallState{Framework: "iptables", Known: true, Enabled: true, DefaultInbound: "deny", DefaultOutbound: "allow", Persistent: true}}
	fs := evaluate(r)
	found := false
	for _, f := range fs {
		if f.ID == "EGRESS_DEFAULT_ALLOW" && f.Level == "high" {
			found = true
		}
	}
	if !found {
		t.Fatalf("出站默认放行未被识别为高危: %+v", fs)
	}
}

func TestLinuxPlanDropsAgentUIDOnly(t *testing.T) {
	p := BuildPlan("linux", 1001, []int{3128}, true)
	joined := strings.Join(p.Commands, "\n")
	if !strings.Contains(joined, "meta skuid 1001 drop") {
		t.Fatalf("方案缺少 UID 级 drop: %s", joined)
	}
	if !strings.Contains(joined, "tcp dport 3128 accept") {
		t.Fatalf("方案缺少代理端口放行: %s", joined)
	}
	if strings.Contains(joined, "policy drop") {
		t.Fatal("不应把整机 output 链改成默认 drop（用户口径是只圈 agent）")
	}
}

func TestParseProcNetTCP(t *testing.T) {
	// 探针结果因机器而异，这里只确认解码函数本身。
	if got := decodeProcAddr("0100007F"); got != "127.0.0.1" {
		t.Fatalf("IPv4 解码错误: %s", got)
	}
	if got := decodeProcAddr("00000000000000000000000001000000"); got != "0:0:0:0:0:0:0:1" {
		t.Fatalf("IPv6 回环解码错误: %s", got)
	}
}
