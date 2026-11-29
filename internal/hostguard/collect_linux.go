//go:build linux && !android

package hostguard

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func collectPlatform(r *Report) {
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		r.Kernel = strings.TrimSpace(string(b))
	}
	r.Firewall = linuxFirewall()
	r.Listeners = linuxListeners()
}

// runShort 用进程内计时器强制有界：不引 context，避免给全局指标加噪；
// 超时就 Kill，宁可"采集失败"也不能让一次 nft/iptables 卡死主流程。
func runShort(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	if err := cmd.Start(); err != nil {
		return "", err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return buf.String(), err
	case <-time.After(4 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		return buf.String(), errors.New("采集命令超时")
	}
}

func linuxFirewall() FirewallState {
	fs := FirewallState{Framework: "unknown", DefaultInbound: "unknown", DefaultOutbound: "unknown"}

	// nftables 优先：现代发行版的默认。
	if out, err := runShort("nft", "list", "ruleset"); err == nil {
		fs.Framework, fs.Known, fs.Enabled = "nftables", true, strings.Contains(out, "chain")
		fs.RuleCount = strings.Count(out, " rule ")
		fs.DefaultInbound = nftPolicy(out, "input")
		fs.DefaultOutbound = nftPolicy(out, "output")
		fs.Persistent = fileExists("/etc/nftables.conf") || fileExists("/etc/sysconfig/nftables.conf")
		return fs
	}
	// iptables 兜底（容器/老系统常见）。
	if out, err := runShort("iptables", "-S"); err == nil {
		fs.Framework, fs.Known, fs.Enabled = "iptables", true, true
		fs.RuleCount = strings.Count(out, "\n-A ")
		fs.DefaultInbound = iptablesPolicy(out, "INPUT")
		fs.DefaultOutbound = iptablesPolicy(out, "OUTPUT")
		fs.Persistent = fileExists("/etc/iptables/rules.v4") || fileExists("/etc/sysconfig/iptables")
		return fs
	}
	// 没权限读规则时，至少识别"启用了什么"，避免把未知说成关闭。
	switch {
	case fileExists("/etc/ufw/ufw.conf"):
		out, _ := runShort("ufw", "status")
		fs.Framework = "ufw"
		fs.Known = strings.Contains(out, "Status: active")
		fs.Enabled = fs.Known
		fs.Persistent = true
	case dirExists("/etc/firewalld"):
		fs.Framework = "firewalld"
		fs.Known = dirExists("/run/firewalld")
		fs.Enabled = fs.Known
		fs.Persistent = true
	default:
		fs.Framework = "none"
		fs.Known = false
		fs.Detail = "未找到可用的 nftables/iptables/ufw/firewalld，或当前用户无权读取规则"
	}
	return fs
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
func dirExists(p string) bool  { st, err := os.Stat(p); return err == nil && st.IsDir() }

func nftPolicy(out, hook string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "hook "+hook) {
			if strings.Contains(line, "policy drop") {
				return "deny"
			}
			if strings.Contains(line, "policy accept") {
				return "allow"
			}
		}
	}
	return "unknown"
}

func iptablesPolicy(out, chain string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "-P "+chain+" ") {
			v := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "-P "+chain+" ")))
			switch v {
			case "drop":
				return "deny"
			case "reject":
				return "reject"
			case "accept":
				return "allow"
			}
		}
	}
	return "unknown"
}

// linuxListeners 读 /proc/net/tcp{,6}，只取 LISTEN(0A)。
// 不依赖 ss/netstat，容器里也能跑；进程名留空（要遍历 fd，成本高且常无权限）。
func linuxListeners() []Listener {
	var ls []Listener
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		first := true
		for sc.Scan() {
			if first { // 表头
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 4 || fields[3] != "0A" {
				continue
			}
			addrHex, portHex, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			port64, err := strconv.ParseInt(portHex, 16, 32)
			if err != nil {
				continue
			}
			addr := decodeProcAddr(addrHex)
			ls = append(ls, Listener{
				Proto:  map[bool]string{true: "tcp6", false: "tcp"}[strings.HasSuffix(f, "tcp6")],
				Addr:   addr,
				Port:   int(port64),
				Public: !isLoopback(addr),
			})
		}
		fh.Close()
	}
	return ls
}

// decodeProcAddr：/proc/net/tcp 里 IPv4 是 8 位十六进制小端，IPv6 是 32 位按 4 字节一组小端。
func decodeProcAddr(s string) string {
	if len(s) == 8 {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 4 {
			return s
		}
		return strconv.Itoa(int(b[3])) + "." + strconv.Itoa(int(b[2])) + "." + strconv.Itoa(int(b[1])) + "." + strconv.Itoa(int(b[0]))
	}
	if len(s) == 32 {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 16 {
			return s
		}
		// /proc/net/tcp6 是 4 组 32 位小端；每组内部再按字节翻转，
		// 得到标准网络序的 16 字节，再按 16 位分组输出。
		var be [16]byte
		for i := 0; i < 16; i += 4 {
			be[i], be[i+1], be[i+2], be[i+3] = b[i+3], b[i+2], b[i+1], b[i]
		}
		var groups []string
		for i := 0; i < 16; i += 2 {
			groups = append(groups, strconv.FormatUint(uint64(uint16(be[i])<<8|uint16(be[i+1])), 16))
		}
		return strings.Join(groups, ":")
	}
	return s
}

func isLoopback(addr string) bool {
	if strings.HasPrefix(addr, "127.") {
		return true
	}
	if addr == "0:0:0:0:0:0:0:1" || addr == "::1" {
		return true
	}
	// IPv4-mapped ::ffff:127.x 也按回环处理
	return strings.HasPrefix(addr, "0:0:0:0:0:ffff:7f")
}
