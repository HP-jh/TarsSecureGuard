package platform

import (
	"net"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// parseISOish 尽力解析时间；失败返回零值（调用方可判空）。
func parseISOish(s string) time.Time {
	layouts := []string{time.RFC3339, "2006-01-02T15:04:05-0700", "2006-01-02T15:04:05"}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// parseSSOrNetstat 兼容 ss -tulnp 与 netstat -tulnp 两种输出，提取监听端口。
func parseSSOrNetstat(out string) []PortInfo {
	var res []PortInfo
	seen := map[string]bool{}
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 4 {
			continue
		}
		proto := f[0]
		if strings.HasPrefix(proto, "tcp") {
			proto = "tcp"
		} else if strings.HasPrefix(proto, "udp") {
			proto = "udp"
		} else {
			continue
		}
		// 找形如 host:port 的字段（ss 是第 4 列，netstat 是第 4 列）
		var ap string
		for _, x := range f[1:] {
			if strings.Contains(x, ":") && !strings.Contains(x, "users:") {
				ap = x
				break
			}
		}
		if ap == "" {
			continue
		}
		addr, portStr, ok := splitAddrPort(ap)
		if !ok {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port == 0 {
			continue
		}
		key := proto + "|" + addr + "|" + portStr
		if seen[key] {
			continue
		}
		seen[key] = true
		pi := PortInfo{Proto: proto, Addr: addr, Port: port}
		pi.PID, pi.Process = findPidName(ln)
		res = append(res, pi)
		if len(res) >= 300 {
			break
		}
	}
	return res
}

// splitAddrPort 处理 [::1]:80、0.0.0.0:18889、*:18889 三种形态。
func splitAddrPort(s string) (string, string, bool) {
	i := strings.LastIndex(s, ":")
	if i < 0 || i == len(s)-1 {
		return "", "", false
	}
	addr := s[:i]
	port := s[i+1:]
	if port == "*" {
		return "", "", false
	}
	addr = strings.Trim(addr, "[]")
	if addr == "" {
		addr = "0.0.0.0"
	}
	return addr, port, true
}

// findPidName 从 users:(("name",pid=123,fd=7)) 或 1234/name 提取。
func findPidName(line string) (int, string) {
	if i := strings.Index(line, "pid="); i >= 0 {
		rest := line[i+4:]
		num := ""
		for _, c := range rest {
			if c >= '0' && c <= '9' {
				num += string(c)
			} else {
				break
			}
		}
		if pid, err := strconv.Atoi(num); err == nil {
			name := ""
			if q := strings.Index(line, "(("); q >= 0 {
				if q2 := strings.Index(line[q+2:], "\""); q2 >= 0 {
					s := line[q+2+q2+1:]
					if q3 := strings.Index(s, "\""); q3 > 0 {
						name = s[:q3]
					}
				}
			}
			return pid, name
		}
	}
	// netstat 形态：末尾 1234/tars
	f := strings.Fields(line)
	if len(f) > 0 {
		last := f[len(f)-1]
		if i := strings.Index(last, "/"); i > 0 {
			if pid, err := strconv.Atoi(last[:i]); err == nil {
				return pid, last[i+1:]
			}
		}
	}
	return 0, ""
}

// archName 返回编译目标架构（避免运行时调 uname，跨平台一致）。
func archName() string { return runtime.GOARCH }

// nowSec 返回当前 Unix 秒。
func nowSec() int64 { return time.Now().Unix() }

func policyOf(ruleset, hook string) string {
	for _, ln := range strings.Split(ruleset, "\n") {
		if strings.Contains(ln, hook) {
			if strings.Contains(ln, "policy drop") {
				return "deny"
			}
			if strings.Contains(ln, "policy accept") {
				return "allow"
			}
		}
	}
	return "unknown"
}

func iptPolicy(out, chain string) string {
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) >= 4 && f[0] == "-P" && f[1] == chain {
			if f[2] == "DROP" || f[2] == "REJECT" {
				return "deny"
			}
			return "allow"
		}
	}
	return "unknown"
}

// ===== 纯解析函数：不依赖平台，集中在此以便所有目标平台共用与单测覆盖 =====

// singleJSON 把 PowerShell 对单对象可能产出的换行包裹成一行。
func singleJSON(s string) string { return strings.ReplaceAll(strings.TrimSpace(s), "\r\n", "") }

// parseTasklistCSV 解析 "name","pid",... 的 CSV。引号内可能含逗号。
func parseTasklistCSV(out string, limit int) []ProcInfo {
	var res []ProcInfo
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "\"") {
			continue
		}
		cells := splitCSVLine(ln)
		if len(cells) < 2 {
			continue
		}
		pid, err := strconv.Atoi(cells[1])
		if err != nil {
			continue
		}
		pi := ProcInfo{PID: pid, Name: cells[0]}
		if len(cells) > 6 {
			pi.User = cells[6]
		}
		res = append(res, pi)
		if len(res) >= limit {
			break
		}
	}
	return res
}

// splitCSVLine 按引号语义拆分一行 CSV，返回去引号后的字段。
func splitCSVLine(ln string) []string {
	var out []string
	var cur strings.Builder
	inQ := false
	for i := 0; i < len(ln); i++ {
		c := ln[i]
		switch {
		case c == '"':
			if inQ && i+1 < len(ln) && ln[i+1] == '"' {
				cur.WriteByte('"')
				i++
			} else {
				inQ = !inQ
			}
		case c == ',' && !inQ:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	out = append(out, cur.String())
	return out
}

// parseWevtutilText 解析 wevtutil /f:text 的块状输出。
func parseWevtutilText(out string, max int) []EventRecord {
	var res []EventRecord
	rec := EventRecord{Source: "wineventlog", Level: "info"}
	flush := func() {
		if rec.ID != "" || rec.Message != "" {
			res = append(res, rec)
		}
		rec = EventRecord{Source: "wineventlog", Level: "info"}
	}
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			flush()
			continue
		}
		switch {
		case strings.HasPrefix(ln, "Event["):
			flush()
		case strings.HasPrefix(ln, "Date:"):
			rec.Time = parseISOish(strings.TrimSpace(strings.TrimPrefix(ln, "Date:")))
		case strings.HasPrefix(ln, "Event ID:"):
			rec.ID = strings.TrimSpace(strings.TrimPrefix(ln, "Event ID:"))
		case strings.HasPrefix(ln, "Level:"):
			rec.Level = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(ln, "Level:")))
		case strings.HasPrefix(ln, "Description:"):
			rec.Message = strings.TrimSpace(strings.TrimPrefix(ln, "Description:"))
		}
		if len(res) >= max {
			return res
		}
	}
	flush()
	if len(res) > max {
		res = res[:max]
	}
	return res
}

// parseGetprop 解析 getprop 的 [key]: [value] 输出。
func parseGetprop(out string) map[string]string {
	m := map[string]string{}
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "[") {
			continue
		}
		i := strings.Index(ln, "]: [")
		if i < 0 {
			continue
		}
		k := ln[1:i]
		v := strings.TrimSuffix(ln[i+4:], "]")
		m[k] = v
	}
	return m
}

// parseProcNet 解析 /proc/net/tcp 系列：local_address 为小端十六进制 IP:PORT，st=0A 表示 LISTEN。
func parseProcNet(out, proto string) []PortInfo {
	var res []PortInfo
	base := proto
	if strings.HasSuffix(proto, "6") {
		base = proto[:len(proto)-1]
	}
	for i, ln := range strings.Split(out, "\n") {
		if i == 0 {
			continue // 表头
		}
		f := strings.Fields(strings.TrimSpace(ln))
		if len(f) < 4 {
			continue
		}
		if base == "tcp" && f[3] != "0A" {
			continue
		}
		addr, portStr, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		port64, err := strconv.ParseInt(portStr, 16, 32)
		if err != nil || port64 == 0 {
			continue
		}
		ip := hexIP(addr)
		res = append(res, PortInfo{Proto: base, Addr: ip, Port: int(port64)})
		if len(res) >= 300 {
			break
		}
	}
	return res
}

// hexIP 把 /proc/net 的小端十六进制地址转成点分十进制；
// IPv6（32 位十六进制）走 hexIP6（A2 优化项）。
func hexIP(h string) string {
	if len(h) == 8 {
		v, err := strconv.ParseUint(h, 16, 32)
		if err != nil {
			return h
		}
		return strconv.Itoa(int(v&0xFF)) + "." +
			strconv.Itoa(int((v>>8)&0xFF)) + "." +
			strconv.Itoa(int((v>>16)&0xFF)) + "." +
			strconv.Itoa(int((v>>24)&0xFF))
	}
	return hexIP6(h)
}

// hexIP6 把 /proc/net/tcp6 的 32 位十六进制地址还原成标准 IPv6 写法。
// 编码规则：地址由四个 32 位字组成，每个字按小端存储（::1 的末字存作
// "01000000"，::ffff:127.0.0.1 的末字存作 "0100007F"）。还原时以 8 个
// hex 字符为一组读出字节序，组内整字翻转后按大端落盘，末尾交给
// net.IP.String 规范化（v4 映射地址会印成点分十进制，属正常归一）。
func hexIP6(h string) string {
	if len(h) != 32 {
		return h // 长度不对就原样返回，避免错误换算
	}
	b := make([]byte, 16)
	for g := 0; g < 4; g++ {
		w, err := strconv.ParseUint(h[g*8:(g+1)*8], 16, 64)
		if err != nil {
			return h
		}
		// w 是按大端读出的"字节转储值"；真实字值按小端解释：
		// 字节序 [w24,w16,w8,w0] → 值 = w24<<24 | w16<<16 | w8<<8 | w0
		le := uint32(w&0xFF)<<24 | uint32((w>>8)&0xFF)<<16 | uint32((w>>16)&0xFF)<<8 | uint32((w>>24)&0xFF)
		b[g*4+0] = byte(le >> 24)
		b[g*4+1] = byte(le >> 16)
		b[g*4+2] = byte(le >> 8)
		b[g*4+3] = byte(le)
	}
	return net.IP(b).String()
}
