package platform

// ===================== v4.6.3 统一 SSRF 防护（ssrfguard）=====================
//
// v5.5.76：从根包搬进 internal/platform。**AI 审计点改成入参**：适配器只报告
// “哪个目标被拒、为什么”，审计事件名与落地通道由根包决定（根包传 auditSSRFBlocked）。
// 这样 SSRF 判定逻辑可以在任何包里被复用，且"记哪条审计"不会被悄悄改掉。
//
// 审计结论（2026-10）：SSRF 红线此前只在 customTools 执行链落地（专用
// customToolClient + ssrfSafeDialContext）。fetchURLText / loadOpenAPIDoc /
// downloadModel / webSearch 等出站路径共用 httpClientShort（无 IP 校验、
// 默认跟随重定向），downloadClient 甚至无超时——同一风险面防护不一致。
//
// 本模块把「连接时实际 IP 校验」提炼为通用工厂，并让所有可被外部输入
// （模型工具参数 / API 请求体 / OpenAPI 文档 server URL）驱动的出站客户端
// 共用同一条防线：
//   1. DialContext 层校验解析后的真实 IP（拒绝回环/RFC1918/链路本地/云元数据/
//      组播/未指定；防 DNS 重绑定——域名解析结果与实际连接目标强制一致）；
//   2. CheckRedirect 逐跳重校验：重定向目标同样过协议白名单 + IP 校验，
//      不再依赖"完全禁用重定向"来堵 3xx 跳内网的口子；
//   3. 协议白名单仅 http/https（沿用 isHTTPURL 预检 + 拨号器网络过滤）；
//   4. 每次拒绝落审计 SSRF_BLOCKED（目标 host + 原因）。
//
// 例外通道 allowLocalTargets：本机推理运行时（ollama 11434 / lmstudio 1234 /
// llama-local modelPort）必须能访问回环地址，且其目标主机由内置常量与运维
// 配置决定、不接受模型/请求体注入——这些固定端点客户端显式开启例外；
// 任何以用户/模型可控 URL 为目标的客户端一律不开启（默认 false）。

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"time"
)

// ssrfSafeDialContext 返回带 SSRF 校验的拨号函数（连接时对实际解析 IP 校验，
// 防 DNS 重绑定）。allowLocalTargets=true 时放行回环/未指定地址——仅限目标
// 主机由内置常量/运维配置决定的固定端点池（本机推理运行时、云端 provider）；
// 用户/模型可控 URL 的出站必须传 false。
// allowPrivateTargets=true（隐含 allowLocalTargets）额外放行 RFC1918 私网——
// 仅供固定端点池使用：局域网 ollama/lmstudio 部署是官方支持场景
// （doctor.go / deploy 文档），该池目标主机不接受模型/请求体注入。
func SSRFSafeDialContext(allowLocalTargets, allowPrivateTargets bool, report func(detail string)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	base := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil, fmt.Errorf("SSRF 防护: 不支持的网络类型 %s", network)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("SSRF 防护: 非法地址 %s", addr)
		}
		// IP 字面量直接校验，免解析（也免疫 DNS 重绑定）
		var ips []net.IPAddr
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IPAddr{{IP: ip}}
		} else {
			resolved, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			ips = resolved
		}
		var chosen net.IP
		for _, ipa := range ips {
			ip := ipa.IP
			// v5.5.44：判定覆盖 IPv6 过渡形式——64:ff9b::/96（NAT64）、2002::/16（6to4）、
			// 2001::/32（Teredo）等前缀本身公网可路由，但会把内嵌 IPv4 原样交给转换网关，
			// 只看外层地址会放行"64:ff9b::7f00:1 打到 127.0.0.1"这类绕行。
			if why := SSRFBlockReason(ip, allowLocalTargets, allowPrivateTargets); why != "" {
				notifyBlocked(report, fmt.Sprintf("host=%s ip=%s 拒绝（%s）", host, ip, why))
				return nil, fmt.Errorf("SSRF 防护: 拒绝非公网地址 %s（%s）", host, why)
			}
			if chosen == nil {
				chosen = ip
			}
		}
		// 无可连地址且例外通道关闭 → 拒绝
		if chosen == nil && !allowLocalTargets && !allowPrivateTargets {
			return nil, fmt.Errorf("SSRF 防护: %s 无可解析公网地址", host)
		}
		dialHost := host
		if chosen != nil {
			dialHost = chosen.String() // 用已校验 IP 直连，解析结果与实际连接一致
		}
		return base.DialContext(ctx, network, net.JoinHostPort(dialHost, port))
	}
}

// ssrfBlockReason 判定单个解析结果为什么不能出站，"" 表示放行（v5.5.44）。
// 先按外层地址判，再解 IPv6 过渡形式里内嵌的 IPv4 复判一次：
// 过渡前缀本身是"全球可路由"，内核/转换网关会把包原样送到内嵌的 IPv4，
// 攻击者用 64:ff9b::7f00:1 就能打到 127.0.0.1、用 2002:a9fe:a9fe:: 打到云元数据。
// SSRFBlockReason 返回拒绝原因（空串表示放行）。导出是为了让根包的回归测试
// 继续用同一个判定口径断言"哪些地址必须被拒"。
func SSRFBlockReason(ip net.IP, allowLocal, allowPrivate bool) string {
	if why := ssrfDirectBlockReason(ip, allowLocal, allowPrivate); why != "" {
		return why
	}
	emb, form := ssrfEmbeddedIPv4(ip)
	if emb == nil {
		return ""
	}
	if why := ssrfDirectBlockReason(emb, allowLocal, allowPrivate); why != "" {
		return fmt.Sprintf("%s 嵌入 %s（%s）", form, emb, why)
	}
	return ""
}

// ssrfDirectBlockReason 只看地址本身的类别（回环/私网/链路本地/组播/未指定），
// 例外通道的放行规则也在这里，避免两处判据漂移。
func ssrfDirectBlockReason(ip net.IP, allowLocal, allowPrivate bool) string {
	blocked := ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified()
	if !blocked {
		return ""
	}
	if allowLocal && (ip.IsLoopback() || ip.IsUnspecified()) {
		return ""
	}
	if allowPrivate && ip.IsPrivate() {
		return ""
	}
	return "非公网地址 " + ip.String()
}

// ssrfEmbeddedIPv4 解出 IPv6 过渡形式实际会到达的 IPv4，返回 (ipv4, 形式名)。
// 覆盖：NAT64 知名前缀 64:ff9b::/96（RFC 6052）、本地前缀 64:ff9b:1::/48
// （RFC 8215）、6to4 2002::/16（RFC 3056）、Teredo 2001::/32（RFC 4380，
// 内嵌客户端地址需异或 0xffffffff）、IPv4 兼容 ::a.b.c.d（已废弃但内核仍认）、
// ISATAP（RFC 5214，接口标识以 :5efe: 结尾）。非过渡形式返回 nil。
// ::ffff:a.b.c.d 走 To4 分支，不在这里重复处理。
func ssrfEmbeddedIPv4(ip net.IP) (net.IP, string) {
	if ip.To4() != nil {
		return nil, ""
	}
	v6 := ip.To16()
	if v6 == nil {
		return nil, ""
	}
	isZero := func(b []byte) bool {
		for _, x := range b {
			if x != 0 {
				return false
			}
		}
		return true
	}
	switch {
	case v6[0] == 0x00 && v6[1] == 0x64 && v6[2] == 0xff && v6[3] == 0x9b && isZero(v6[4:12]):
		return net.IPv4(v6[12], v6[13], v6[14], v6[15]), "NAT64"
	case v6[0] == 0x00 && v6[1] == 0x64 && v6[2] == 0xff && v6[3] == 0x9b && v6[4] == 0x00 && v6[5] == 0x01:
		return net.IPv4(v6[12], v6[13], v6[14], v6[15]), "NAT64 本地前缀"
	case v6[0] == 0x20 && v6[1] == 0x02:
		return net.IPv4(v6[2], v6[3], v6[4], v6[5]), "6to4"
	case v6[0] == 0x20 && v6[1] == 0x01 && v6[2] == 0x00 && v6[3] == 0x00:
		x := binary.BigEndian.Uint32(v6[12:16]) ^ 0xffffffff
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, x)
		return net.IPv4(b[0], b[1], b[2], b[3]), "Teredo"
	case isZero(v6[:12]):
		return net.IPv4(v6[12], v6[13], v6[14], v6[15]), "IPv4 兼容"
	case v6[10] == 0x5e && v6[11] == 0xfe:
		return net.IPv4(v6[12], v6[13], v6[14], v6[15]), "ISATAP"
	}
	return nil, ""
}

// ssrfSafeTransportStrict 构造严格模式 Transport：任何私网/回环/链路本地/
// 云元数据地址一律拒绝（用于用户/模型可控 URL 的出站池）。
func ssrfSafeTransportStrict(report func(detail string)) *http.Transport {
	return &http.Transport{
		DialContext:           SSRFSafeDialContext(false, false, report),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
}

// ssrfGuardedClient 构造 SSRF 加固客户端（严格模式：任何私网/回环/链路本地
// /云元数据地址一律拒绝）：
//   - 禁用自动重定向（ErrUseLastResponse）；调用方如需跟随，必须经
//     ssrfRedirectURL 对下一跳做协议白名单 + 主机校验后再手工发起；
//   - Transport 走 ssrfSafeDialContext(false,false)（连接时实际 IP 校验）。
func SSRFGuardedClient(timeout time.Duration, report func(detail string)) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: ssrfSafeTransportStrict(report),
	}
}

// ssrfRedirectURL 校验 3xx 重定向目标：协议白名单 + 禁止裸 IP/凭据注入 +
// 主机名不得指向私网字面量。通过返回清洗后的绝对 URL；调用方可在有限次数
// （建议 ≤3）内用同一 ssrfGuardedClient 手工跟随。
func SSRFRedirectURL(resp *http.Response, report func(detail string)) (string, bool) {
	if resp == nil {
		return "", false
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", false
	}
	ru, err := resp.Request.URL.Parse(loc)
	if err != nil {
		return "", false
	}
	if ru.Scheme != "http" && ru.Scheme != "https" {
		return "", false
	}
	if ru.User != nil || ru.Host == "" {
		return "", false
	}
	if h := ru.Hostname(); net.ParseIP(h) != nil {
		// 重定向到 IP 字面量：交由 Transport 的 IP 校验兜底，但私网/过渡形式字面量直接出局
		if ip := net.ParseIP(h); ip != nil {
			if why := SSRFBlockReason(ip, false, false); why != "" {
				notifyBlocked(report, fmt.Sprintf("redirect host=%s 拒绝（%s）", h, why))
				return "", false
			}
		}
	}
	return ru.String(), true
}

// notifyBlocked 把一次拒绝交给调用方注入的报告函数；未注入时静默（判定仍然生效）。
func notifyBlocked(report func(detail string), detail string) {
	if report != nil {
		report(detail)
	}
}
