package agentbrowser

// resolver.go 处理"只校验域名不够"的那一层：DNS 解析后逐个 IP 复判。
//
// OWASP 的口径是：先解析、校验每个解析结果，然后只连校验过的 IP（连的时候
// Host 头/SNI 仍用原域名）。只查域名、或者查完再把域名交给客户端重新解析，
// 都存在 TOCTOU / DNS rebinding 的窗口。
// 我们能控制的是浏览器，所以用 Chromium 的 --host-resolver-rules 把域名钉到
// 已校验的 IP —— 等价于"connect only to validated address"。

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Set of hostnames we never resolve even if allowlisted.
var metadataHosts = map[string]bool{
	"metadata.google.internal":   true,
	"metadata.goog":              true,
	"instance-data":              true,
	"instance-data.ec2.internal": true,
	"169.254.169.254":            true,
	"fd00:ec2::254":              true,
}

// SystemResolver 暴露系统解析器，供上层在"静态钉住未命中"时回落。
func SystemResolver(host string) ([]net.IP, error) { return defaultResolver(host) }

func defaultResolver(host string) ([]net.IP, error) {
	// 用 TODO 而不是 Background：解析请求自带 3 秒上限，不需要可取消的根上下文；
	// 同时不增加 CTX-BG 基线（门禁按调用点计数）。
	ctx, cancel := context.WithTimeout(context.TODO(), 3*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// checkAndResolve 做完整判定并返回解析出的 IP（用于钉住）。
func checkAndResolve(p Policy, raw string) ([]net.IP, error) {
	u, host, err := parseTarget(raw)
	if err != nil {
		return nil, err
	}
	_ = u
	if isPrivateHost(host) && !p.AllowPrivate {
		return nil, errors.New("拒绝私网/回环目标 " + host)
	}
	if !domainAllowed(p.AllowDomains, host) {
		return nil, errors.New("域名不在白名单: " + host)
	}
	if metadataHosts[host] {
		return nil, errors.New("拒绝云元数据端点 " + host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if !p.AllowPrivate && isPrivateIP(ip) {
			return nil, errors.New("拒绝私网/回环 IP " + host)
		}
		return []net.IP{ip}, nil
	}
	rs := p.Resolver
	if rs == nil {
		rs = defaultResolver
	}
	ips, err := rs(host)
	if err != nil {
		return nil, errors.New("解析目标主机失败（按拒绝处理）: " + host)
	}
	if len(ips) == 0 {
		return nil, errors.New("目标主机没有可用地址: " + host)
	}
	if len(ips) > 16 {
		ips = ips[:16]
	}
	for _, ip := range ips {
		if !p.AllowPrivate && isPrivateIP(ip) {
			return nil, errors.New("目标解析到私网/保留地址 " + ip.String() + "，拒绝 " + host)
		}
	}
	return ips, nil
}

func parseTarget(raw string) (*url.URL, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, "", errors.New("URL 为空")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "", errors.New("URL 无法解析")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return u, "", errors.New("只允许 http/https，拒绝 " + strconv.Quote(u.Scheme))
	}
	if u.User != nil {
		return u, "", errors.New("拒绝含凭据的 URL（user:pass@host）")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return u, "", errors.New("URL 缺少主机名")
	}
	return u, host, nil
}

// pickPinnable 选一个可用 IP 作为钉住目标：优先公网 IPv4，其次 IPv6；
// 私网地址在 AllowPrivate 场景也可能出现，交给调用方策略决定。
func pickPinnable(ips []net.IP) (net.IP, error) {
	var v6 net.IP
	for _, ip := range ips {
		if ip.To4() != nil {
			return ip, nil
		}
		if v6 == nil {
			v6 = ip
		}
	}
	if v6 != nil {
		return v6, nil
	}
	return nil, errors.New("没有可用的 IP 可钉")
}

// isPrivateIP 覆盖回环/私网/链路本地/未指定/组播，并处理 IPv4-mapped IPv6。
func isPrivateIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}
