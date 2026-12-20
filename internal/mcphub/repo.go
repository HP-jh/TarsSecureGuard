package mcphub

// repo.go —— 目标仓库地址清洗与协议校验（v5.8.2 从根包 mcp_discover_probe.go 抽离）。

import (
	"errors"
	"net/url"
	"strings"
)

// SanitizeRepoSource 去掉 URL 里的 userinfo（避免把令牌写进扫描记录/审计）。
func SanitizeRepoSource(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err == nil && u.User != nil {
		u.User = nil
		return u.String()
	}
	return strings.TrimSpace(raw)
}

// ValidateGitURL 只接受 http(s)/ssh/git 远程地址；本机目录路径由调用方先判断。
func ValidateGitURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("仓库地址为空")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return errors.New("只支持 http(s)/ssh/git 仓库地址或本机目录路径")
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "http", "ssh", "git":
	default:
		return errors.New("不支持的仓库协议: " + u.Scheme)
	}
	if u.Host == "" {
		return errors.New("仓库地址缺少主机名")
	}
	if strings.ContainsAny(raw, "\n\r\x00") {
		return errors.New("仓库地址含非法字符")
	}
	return nil
}
