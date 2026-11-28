package kernel

import (
	"net/url"
	"strings"
)

// SanitizeField 清洗写入审计日志的字段：抹掉换行/制表符，防止日志注入。
func SanitizeField(s string) string {
	s = strings.NewReplacer("\n", " ", "\r", " ", "\t", " ").Replace(s)
	return strings.TrimSpace(s)
}

// IsHTTPURL 判断字符串是否为带主机的 http/https 绝对地址。
func IsHTTPURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}
