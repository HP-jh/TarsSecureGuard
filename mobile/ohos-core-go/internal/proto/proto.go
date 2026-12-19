package proto

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

const Version = "5.6.1"

const DiscoveryMagic = "TSG-DISCOVER/1"
const DiscoveryPort = 18891

type GatewayConfig struct {
	BaseURL     string   `json:"baseUrl"`
	Token       string   `json:"token"`
	Name        string   `json:"name"`
	Skills      []string `json:"skills"`
	IntervalSec int      `json:"intervalSec"`
}

type TaskSummary struct {
	ID      string `json:"id"`
	Skill   string `json:"skill"`
	From    string `json:"from"`
	To      string `json:"to"`
	Status  string `json:"status"`
	Intent  string `json:"intent"`
	Payload string `json:"payload"`
}

type HeartbeatResult struct {
	OK         bool   `json:"ok"`
	Client     string `json:"client"`
	ServerTime any    `json:"serverTime"`
	Pending    int    `json:"pending"`
	Running    int    `json:"running"`
}

type InboxResult struct {
	OK    bool          `json:"ok"`
	Agent string        `json:"agent"`
	Tasks []TaskSummary `json:"tasks"`
}

type ClaimResult struct {
	OK   bool         `json:"ok"`
	Task *TaskSummary `json:"task"`
}

type RuntimeState struct {
	Connected       bool          `json:"connected"`
	Running         bool          `json:"running"`
	Status          string        `json:"status"`
	Agent           string        `json:"agent"`
	Pending         int           `json:"pending"`
	LastHeartbeatMs int64         `json:"lastHeartbeatMs"`
	Tasks           []TaskSummary `json:"tasks"`
	Logs            []string      `json:"logs"`
}

type BeaconCard struct {
	NodeID   string `json:"nodeId"`
	AgentID  string `json:"agentId"`
	Endpoint string `json:"endpoint"`
	Level    string `json:"level"`
}

type DiscoveryPacket struct {
	Magic string      `json:"magic"`
	Card  *BeaconCard `json:"card"`
}

type BeaconInfo struct {
	NodeID   string `json:"nodeId"`
	AgentID  string `json:"agentId"`
	Endpoint string `json:"endpoint"`
	Level    string `json:"level"`
	Address  string `json:"address"`
}

const (
	StatusCompleted = "completed"
	StatusFailed    = "failed"
)

type PendingResult struct {
	TaskID string `json:"taskId"`
	Status string `json:"status"`
	Result string `json:"result"`
	Error  string `json:"error"`
}

// NormalizeResultStatus maps legacy aliases and validates the status accepted by
// the gateway (/api/collab/client/result only accepts completed or failed).
func NormalizeResultStatus(status string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case StatusCompleted, "succeeded", "success", "ok":
		return StatusCompleted, nil
	case StatusFailed, "error", "failure":
		return StatusFailed, nil
	default:
		return "", errors.New("回执状态只能是 completed 或 failed，收到：" + status)
	}
}

type HTTPError struct {
	Code    int
	Message string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.Code, e.Message)
}

func DescribeError(err error) string {
	if err == nil {
		return ""
	}
	if he, ok := err.(*HTTPError); ok {
		switch he.Code {
		case 401:
			return "令牌无效或已吊销（401）：请在网关重新生成 tsgcol_ 客户端令牌"
		case 404:
			return "网关未启用协作面或接口不存在（404）：请在网关开启协作面"
		default:
			return fmt.Sprintf("网关返回 HTTP %d：%s", he.Code, he.Message)
		}
	}
	return "无法连接网关：" + err.Error()
}

func MaskToken(token string) string {
	if len(token) <= 8 {
		return "••••"
	}
	return token[:6] + "…" + token[len(token)-4:]
}

func ExecutableSkill(skill string, enabled []string) bool {
	if !strings.HasPrefix(skill, "harmony.") {
		return false
	}
	if skill != "harmony.echo" {
		return false
	}
	for _, item := range enabled {
		if item == skill {
			return true
		}
	}
	return false
}

func IsLocalOrPrivate(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "::1" || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".lan") {
		return true
	}
	if strings.HasPrefix(h, "fe80") || strings.HasPrefix(h, "fc") || strings.HasPrefix(h, "fd") {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

// NormalizeGatewayURL validates and normalizes the gateway base URL.
// Plain HTTP is accepted only for loopback or LAN addresses.
func NormalizeGatewayURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("网关地址不能为空")
	}
	scheme := ""
	switch {
	case strings.HasPrefix(s, "http://"):
		scheme = "http"
		s = strings.TrimPrefix(s, "http://")
	case strings.HasPrefix(s, "https://"):
		scheme = "https"
		s = strings.TrimPrefix(s, "https://")
	default:
		return "", errors.New("仅支持 http:// 或 https:// 地址")
	}
	if strings.Contains(s, "@") {
		return "", errors.New("地址不能包含用户名或密码")
	}
	if strings.ContainsAny(s, "?#") {
		return "", errors.New("地址不能带查询参数或锚点")
	}
	s = strings.TrimRight(s, "/")
	if s == "" {
		return "", errors.New("缺少主机名")
	}
	if strings.Contains(s, "/") {
		return "", errors.New("不支持子路径，请填 scheme://host:port")
	}
	host := s
	port := ""
	ipv6 := false
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end < 0 {
			return "", errors.New("IPv6 地址缺少右括号")
		}
		host = s[1:end]
		ipv6 = true
		rest := s[end+1:]
		if strings.HasPrefix(rest, ":") {
			port = rest[1:]
		} else if rest != "" {
			return "", errors.New("IPv6 地址格式不合法")
		}
	} else if idx := strings.LastIndex(s, ":"); idx >= 0 {
		host = s[:idx]
		port = s[idx+1:]
	}
	if host == "" || strings.ContainsAny(host, " /") || (!ipv6 && strings.Contains(host, ":")) {
		return "", errors.New("主机名不合法（IPv6 请加方括号）")
	}
	if port != "" {
		if len(port) > 5 || strings.HasPrefix(port, "0") {
			return "", errors.New("端口号不合法")
		}
		p := 0
		for _, c := range port {
			if c < '0' || c > '9' {
				return "", errors.New("端口号不合法")
			}
			p = p*10 + int(c-'0')
		}
		if p < 1 || p > 65535 {
			return "", errors.New("端口号不合法")
		}
	}
	if scheme == "http" && !IsLocalOrPrivate(host) {
		return "", errors.New("明文 HTTP 仅允许本机或局域网地址；公网请用 HTTPS")
	}
	outHost := host
	if ipv6 {
		outHost = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + outHost + ":" + port, nil
	}
	return scheme + "://" + outHost, nil
}

func AppendLog(prev []string, line string) []string {
	out := make([]string, 0, 24)
	out = append(out, time.Now().Format("15:04:05")+" "+line)
	for _, item := range prev {
		if len(out) >= 24 {
			break
		}
		out = append(out, item)
	}
	return out
}
