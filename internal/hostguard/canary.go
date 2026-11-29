package hostguard

import (
	"fmt"
	"net"
	"time"
)

// CanaryResult 是"主动探测"的结论。它的价值在于：不读规则文本，直接拿连接结果。
type CanaryResult struct {
	Target      string `json:"target"`
	Expect      string `json:"expect"` // block / allow
	Connected   bool   `json:"connected"`
	Err         string `json:"err,omitempty"`
	LatencyMS   int64  `json:"latency_ms"`
	Pass        bool   `json:"pass"`
	Explanation string `json:"explanation"`
}

// Canary 主动连一个目标：
//   - expectBlock：连接失败/超时才算通过（证明"确实出不去"）；
//   - expectAllow：连接成功才算通过。
//
// 注意：这只能证明"当前进程、当前身份"的出站结果。要证明 agent 进程树被约束，
// 必须以 agent 的 UID/AppContainer 令牌运行本 canary，否则测的是你自己。
func Canary(target string, expectBlock bool, timeout time.Duration) CanaryResult {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	r := CanaryResult{Target: target, Expect: "allow"}
	if expectBlock {
		r.Expect = "block"
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp", target, timeout)
	r.LatencyMS = time.Since(start).Milliseconds()
	if err == nil {
		conn.Close()
		r.Connected = true
	} else {
		r.Err = err.Error()
	}
	if expectBlock {
		r.Pass = !r.Connected
		if r.Pass {
			r.Explanation = "连接未建立（拒绝/超时/不可路由）。注意：这只证明该目标当前不可达，不等于防火墙确实拦了它"
		} else {
			r.Explanation = "连接成功，出站未被阻断"
		}
	} else {
		r.Pass = r.Connected
		if r.Pass {
			r.Explanation = "连接成功，白名单路径可用"
		} else {
			r.Explanation = "连接失败，白名单可能漏了这条路径"
		}
	}
	return r
}

// Probes 是默认的证据组合：一个必须被拒的元数据地址，一个必须可用的本地回环。
func Probes(blockTarget, allowTarget string, timeout time.Duration) (blocked, allowed CanaryResult) {
	if blockTarget == "" {
		blockTarget = "169.254.169.254:80"
	}
	if allowTarget == "" {
		allowTarget = "127.0.0.1:18889"
	}
	return Canary(blockTarget, true, timeout), Canary(allowTarget, false, timeout)
}

func (r CanaryResult) String() string {
	status := "FAIL"
	if r.Pass {
		status = "PASS"
	}
	return fmt.Sprintf("%s canary %s expect=%s connected=%v latency=%dms err=%s",
		status, r.Target, r.Expect, r.Connected, r.LatencyMS, r.Err)
}
