package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func sidecarSupervise(m *sidecarModule) {
	defer close(m.supDone)
	for {
		if m.supCtx.Err() != nil {
			return
		}
		if err := sidecarBringUp(m); err != nil {
			m.setState("starting", err.Error())
			m.Fails++
			if !sidecarFailGate(m, "bring-up 失败: "+err.Error()) {
				return
			}
			if !sidecarBackoffSleep(m) {
				return
			}
			continue
		}
		// 拉起成功：进入监管循环（阻塞至崩溃 / 停机 / 停用）
		crashed := sidecarMonitor(m)
		if m.State == "disabled" || m.supCtx.Err() != nil {
			return
		}
		if crashed {
			m.Restarts++
			auditLog("SIDECAR_MODULE_CRASHED", "sidecarHub", fmt.Sprintf(
				"模块 %s 进程异常退出（第 %d 次重启，退避 %s）：%s",
				m.ID, m.Restarts, m.Backoff, m.LastErr))
			m.Fails++
			if !sidecarFailGate(m, "崩溃") {
				return
			}
			if !sidecarBackoffSleep(m) {
				return
			}
		}
	}
}

// sidecarFailGate 连续失败达阈值 → 停用 + 审计 + 告警标记；返回 false 表示 supervisor 退出
func sidecarFailGate(m *sidecarModule, what string) bool {
	if m.Fails < sidecarMaxFails {
		return true
	}
	m.setState("disabled", fmt.Sprintf("连续 %d 次失败（%s）已停用；修复后 POST /api/admin/sidecar/reload 重新纳管", m.Fails, what))
	sidecarTeardown(m)
	auditLog("SIDECAR_MODULE_DISABLED", "sidecarHub", fmt.Sprintf(
		"模块 %s 连续 %d 次失败（%s），已停用并告警（UI 状态面板可见）", m.ID, m.Fails, what))
	return false
}

// sidecarBackoffSleep 1s→2s→4s…上限 60s；ctx 取消立即返回 false
func sidecarBackoffSleep(m *sidecarModule) bool {
	if m.Backoff == 0 {
		m.Backoff = time.Second
	} else {
		m.Backoff *= 2
		if m.Backoff > sidecarMaxBackoff {
			m.Backoff = sidecarMaxBackoff
		}
	}
	t := time.NewTimer(m.Backoff)
	defer t.Stop()
	select {
	case <-m.supCtx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (m *sidecarModule) setState(s, lastErr string) {
	hubMu.Lock()
	m.State = s
	if lastErr != "" {
		m.LastErr = lastErr
	}
	hubMu.Unlock()
}

// sidecarBringUp 准备传输端点 → 低权限拉起 → 等 /health 就绪 → /init → /start
func sidecarBringUp(m *sidecarModule) error {
	// 1) 传输端点
	if err := sidecarPrepareAddr(m); err != nil {
		return err
	}
	// 2) 拉起（argv 数组式，禁 shell）
	argv0 := m.Command[0]
	path := argv0
	if !strings.ContainsRune(filepath.ToSlash(argv0), '/') && !strings.ContainsRune(argv0, '\\') {
		var err error
		if path, err = exec.LookPath(argv0); err != nil {
			return fmt.Errorf("命令不可用 %s: %v", argv0, err)
		}
	}
	cmd := exec.Command(path, m.Command[1:]...)
	cmd.Env = sidecarEnv(m)
	if err := sidecarPrepareOS(cmd, m); err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("进程启动失败: %v", err)
	}
	kill := sidecarAttachOS(cmd, m)
	m.cmd = cmd
	m.exitCh = make(chan error, 1)
	m.killFn = kill
	m.stopped = false
	go func() { m.exitCh <- cmd.Wait() }()
	hc := sidecarHTTPClient(m)
	hubMu.Lock()
	m.httpc = hc
	m.proxy = sidecarNewProxy(m)
	hubMu.Unlock()
	m.setState("starting", "")
	// 3) 等待 /health 就绪
	deadline := time.Now().Add(sidecarBringUpWait)
	for {
		code, _, err := sidecarCall(m, http.MethodGet, "/health", nil, 3*time.Second)
		if err == nil && code == http.StatusOK {
			break
		}
		select {
		case werr := <-m.exitCh:
			m.exitDrained()
			return fmt.Errorf("进程在就绪前退出: %v", werr)
		default:
		}
		if time.Now().After(deadline) {
			sidecarTeardown(m)
			return fmt.Errorf("%s 内 /health 未就绪", sidecarBringUpWait)
		}
		select {
		case werr := <-m.exitCh:
			m.exitDrained()
			return fmt.Errorf("进程在就绪前退出: %v", werr)
		case <-m.supCtx.Done():
			sidecarTeardown(m)
			return fmt.Errorf("supervisor 取消")
		case <-time.After(500 * time.Millisecond):
		}
	}
	// 4) /init 下发配置（config 为空则下发 null，协议上属合法值）
	initBody, _ := json.Marshal(map[string]interface{}{"config": json.RawMessage(orJSONNull(m.Config))})
	if code, body, err := sidecarCall(m, http.MethodPost, "/init", initBody, 5*time.Second); err != nil || code != http.StatusOK {
		sidecarTeardown(m)
		return fmt.Errorf("/init 失败 code=%d err=%v body=%s", code, err, truncStr(body, 200))
	}
	// 5) /start
	if code, body, err := sidecarCall(m, http.MethodPost, "/start", []byte("{}"), 5*time.Second); err != nil || code != http.StatusOK {
		sidecarTeardown(m)
		return fmt.Errorf("/start 失败 code=%d err=%v body=%s", code, err, truncStr(body, 200))
	}
	now := time.Now()
	hubMu.Lock()
	m.State = "running"
	m.StartedAt = now
	m.LastHealthy = now
	m.Fails = 0
	m.Backoff = 0
	hubMu.Unlock()
	auditLog("SIDECAR_MODULE_STARTED", "sidecarHub", fmt.Sprintf(
		"模块 %s 就绪 addr=%s（传输 %s）", m.ID, m.Addr, sidecarTransportName(m)))
	return nil
}

// sidecarMonitor 监管循环：30 秒健康检查 + 崩溃侦测；返回 true=进程崩溃退出
func sidecarMonitor(m *sidecarModule) bool {
	t := time.NewTicker(sidecarHealthEvery)
	defer t.Stop()
	for {
		select {
		case <-m.supCtx.Done():
			sidecarGracefulStop(m)
			return false
		case werr := <-m.exitCh:
			m.exitDrained()
			hubMu.Lock()
			m.LastErr = fmt.Sprintf("exit: %v", werr)
			hubMu.Unlock()
			return true
		case <-t.C:
			code, _, err := sidecarCall(m, http.MethodGet, "/health", nil, 5*time.Second)
			hubMu.Lock()
			if err == nil && code == http.StatusOK {
				m.Fails = 0
				m.LastHealthy = time.Now()
				m.LastErr = ""
			} else {
				m.Fails++
				m.LastErr = fmt.Sprintf("健康检查失败（第 %d/%d 连续）: code=%d err=%v", m.Fails, sidecarMaxFails, code, err)
				// 进程已死但 Wait 未被消费：视同崩溃
				select {
				case werr := <-m.exitCh:
					m.exitDrained()
					m.LastErr = fmt.Sprintf("exit: %v", werr)
					hubMu.Unlock()
					return true
				default:
				}
			}
			disabled := m.Fails >= sidecarMaxFails
			hubMu.Unlock()
			if disabled {
				m.setState("disabled", "连续健康检查失败达到停用阈值")
				sidecarTeardown(m)
				auditLog("SIDECAR_MODULE_DISABLED", "sidecarHub", fmt.Sprintf(
					"模块 %s 连续 %d 次健康检查失败，已停用并告警（UI 状态面板可见）", m.ID, sidecarMaxFails))
				return false
			}
		}
	}
}

func (m *sidecarModule) exitDrained() { m.exitCh = nil }

func truncStr(b []byte, n int) string {
	s := string(b)
	if len(s) > n {
		s = s[:n] + "…"
	}
	return s
}

func orJSONNull(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage("null")
	}
	return raw
}

// sidecarGracefulStop POST /stop → 等退出（上限 3s）→ 强杀进程树
func sidecarGracefulStop(m *sidecarModule) {
	if m.stopped {
		return
	}
	m.stopped = true
	if code, _, err := sidecarCall(m, http.MethodPost, "/stop", []byte("{}"), sidecarStopGrace); err == nil && code == http.StatusOK {
		// 给进程一点自然退出时间
		deadline := time.Now().Add(sidecarStopGrace)
		for m.exitCh != nil {
			select {
			case <-m.exitCh:
				m.exitDrained()
				goto done
			case <-time.After(200 * time.Millisecond):
				if time.Now().After(deadline) {
					goto done
				}
			}
		}
	}
done:
	sidecarTeardown(m)
	auditLog("SIDECAR_MODULE_STOPPED", "sidecarHub", "模块 "+m.ID+" 已停止")
}

// sidecarTeardown 强杀进程树 + 清理 socket；幂等
func sidecarTeardown(m *sidecarModule) {
	if m.killFn != nil {
		m.killFn()
		m.killFn = nil
	}
	if m.exitCh != nil {
		select {
		case <-m.exitCh:
		default:
		}
		m.exitCh = nil
	}
	if m.SockPath != "" {
		os.Remove(m.SockPath)
	}
}
