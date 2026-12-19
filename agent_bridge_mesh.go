package main

// agent_bridge_mesh.go —— v5.6.2 把智能体桥接接入多设备组网派工单。
//
// 协议兼容：不修改 mesh.Task 结构（旧节点会重算 canonical 签名），而是把桥接
// 指令编码在既有 Detail 的首行标记里：
//
//   [agentbridge runtime=codex mode=readonly timeout=120]
//   真正的任务内容……
//
// 接单端只在“已信任来源 + 老板/管理员派工”的既有校验通过后才触发；执行始终
// 走只读沙箱（禁止远端借派工单在接单设备上写文件），完成后用既有签名回执回传。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/agentbridge"
)

const agentBridgeMarkerPrefix = "[agentbridge"

var errAgentBridgeDetailInvalid = errors.New("桥接派工说明无效")

// buildAgentBridgeDetail 生成带标记的派工单详情，并做字数上限预检。
func buildAgentBridgeDetail(runtimeID, mode string, timeout int, prompt string) (string, error) {
	runtimeID = strings.TrimSpace(runtimeID)
	if runtimeID == "" {
		return "", errors.New("runtime 不能为空")
	}
	spec, ok := agentbridge.SpecByID(runtimeID)
	if !ok {
		return "", fmt.Errorf("%w: %s", agentbridge.ErrUnknownRuntime, runtimeID)
	}
	if !spec.Runnable {
		return "", fmt.Errorf("%w: %s 是配置级接入，不支持组网执行", agentbridge.ErrNotRunnable, runtimeID)
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "readonly"
	}
	if mode != "readonly" {
		return "", errors.New("组网派工只允许只读模式（写模式请在网关本机由管理员发起）")
	}
	if timeout < 0 {
		timeout = 0
	}
	if timeout > 300 {
		timeout = 300
	}
	prompt = strings.TrimSpace(prompt)
	if prompt == "" {
		return "", errors.New("派工内容不能为空")
	}
	marker := "[agentbridge runtime=" + runtimeID + " mode=readonly"
	if timeout > 0 {
		marker += " timeout=" + strconv.Itoa(timeout)
	}
	marker += "]"
	detail := marker + "\n" + prompt
	if len([]rune(detail)) > taskDetailMaxRunes {
		return "", fmt.Errorf("%w: 带桥接标记的工单说明最多 %d 个字符", errAgentBridgeDetailInvalid, taskDetailMaxRunes)
	}
	return detail, nil
}

// parseAgentBridgeMarker 解析 Detail 首行标记，返回请求与剩余 prompt。
func parseAgentBridgeMarker(detail string) (agentbridge.RunRequest, string, bool, error) {
	trimmed := strings.TrimSpace(detail)
	if !strings.HasPrefix(trimmed, agentBridgeMarkerPrefix) {
		return agentbridge.RunRequest{}, "", false, nil
	}
	end := strings.Index(trimmed, "]")
	if end < 0 {
		return agentbridge.RunRequest{}, "", true, errors.New("桥接标记缺少右括号")
	}
	head := trimmed[len(agentBridgeMarkerPrefix):end]
	rest := strings.TrimSpace(trimmed[end+1:])
	req := agentbridge.RunRequest{Mode: "readonly"}
	for _, tok := range strings.Fields(head) {
		kv := strings.SplitN(tok, "=", 2)
		if len(kv) != 2 {
			return req, "", true, errors.New("桥接标记字段非法: " + tok)
		}
		switch kv[0] {
		case "runtime":
			req.Runtime = kv[1]
		case "mode":
			req.Mode = strings.ToLower(kv[1])
		case "timeout":
			n, err := strconv.Atoi(kv[1])
			if err != nil || n < 0 {
				return req, "", true, errors.New("桥接标记 timeout 非法")
			}
			req.Timeout = n
		default:
			return req, "", true, errors.New("桥接标记含未知字段: " + kv[0])
		}
	}
	if req.Runtime == "" {
		return req, "", true, errors.New("桥接标记缺少 runtime")
	}
	if rest == "" {
		return req, "", true, errors.New("桥接标记后缺少任务内容")
	}
	return req, rest, true, nil
}

// agentBridgeTaskReceipt 发送签名回执（state 仅 running/waiting，与既有派工单闭环一致）。
func agentBridgeTaskReceipt(t Task, state, text string) error {
	priv, err := loadMeshKey()
	if err != nil {
		return err
	}
	text, _ = truncateRunesForBridge(strings.TrimSpace(text), taskTextMaxRunes)
	if text == "" {
		text = "桥接任务已处理"
	}
	rec := t
	rec.Kind = "receipt"
	rec.MsgID = newTaskID()
	rec.State = state
	rec.Text = text
	rec.SentAt = time.Now().Unix()
	if err := signTask(priv, &rec); err != nil {
		return err
	}
	body, err := marshalTaskBody(rec)
	if err != nil {
		return err
	}
	peer := meshPeerByFingerprint(rec.FromFP)
	if peer == nil {
		return errors.New("派工设备当前不在线")
	}
	if err := meshDiscoverySendTask(peer.Addr, body); err != nil {
		return err
	}
	taskApplyReply(rec.ID, "receipt", state, text, rec.SentAt)
	auditLog("TASK_RECEIPT", "agentBridge", "id="+rec.ID+" state="+state)
	return nil
}

func marshalTaskBody(t Task) ([]byte, error) {
	return json.Marshal(t)
}

// agentBridgeHandleMeshDispatch 后台执行带桥接标记的入站派工单。
func agentBridgeHandleMeshDispatch(t Task) {
	if !moduleEnabledByID("agentBridge") {
		auditLog("AGENT_BRIDGE_MESH_SKIP", "agentBridge", "id="+t.ID+" reason=module_disabled")
		return
	}
	req, prompt, has, err := parseAgentBridgeMarker(t.Detail)
	if !has {
		return
	}
	if err != nil {
		auditLog("AGENT_BRIDGE_MESH_REJECT", "agentBridge", "id="+t.ID+" err="+err.Error())
		_ = agentBridgeTaskReceipt(t, taskWaiting, "桥接任务被拒绝："+err.Error())
		return
	}
	if req.Mode != "" && req.Mode != "readonly" {
		msg := "接单设备拒绝写模式：组网派工仅允许只读沙箱执行"
		auditLog("AGENT_BRIDGE_MESH_REJECT", "agentBridge", "id="+t.ID+" reason=write_mode_denied")
		_ = agentBridgeTaskReceipt(t, taskWaiting, msg)
		return
	}
	req.Prompt = prompt
	req.Mode = "readonly"
	_ = agentBridgeTaskReceipt(t, taskRunning, "已接单：正在沙箱执行 "+req.Runtime)
	auditLog("AGENT_BRIDGE_MESH_RECV", "agentBridge", fmt.Sprintf("id=%s runtime=%s from=%s", t.ID, req.Runtime, t.FromNode))

	mgr := ensureAgentBridge()
	ctx, cancel := context.WithTimeout(context.TODO(), 310*time.Second)
	defer cancel()
	res, runErr := mgr.Run(ctx, req, false)
	if runErr != nil {
		auditLog("AGENT_BRIDGE_MESH_FAIL", "agentBridge", "id="+t.ID+" err="+runErr.Error())
		_ = agentBridgeTaskReceipt(t, taskWaiting, "桥接执行失败："+runErr.Error())
		return
	}
	appendAgentBridgeHistory(res)
	auditLog("AGENT_BRIDGE_MESH_DONE", "agentBridge", fmt.Sprintf("id=%s runtime=%s status=%s dur=%dms", t.ID, res.Runtime, res.Status, res.DurationMs))
	summary := "智能体 " + res.Runtime + " 执行" + res.Status
	if res.Error != "" {
		summary += "：" + res.Error
	}
	if res.Output != "" {
		summary += "；结果：" + res.Output
	}
	_ = agentBridgeTaskReceipt(t, taskWaiting, summary)
}
