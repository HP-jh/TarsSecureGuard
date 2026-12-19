package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/platform"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// ===================== MCP 端点 =====================
func handleMCP(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var body map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON"})
		return
	}

	// 前端格式: {tool:'_list'}
	if tool, _ := body["tool"].(string); tool == "_list" {
		var list []map[string]interface{}
		for _, t := range tools {
			list = append(list, map[string]interface{}{"name": t.Name, "description": t.Description})
		}
		sort.Slice(list, func(i, j int) bool { return list[i]["name"].(string) < list[j]["name"].(string) })
		kernel.WriteJSON(w, map[string]interface{}{"tools": list})
		return
	}

	// 简单调用格式: {tool:'xxx', args:{...}}
	// v3.2.2 守门人：身份感知执行（策略门 + 二次确认），见 gatekeeper.go
	if tool, _ := body["tool"].(string); tool != "" {
		args, _ := body["args"].(map[string]interface{})
		if args == nil {
			args = map[string]interface{}{}
		}
		id, ok := identityFromRequest(r)
		if !ok {
			kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		result, err := executeToolAs(id, tool, args)
		if err != nil {
			if req, isConfirm := err.(*gkConfirmationRequired); isConfirm {
				gkWriteConfirmation(w, req, nil)
				return
			}
			kernel.WriteJSON(w, map[string]interface{}{"error": err.Error(), "tool": tool})
			return
		}
		kernel.WriteJSON(w, map[string]interface{}{"result": result, "tool": tool})
		return
	}

	// 标准 MCP JSON-RPC 格式
	method, _ := body["method"].(string)
	switch method {
	case "initialize":
		kernel.WriteJSON(w, map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      body["id"],
			"result": map[string]interface{}{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]interface{}{
					"tools": map[string]interface{}{"listChanged": false},
				},
				"serverInfo": map[string]interface{}{"name": "tars-secure-guard", "version": version},
			},
		})
		return
	case "tools/list":
		var list []map[string]interface{}
		for _, t := range tools {
			list = append(list, map[string]interface{}{
				"name":        t.Name,
				"description": t.Description,
				"inputSchema": t.InputSchema,
			})
		}
		sort.Slice(list, func(i, j int) bool { return list[i]["name"].(string) < list[j]["name"].(string) })
		kernel.WriteJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": body["id"], "result": map[string]interface{}{"tools": list}})
		return
	case "tools/call":
		params, _ := body["params"].(map[string]interface{})
		name, _ := params["name"].(string)
		args, _ := params["arguments"].(map[string]interface{})
		if args == nil {
			args = map[string]interface{}{}
		}
		// v3.2.2 守门人：身份感知执行（策略门 + 二次确认），见 gatekeeper.go
		id, ok := identityFromRequest(r)
		if !ok {
			kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		result, err := executeToolAs(id, name, args)
		if err != nil {
			if req, isConfirm := err.(*gkConfirmationRequired); isConfirm {
				gkWriteConfirmation(w, req, func(m map[string]interface{}) {
					kernel.WriteJSON(w, map[string]interface{}{
						"jsonrpc": "2.0", "id": body["id"],
						"result": map[string]interface{}{
							"content": []map[string]interface{}{{
								"type": "text",
								"text": fmt.Sprintf("CONFIRMATION_REQUIRED: %s\nconfirm_token=%s\nexpires_in_seconds=%d\n携带 confirm_token 重发同一请求以完成确认",
									req.Reason, req.Token, int(time.Until(req.ExpiresAt).Seconds())),
							}},
							"isError":    true,
							"structured": m,
						},
					})
				})
				return
			}
			kernel.WriteJSON(w, map[string]interface{}{
				"jsonrpc": "2.0", "id": body["id"],
				"result": map[string]interface{}{
					"content": []map[string]interface{}{{"type": "text", "text": "ERROR: " + err.Error()}},
					"isError": true,
				},
			})
			return
		}
		text, _ := json.Marshal(result)
		kernel.WriteJSON(w, map[string]interface{}{
			"jsonrpc": "2.0", "id": body["id"],
			"result": map[string]interface{}{
				"content": []map[string]interface{}{{"type": "text", "text": string(text)}},
			},
		})
		return
	case "notifications/initialized", "ping":
		kernel.WriteJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": body["id"], "result": map[string]interface{}{}})
		return
	default:
		kernel.WriteJSON(w, map[string]interface{}{"jsonrpc": "2.0", "id": body["id"], "error": map[string]interface{}{"code": -32601, "message": "Method not found: " + method}})
	}
}

// ===================== 外部 MCP 服务器（stdio JSON-RPC 客户端） =====================
func callExternalMCP(serverName, method, toolName string, args map[string]interface{}) (interface{}, error) {
	return callExternalMCPOpt(serverName, method, toolName, args, false)
}

// callExternalMCPOpt 是 callExternalMCP 的可选参数版本。
// rawList=true 时 tools/list 返回未经钉扎过滤的原始列表——仅供钉扎自身使用
// （建立基线 / 复核定义 / 管理员批准）。审计发现：若钉扎复核也走过滤后的列表，
// 被拦截工具的"新定义"永远拿不到，导致 /api/mcp/pins/approve 无法重新钉扎，
// 恢复通道失效；且复核会把"新增工具"误报成"定义变更"。
func callExternalMCPOpt(serverName, method, toolName string, args map[string]interface{}, rawList bool) (interface{}, error) {
	if !moduleEnabledByID("mcpExternal") {
		return nil, fmt.Errorf("外部 MCP 模块已关闭（modules.mcpExternal=false）")
	}
	// 锁内取一份**副本**：原来直接拿全局切片的元素地址，热重载换数组后
	// 这个指针会长期指向旧数组，且与并发写共享同一元素。
	cfgMu.RLock()
	var server *ExtServer
	for i := range cfg.MCP.ExternalServers {
		if cfg.MCP.ExternalServers[i].Name == serverName {
			cp := cfg.MCP.ExternalServers[i]
			server = &cp
			break
		}
	}
	cfgMu.RUnlock()
	if server == nil {
		return nil, fmt.Errorf("未注册的 MCP 服务器: %s（可用: %s）", serverName, externalServerNames())
	}
	if !server.Enabled {
		return nil, fmt.Errorf("MCP 服务器 %s 已禁用", serverName)
	}
	if _, err := os.Stat(server.Command); err != nil {
		return nil, fmt.Errorf("MCP 服务器 %s 命令不存在: %s", serverName, server.Command)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, server.Command, server.Args...)
	if server.WorkDir != "" {
		cmd.Dir = server.WorkDir
	}
	cmd.Env = platform.MinimalEnv("TARS_MCP_MODE=stdio")
	platform.ApplyHiddenWindow(cmd)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("启动 %s 失败: %v", serverName, err)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait() // 回收进程句柄，避免资源泄漏
	}()

	enc := json.NewEncoder(stdin)
	dec := json.NewDecoder(stdout)

	enc.Encode(map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]interface{}{"protocolVersion": "2024-11-05", "capabilities": map[string]interface{}{}, "clientInfo": map[string]interface{}{"name": "tars-gateway", "version": version}}})
	var initResp struct {
		ID     int             `json:"id"`
		Error  json.RawMessage `json:"error"`
		Result json.RawMessage `json:"result"`
	}
	if err := dec.Decode(&initResp); err != nil {
		return nil, fmt.Errorf("%s 初始化失败: %v", serverName, err)
	}
	if len(initResp.Error) > 0 && string(initResp.Error) != "null" {
		return nil, fmt.Errorf("%s 初始化错误: %s", serverName, string(initResp.Error))
	}
	enc.Encode(map[string]interface{}{"jsonrpc": "2.0", "method": "notifications/initialized"})

	if method == "tools/list" {
		enc.Encode(map[string]interface{}{"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": map[string]interface{}{}})
		var resp struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if err := dec.Decode(&resp); err != nil {
			return nil, err
		}
		if len(resp.Error) > 0 && string(resp.Error) != "null" {
			return nil, fmt.Errorf("tools/list 错误: %s", string(resp.Error))
		}
		var result map[string]interface{}
		json.Unmarshal(resp.Result, &result)
		rawTools, _ := result["tools"].([]interface{})
		if rawList {
			return map[string]interface{}{"server": serverName, "tools": rawTools}, nil
		}
		// R2 工具定义钉扎：过滤新增/变更定义的工具（fail-closed）
		approved, blocked, _ := mcpPinFilter(serverName, rawTools)
		out := map[string]interface{}{"server": serverName, "tools": approved}
		if len(blocked) > 0 {
			out["blockedTools"] = blocked
			out["pinNotice"] = "部分工具定义未通过钉扎（新增或变更），已下线待审；管理员核实后调用 /api/mcp/pins/approve"
		}
		return out, nil
	}

	if method == "tools/call" {
		// R2：执行前校验工具定义仍处于已钉扎状态
		if err := mcpPinVerifyCall(serverName, toolName); err != nil {
			auditLog("MCP_TOOL_PIN_DENY", "system",
				fmt.Sprintf("server=%s tool=%s err=%v", serverName, toolName, err))
			return nil, err
		}
		params := map[string]interface{}{
			"name":      toolName,
			"arguments": args,
		}
		enc.Encode(map[string]interface{}{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": params})
		var resp struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if err := dec.Decode(&resp); err != nil {
			return nil, err
		}
		if len(resp.Error) > 0 && string(resp.Error) != "null" {
			return nil, fmt.Errorf("tools/call 错误: %s", string(resp.Error))
		}
		var result map[string]interface{}
		json.Unmarshal(resp.Result, &result)
		return map[string]interface{}{"server": serverName, "tool": toolName, "result": result}, nil
	}

	return nil, fmt.Errorf("不支持的方法: %s", method)
}

func externalServerNames() string {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	var names []string
	for _, s := range cfg.MCP.ExternalServers {
		names = append(names, s.Name)
	}
	return strings.Join(names, ", ")
}
