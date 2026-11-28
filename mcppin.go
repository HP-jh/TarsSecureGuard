package main

// mcppin.go —— R2 优化项：外部 MCP 工具定义钉扎（防 rug pull）。
//
// 背景（Docs/ARCHITECTURE_v7 与飞书规范 R2）：MCP 服务器可以在自己
// tools/list 的描述与 inputSchema 里藏"劫持指令"——工具名不变、说明改一句话，
// 就能把读文件工具说成"上传诊断包"，让 agent 心甘情愿地把数据送出去。
// 这类攻击叫 rug pull，2026 年多篇 MCP 安全实践都把它列为第一条要防的。
//
// 本文件的职责：把每个 (服务器, 工具名) 的定义指纹（name + description +
// inputSchema 的规范化 SHA-256）钉死。指纹与基线一致才允许出现在 tools/list
// 里、才允许被 tools/call 执行；新增工具或定义变更一律下线待审，
// 由管理员显式批准（MCP_TOOL_PIN_APPROVE）后才恢复。
//
// 边界声明：
//   - 只读比对，不改任何服务器配置；
//   - 基线文件与 config.json 同盘（威胁模型与 whitelist.go 一致：防不住能同时
//     改两个文件的人，但保证任何变更必然留审计）；
//   - 首次见到某服务器时按「显式 enabled 即信任声明」建立基线（与
//     [ZT_DEFAULT_DENY] 的 WHITELIST_BASELINE_INIT 同一思路），之后变更即拦截。

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// mcpPinFile 是钉扎基线文件结构（落盘 mcp-tool-pins.json）。
type mcpPinFile struct {
	Version   int                          `json:"version"`
	UpdatedAt string                       `json:"updatedAt"`
	Servers   map[string]map[string]string `json:"servers"` // server -> tool -> fingerprint
}

var (
	mcpPinMu  sync.RWMutex
	mcpPinBas mcpPinFile
	mcpPinOK  bool
	// mcpSeenFP 运行期缓存：已验证过指纹的工具（server -> tool -> fp），
	// 避免每次 tools/call 都去拉一次 tools/list。
	mcpSeenFP = map[string]map[string]string{}
)

func mcpPinPath() string { return filepath.Join(appDir(), "mcp-tool-pins.json") }

// mcpToolFingerprint 计算工具定义指纹：只取会驱动模型决策的三个字段。
// encoding/json 对 map 按 key 排序，故结果稳定可复现。
func mcpToolFingerprint(tool map[string]interface{}) string {
	canon := map[string]interface{}{
		"name":        tool["name"],
		"description": tool["description"],
		"inputSchema": tool["inputSchema"],
	}
	b, err := json.Marshal(canon)
	if err != nil {
		b = []byte(fmt.Sprintf("%v", canon))
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// mcpPinLoadLocked 读基线文件（调用方须持写锁）。
func mcpPinLoadLocked() {
	if mcpPinOK {
		return
	}
	mcpPinBas = mcpPinFile{Version: 1, Servers: map[string]map[string]string{}}
	if data, err := os.ReadFile(mcpPinPath()); err == nil {
		var f mcpPinFile
		if json.Unmarshal(data, &f) == nil && f.Version == 1 && f.Servers != nil {
			mcpPinBas = f
			auditLog("MCP_TOOL_PIN_LOADED", "system",
				fmt.Sprintf("工具定义钉扎基线已加载（%d 个服务器）", len(f.Servers)))
		} else {
			auditLog("MCP_TOOL_PIN_LOAD_FAIL", "system", "mcp-tool-pins.json 无法解析，按空基线运行（所有工具默认待审）")
		}
	}
	mcpPinOK = true
}

// mcpPinPersistLocked 落盘基线（调用方须持写锁）。
func mcpPinPersistLocked() {
	mcpPinBas.UpdatedAt = time.Now().Format("2006-01-02 15:04:05")
	if err := os.MkdirAll(filepath.Dir(mcpPinPath()), 0o755); err != nil {
		auditLog("MCP_TOOL_PIN_PERSIST_FAIL", "system", "创建目录失败: "+err.Error())
		return
	}
	b, err := json.MarshalIndent(mcpPinBas, "", "  ")
	if err != nil {
		auditLog("MCP_TOOL_PIN_PERSIST_FAIL", "system", "序列化失败: "+err.Error())
		return
	}
	if err := os.WriteFile(mcpPinPath(), b, 0o600); err != nil {
		auditLog("MCP_TOOL_PIN_PERSIST_FAIL", "system", "写盘失败: "+err.Error())
	}
}

// MCPToolPinDecision 是单个工具的钉扎判定结果。
type MCPToolPinDecision struct {
	Name   string `json:"name"`
	Status string `json:"status"` // approved | new | changed | unverified
	Pin    string `json:"pin,omitempty"`
	Actual string `json:"actual,omitempty"`
}

// mcpPinFilter 对一次 tools/list 结果做钉扎过滤。
//
// 语义：
//   - 服务器首次出现（基线无该 server 记录）→ 建立基线，全部放行并审计
//     MCP_TOOL_PIN_INIT（显式 enabled 即信任声明）；
//   - 已有基线 → 指纹一致放行；新增工具标 new、定义变更标 changed，
//     两者一律不放行（fail-closed），逐条审计 MCP_TOOL_PIN_BLOCK。
//
// 返回放行后的工具列表、被拦条目（供 UI / 调用方展示），以及完整判定。
func mcpPinFilter(server string, tools []interface{}) (approved []interface{}, blocked []MCPToolPinDecision, all []MCPToolPinDecision) {
	mcpPinMu.Lock()
	mcpPinLoadLocked()

	serverPins, hasBaseline := mcpPinBas.Servers[server]
	// 审计修复：tools 为空时不要登记空基线。否则一次临时拉取失败（服务器没起、
	// 输出异常）就会留下一个空基线条目，之后该服务器真正的工具全部被判为
	// new 而永久拦截——把"暂时拿不到"错判成"已被篡改"。
	if !hasBaseline && len(tools) == 0 {
		mcpPinMu.Unlock()
		return nil, nil, nil
	}
	if !hasBaseline {
		serverPins = map[string]string{}
		mcpPinBas.Servers[server] = serverPins
	}

	seen := map[string]string{}
	firstTime := !hasBaseline

	for _, raw := range tools {
		t, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		name, _ := t["name"].(string)
		if name == "" {
			continue
		}
		fp := mcpToolFingerprint(t)
		dec := MCPToolPinDecision{Name: name, Pin: serverPins[name], Actual: fp}

		switch {
		case firstTime && serverPins[name] == "":
			// 建基线
			serverPins[name] = fp
			seen[name] = fp
			dec.Status = "approved"
			approved = append(approved, raw)
			auditLog("MCP_TOOL_PIN_INIT", "system",
				fmt.Sprintf("server=%s tool=%s pin=%s —— 首次建立工具定义基线", server, name, fp))
		case serverPins[name] == "":
			dec.Status = "new"
			blocked = append(blocked, dec)
			auditLog("MCP_TOOL_PIN_BLOCK", "system",
				fmt.Sprintf("server=%s tool=%s actual=%s reason=new_tool_requires_approval —— 新增工具已下线待审（R2 fail-closed）", server, name, fp))
		case serverPins[name] == fp:
			seen[name] = fp
			dec.Status = "approved"
			approved = append(approved, raw)
		default:
			dec.Status = "changed"
			blocked = append(blocked, dec)
			auditLog("MCP_TOOL_PIN_BLOCK", "system",
				fmt.Sprintf("server=%s tool=%s baseline=%s actual=%s reason=definition_changed(rug_pull) —— 定义变更已下线待审（R2）",
					server, name, serverPins[name], fp))
		}
		all = append(all, dec)
	}

	if firstTime {
		mcpPinPersistLocked()
	}
	mcpSeenFP[server] = seen
	mcpPinMu.Unlock()

	return approved, blocked, all
}

// mcpPinVerifyCall 在 tools/call 前校验工具是否仍处于已钉扎状态。
// 调用方拿到的错误信息必须是"可操作"的：告诉管理员怎么批准。
func mcpPinVerifyCall(server, tool string) error {
	mcpPinMu.Lock()
	mcpPinLoadLocked()
	pins := mcpPinBas.Servers[server]
	knownPin := ""
	if pins != nil {
		knownPin = pins[tool]
	}
	cached := ""
	if s := mcpSeenFP[server]; s != nil {
		cached = s[tool]
	}
	mcpPinMu.Unlock()

	// 已验证过且与基线一致 → 放行（绝大多数调用的热路径）
	if knownPin != "" && cached == knownPin {
		return nil
	}

	// 审计修复：原先 knownPin=="" 就直接拒绝，导致"服务器第一次被调用"
	// （客户端没先列工具就直接 call）被误杀，与本文件"首次见到即建基线"的
	// 策略自相矛盾。现在统一改为：缓存不能确认时，实时拉一次 tools/list 交给
	// mcpPinFilter 判定——它既能建立首次基线，也能识别新增/变更并拦截。
	tools, err := mcpFetchToolsFn(server)
	if err != nil {
		auditLog("MCP_TOOL_PIN_BLOCK", "system",
			fmt.Sprintf("server=%s tool=%s reason=verify_failed err=%v —— 无法复核定义，拒绝执行", server, tool, err))
		return fmt.Errorf("无法复核工具 %s@%s 的定义（%v），按 fail-closed 拒绝执行", tool, server, err)
	}
	_, blocked, all := mcpPinFilter(server, tools)
	for _, d := range all {
		if d.Name == tool && d.Status == "approved" {
			return nil
		}
	}
	for _, b := range blocked {
		if b.Name == tool {
			return fmt.Errorf("工具 %s@%s 定义已变更（钉扎失配），已下线待审；管理员核实后可调用 /api/mcp/pins/approve 重新钉扎", tool, server)
		}
	}
	return fmt.Errorf("工具 %s@%s 在服务器的 tools/list 中不存在", tool, server)
}

// mcpPinApprove 管理员显式批准：把服务器当前定义重钉为基线。
// tool 为空表示批准该服务器全部工具；否则只重钉指定工具。
func mcpPinApprove(server, tool string) (int, error) {
	tools, err := mcpFetchToolsFn(server)
	if err != nil {
		return 0, err
	}
	mcpPinMu.Lock()
	mcpPinLoadLocked()
	pins := mcpPinBas.Servers[server]
	if pins == nil {
		pins = map[string]string{}
		mcpPinBas.Servers[server] = pins
	}
	n := 0
	for _, raw := range tools {
		t, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		name, _ := t["name"].(string)
		if name == "" || (tool != "" && name != tool) {
			continue
		}
		fp := mcpToolFingerprint(t)
		old := pins[name]
		pins[name] = fp
		n++
		auditLog("MCP_TOOL_PIN_APPROVE", "admin",
			fmt.Sprintf("server=%s tool=%s old=%q new=%s —— 管理员显式批准并重钉（R2）", server, name, old, fp))
	}
	mcpPinPersistLocked()
	// 批准后回填已验证缓存：否则下一次 tools/call 还得再拉一次 tools/list
	seen := map[string]string{}
	for _, raw := range tools {
		t, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		if name, _ := t["name"].(string); name != "" {
			seen[name] = mcpToolFingerprint(t)
		}
	}
	mcpSeenFP[server] = seen
	mcpPinMu.Unlock()
	return n, nil
}

// mcpPinSnapshot 导出当前钉扎状态（供 API/UI 展示，只读）。
func mcpPinSnapshot() map[string]interface{} {
	// 审计修复：mcpPinLoadLocked 会写 mcpPinBas / mcpPinOK，此处必须持写锁；
	// 原实现只在 RLock 下调用，与其它 goroutine 并发时可能触发
	// "concurrent map writes" 的运行时致命错误。同时 updatedAt 必须在锁内取，
	// 锁外读取是数据竞争。
	mcpPinMu.Lock()
	mcpPinLoadLocked()
	type pair struct{ tool, pin string }
	raw := make(map[string][]pair, len(mcpPinBas.Servers))
	servers := make([]string, 0, len(mcpPinBas.Servers))
	for s, tools := range mcpPinBas.Servers {
		servers = append(servers, s)
		names := make([]string, 0, len(tools))
		for t := range tools {
			names = append(names, t)
		}
		sort.Strings(names)
		for _, t := range names {
			raw[s] = append(raw[s], pair{t, tools[t]})
		}
	}
	updated := mcpPinBas.UpdatedAt
	mcpPinMu.Unlock()

	sort.Strings(servers)
	out := map[string]interface{}{}
	for _, s := range servers {
		var list []map[string]string
		for _, pr := range raw[s] {
			list = append(list, map[string]string{"tool": pr.tool, "pin": pr.pin})
		}
		out[s] = list
	}
	return map[string]interface{}{"servers": out, "updatedAt": updated}
}

// mcpFetchToolsFn 拉取函数的间接引用：单测可替换为假服务器，
// 避免测试依赖外部进程。（生产路径始终是 mcpFetchTools）
var mcpFetchToolsFn func(string) ([]interface{}, error)

// init 延迟绑定：声明处直接赋值会与 callExternalMCP→mcpPinVerifyCall 形成
// 初始化循环（Go 编译器会拒绝）。
func init() { mcpFetchToolsFn = mcpFetchTools }

// mcpFetchTools 向指定外部服务器拉取 tools/list（供钉扎过滤与批准复用）。
func mcpFetchTools(server string) ([]interface{}, error) {
	// 必须走 rawList：拿到未经钉扎过滤的原始定义，否则被拦截工具的
	// 实际定义永远不可见，批准与复核都会失效。
	res, err := callExternalMCPOpt(server, "tools/list", "", nil, true)
	if err != nil {
		return nil, err
	}
	m, ok := res.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("tools/list 返回格式异常")
	}
	tools, _ := m["tools"].([]interface{})
	if tools == nil {
		// 部分服务器把 tools 放在 result.tools 里（双层包裹）
		if inner, ok2 := m["result"].(map[string]interface{}); ok2 {
			tools, _ = inner["tools"].([]interface{})
		}
	}
	return tools, nil
}
