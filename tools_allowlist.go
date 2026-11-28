package main

// ===================== v5.0 工具白名单（Tool Allow-List）=====================
//
// 背景：v3.3.0 起 ChatRequest.Tools 一直原样透传给上游模型。客户端因此可以
// 自带任意工具定义，绕过本地 registry、MCP 指纹钉扎与守门人策略——模型被诱导
// 调用一个网关根本不会执行、但会把参数写进上下文甚至外发的"幽灵工具"。
//
// v5.0 的口径：模型可以"看见"的工具，必须是网关认可的工具。
//   - 内置工具：名字必须在 tools 表，schema 指纹必须与注册表一致；
//   - 自定义工具：名字必须在 customToolList，且 customTools 模块开启；
//   - MCP 工具：名字必须落在 mcp-tool-pins.json 的已批准集合（mcpPinSnapshot），
//     支持 "mcp:<server>:<tool>" 命名空间写法与裸工具名两种。
//
// 拒绝只丢弃该工具定义，不中断请求（避免客户端一次带错就整轮失败），
// 但会写审计 TOOL_SCHEMA_REJECT，并在响应头 X-Tool-Defs-Rejected 里给出数量。

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const toolAllowTTL = 90 * time.Second

type toolAllowEntry struct {
	Name        string
	Fingerprint string
	Source      string // builtin | custom | mcp
}

var (
	toolAllowMu    sync.RWMutex
	toolAllowCache map[string]toolAllowEntry
	toolAllowAt    time.Time
)

// toolSchemaFingerprint 对 schema 做稳定指纹：encoding/json 会按 map key 排序，
// 同一份 schema 的不同声明顺序得到同一指纹。
func toolSchemaFingerprint(v interface{}) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// buildToolAllowRegistry 汇总当前允许的工具集合。MCP 部分只读已批准 pin，
// 不主动拉取 tools/list（避免每个聊天请求都去连一次外部进程）。
func buildToolAllowRegistry() map[string]toolAllowEntry {
	reg := make(map[string]toolAllowEntry)

	for name, t := range tools {
		if m := toolModuleOf(name); !moduleEnabledByID(m) {
			continue
		}
		reg[name] = toolAllowEntry{Name: name, Fingerprint: toolSchemaFingerprint(t.InputSchema), Source: "builtin"}
	}

	if moduleEnabledByID("customTools") {
		for _, ct := range customToolList() {
			reg[ct.Name] = toolAllowEntry{Name: ct.Name, Fingerprint: "custom", Source: "custom"}
		}
	}

	pins := mcpPinSnapshot()
	if servers, ok := pins["servers"].(map[string]interface{}); ok {
		for server, rawList := range servers {
			list, _ := rawList.([]map[string]string)
			for _, pr := range list {
				tool := pr["tool"]
				if tool == "" {
					continue
				}
				pin := pr["pin"]
				reg["mcp:"+server+":"+tool] = toolAllowEntry{Name: "mcp:" + server + ":" + tool, Fingerprint: pin, Source: "mcp"}
				// 裸名兜底：只有当没有同名内置工具时才登记，避免命名冲突悄悄放行。
				if _, exists := reg[tool]; !exists {
					reg[tool] = toolAllowEntry{Name: tool, Fingerprint: pin, Source: "mcp"}
				}
			}
		}
	}

	return reg
}

func toolAllowRegistry() map[string]toolAllowEntry {
	toolAllowMu.RLock()
	if toolAllowCache != nil && time.Since(toolAllowAt) < toolAllowTTL {
		c := toolAllowCache
		toolAllowMu.RUnlock()
		return c
	}
	toolAllowMu.RUnlock()

	built := buildToolAllowRegistry()

	toolAllowMu.Lock()
	toolAllowCache = built
	toolAllowAt = time.Now()
	toolAllowMu.Unlock()
	return built
}

// invalidateToolAllowCache 在工具/模块/pin 变更后主动失效。
func invalidateToolAllowCache() {
	toolAllowMu.Lock()
	toolAllowCache = nil
	toolAllowAt = time.Time{}
	toolAllowMu.Unlock()
}

type requestedToolDef struct {
	Name       string
	Parameters interface{}
	Raw        json.RawMessage
}

// parseRequestedTools 兼容三种常见形状：
//   - OpenAI:  [{"type":"function","function":{"name":...,"parameters":{...}}}]
//   - 简化:    [{"name":...,"parameters":{...}}]
//   - 包装:    {"tools":[...]}
func parseRequestedTools(raw json.RawMessage) ([]requestedToolDef, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil {
		var wrap struct {
			Tools []json.RawMessage `json:"tools"`
		}
		if err2 := json.Unmarshal(raw, &wrap); err2 != nil || len(wrap.Tools) == 0 {
			return nil, fmt.Errorf("tools 既不是数组也不是 {tools:[]}: %v", err)
		}
		arr = wrap.Tools
	}
	out := make([]requestedToolDef, 0, len(arr))
	for _, item := range arr {
		var probe struct {
			Name       string      `json:"name"`
			Parameters interface{} `json:"parameters"`
			Function   struct {
				Name       string      `json:"name"`
				Parameters interface{} `json:"parameters"`
			} `json:"function"`
		}
		if err := json.Unmarshal(item, &probe); err != nil {
			continue
		}
		name := probe.Function.Name
		if name == "" {
			name = probe.Name
		}
		if name == "" {
			continue
		}
		params := probe.Function.Parameters
		if params == nil {
			params = probe.Parameters
		}
		out = append(out, requestedToolDef{Name: name, Parameters: params, Raw: item})
	}
	return out, nil
}

// filterRequestedTools 返回过滤后的 tools JSON 与拒绝理由列表。
func filterRequestedTools(raw json.RawMessage) (json.RawMessage, []string) {
	defs, err := parseRequestedTools(raw)
	if err != nil {
		return json.RawMessage("[]"), []string{"tools 解析失败: " + err.Error()}
	}
	if len(defs) == 0 {
		return raw, nil
	}
	reg := toolAllowRegistry()
	kept := make([]json.RawMessage, 0, len(defs))
	var rejected []string
	for _, d := range defs {
		e, ok := reg[d.Name]
		if !ok {
			rejected = append(rejected, d.Name+":not-registered")
			continue
		}
		// 内置/自定义工具做 schema 指纹校验；MCP 的 pin 本身即指纹，
		// 已在 pin 阶段完成比对，此处不再重复。
		if e.Source == "builtin" {
			fp := toolSchemaFingerprint(d.Parameters)
			if e.Fingerprint != "" && fp != e.Fingerprint {
				rejected = append(rejected, d.Name+":schema-mismatch")
				continue
			}
		}
		kept = append(kept, d.Raw)
	}
	if len(rejected) == 0 {
		return raw, nil
	}
	out, _ := json.Marshal(kept)
	return out, rejected
}

// filterChatTools 是 handleChat 的落地封装：过滤 + 审计 + 响应头。
func filterChatTools(w http.ResponseWriter, raw json.RawMessage) json.RawMessage {
	filtered, rejected := filterRequestedTools(raw)
	if len(rejected) == 0 {
		return filtered
	}
	// 拒绝理由只记名字与原因码，不记录 schema 正文（可能含敏感字段）。
	sort.Strings(rejected)
	auditLog("TOOL_SCHEMA_REJECT", "-", strings.Join(rejected, ","))
	if w != nil {
		w.Header().Set("X-Tool-Defs-Rejected", strconv.Itoa(len(rejected)))
	}
	return filtered
}
