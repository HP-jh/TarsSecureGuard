package main

// secprofile.go —— v5.5 L1/L4：安全 profile（分档 + 按路由类覆盖）。
//
// 要解决的问题：WAF 的 strict 模式是"一刀切"。用户一旦觉得吵，能选的只有
// "全开"或"全关"——而全关会把审计、蜜罐一起赔进去。真正的自由度应该是
// "按路由类决定查多深"，而不是"要不要安全"。
//
// 三档：
//   balanced（默认）：完全保持 v5.4 的既有行为，零行为变化。
//   strict          ：所有端点全文深度扫描（等价于原来的 mode=strict）。
//   relaxed         ：chat 仍扫 messages（注入面不能放），工具扫参数值，
//                     其余端点跳过 body 扫描——专治"搜索/业务接口误报"。
//
// 优先级：security.profile > security.mode。
//   mode=strict 在 balanced 下仍会把其余端点提到深度扫描（保持旧语义）；
//   但显式选 relaxed 时，profile 赢——这是用户主动表达"我知道风险，我要松一点"。
//   反过来 strict profile 也会盖过 mode=normal，不会出现"选了严却不严"。
//
// 所有变更走审计（SEC_PROFILE_CHANGED），并且不入代码常量——配置可回滚。

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

const (
	secProfileBalanced = "balanced"
	secProfileStrict   = "strict"
	secProfileRelaxed  = "relaxed"
)

// 路由类。判定顺序：admin > chat > tools > search > other。
const (
	secClassAdmin  = "admin"
	secClassChat   = "chat"
	secClassTools  = "tools"
	secClassSearch = "search"
	secClassOther  = "other"
)

// secPlan 一次请求的 body 扫描方案。
//
//	Scan=false：不扫 body（只做 URL/头/方法等轻量检查）
//	Deep=true ：全文 strict 规则
//	Chat=true ：按 messages[].content 深度扫描（chat 端点专用）
type secPlan struct {
	Scan       bool
	Deep       bool
	Chat       bool
	ChatNormal bool // chat 内容用 normal 规则（relaxed 专用）
	Fields     bool // 只扫可疑字段（非 chat 端点，balanced 下覆盖 /api/search 等）
}

// secProfileName 读取当前 profile；空值/未知值一律回落到 balanced（默认不变）。
func secProfileName() string {
	cfgMu.RLock()
	p := cfg.Security.Profile
	cfgMu.RUnlock()
	switch p {
	case secProfileStrict, secProfileRelaxed:
		return p
	default:
		return secProfileBalanced
	}
}

// secProfileMode 当前 WAF mode（normal | strict）。
func secProfileMode() string {
	cfgMu.RLock()
	m := cfg.Security.Mode
	cfgMu.RUnlock()
	if m == "strict" {
		return "strict"
	}
	return "normal"
}

// secClassOfPath 把请求路径归到一个路由类。只做前缀/子串判定，零分配为主。
func secClassOfPath(path string) string {
	switch {
	case strings.HasPrefix(path, "/api/admin/"):
		return secClassAdmin
	case strings.Contains(path, "/v1/chat") || strings.Contains(path, "/api/chat"):
		return secClassChat
	case strings.Contains(path, "/mcp") || strings.HasPrefix(path, "/api/tools/"):
		return secClassTools
	case strings.HasPrefix(path, "/api/search"):
		return secClassSearch
	default:
		return secClassOther
	}
}

// secOverrides 按路由类的 profile 覆盖（可选）。
func secOverrides() map[string]string {
	cfgMu.RLock()
	m := cfg.Security.ProfileOverrides
	cfgMu.RUnlock()
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// secPlanFor 解析某个路由类的最终方案。
func secPlanFor(class, profile, mode string, overrides map[string]string) secPlan {
	if p, ok := overrides[class]; ok {
		switch p {
		case secProfileStrict, secProfileRelaxed, secProfileBalanced:
			profile = p
		}
	}
	switch profile {
	case secProfileStrict:
		return secPlan{Scan: true, Deep: true}
	case secProfileRelaxed:
		switch class {
		case secClassChat:
			return secPlan{Scan: true, Chat: true, ChatNormal: true}
		case secClassTools:
			return secPlan{Scan: true}
		default:
			return secPlan{Scan: false}
		}
	}
	// balanced
	if mode == "strict" {
		return secPlan{Scan: true, Deep: true}
	}
	switch class {
	case secClassChat:
		return secPlan{Scan: true, Chat: true}
	case secClassTools:
		return secPlan{Scan: true}
	case secClassSearch, secClassOther:
		// 字段级扫描：只扫可疑键 + 确定性规则，成本按字段数付。
		// admin 不放进来：管理面 body 里合法地址/路径多，误伤代价高，且已有鉴权。
		return secPlan{Fields: true}
	default:
		return secPlan{Scan: false}
	}
}

// secScanPlan 给当前请求算出扫描方案（wafCheck 调用）。
func secScanPlan(path string) secPlan {
	return secPlanFor(secClassOfPath(path), secProfileName(), secProfileMode(), secOverrides())
}

// ===================== 管理接口 =====================

// handleSecProfile GET 返回当前档位与生效矩阵；POST 修改档位（管理员）。
func handleSecProfile(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		kernel.WriteJSON(w, secProfileSnapshot())
	case http.MethodPost:
		var body struct {
			Profile         string            `json:"profile"`
			Overrides       map[string]string `json:"overrides"`
			Challenge       *bool             `json:"challenge,omitempty"`
			ShadowFields    *bool             `json:"shadowFields,omitempty"`
			ChainRiskWarn   *bool             `json:"chainRiskWarn,omitempty"`
			RustGuardShadow *bool             `json:"rustGuardShadow,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "JSON 无效"})
			return
		}
		if body.Profile != "" && !validSecProfile(body.Profile) {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "profile 只能是 balanced | strict | relaxed"})
			return
		}
		for k, v := range body.Overrides {
			if !validSecClass(k) || !validSecProfile(v) {
				kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "非法覆盖项: " + k + "=" + v})
				return
			}
		}
		old := secProfileSnapshot()
		cfgMu.Lock()
		if body.Profile != "" {
			cfg.Security.Profile = body.Profile
		}
		if body.Overrides != nil {
			cfg.Security.ProfileOverrides = body.Overrides
		}
		if body.Challenge != nil {
			cfg.Security.ChallengeEnabled = body.Challenge
		}
		if body.ShadowFields != nil {
			cfg.Security.ShadowFields = body.ShadowFields
		}
		if body.ChainRiskWarn != nil {
			cfg.Security.ChainRiskWarn = body.ChainRiskWarn
		}
		if body.RustGuardShadow != nil {
			cfg.Security.RustGuardShadow = body.RustGuardShadow
		}
		cfgMu.Unlock()
		if err := saveConfigChecked(); err != nil {
			kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "配置保存失败: " + err.Error()})
			return
		}
		id, _ := identityFromRequest(r)
		auditLogT("SEC_PROFILE_CHANGED", id.Tenant, "", id.Name,
			"old="+old["profile"].(string)+" new="+secProfileName()+" overrides="+itoa(len(secOverrides())))
		kernel.WriteJSON(w, secProfileSnapshot())
	default:
		kernel.WriteJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 GET / POST"})
	}
}

func validSecProfile(p string) bool {
	return p == secProfileBalanced || p == secProfileStrict || p == secProfileRelaxed
}

func validSecClass(c string) bool {
	switch c {
	case secClassAdmin, secClassChat, secClassTools, secClassSearch, secClassOther:
		return true
	}
	return false
}

// secProfileSnapshot 当前档位 + 每个路由类的实际方案（给 UI 和排障看）。
func secProfileSnapshot() map[string]interface{} {
	profile, mode := secProfileName(), secProfileMode()
	ov := secOverrides()
	classes := []string{secClassChat, secClassSearch, secClassTools, secClassAdmin, secClassOther}
	matrix := make(map[string]string, len(classes))
	for _, c := range classes {
		p := secPlanFor(c, profile, mode, ov)
		switch {
		case p.Fields:
			matrix[c] = "fields"
		case !p.Scan:
			matrix[c] = "off"
		case p.Deep:
			matrix[c] = "deep"
		case p.Chat && p.ChatNormal:
			matrix[c] = "messages-normal"
		case p.Chat:
			matrix[c] = "messages"
		default:
			matrix[c] = "values"
		}
	}
	return map[string]interface{}{
		"profile":   profile,
		"mode":      mode,
		"overrides": ov,
		"matrix":    matrix,
		"challenge": challengeEnabled(),
		"shadow":    shadowFieldsEnabled(),
		"chainRisk": chainRiskWarn(),
		"rustGuard": rustGuardEnabled(),
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := make([]byte, 0, 4)
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}
