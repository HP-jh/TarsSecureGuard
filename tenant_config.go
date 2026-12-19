package main

// 租户配置 schema、运行态原子替换、级联收紧与路由偏好（原 tenant.go 第 2 块，纯移动）。

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
)

// ===================== 配置结构 =====================

// TenantsCfg v3.0.4 多租户配置段（config.json 顶层键 tenants）

// TenantCfg 单租户定义（schema 白名单字段集——本结构即 team 配置 schema 的代码层实现，
// 租户段只允许运营项字段；试图添加安全项字段会在未知键校验时被拒，[CFG_TEAM_SCHEMA]）

// TenantQuota 租户配额（tokens 估算口径：字符数/4）

// TenantRouter 模型路由偏好（在全局候选集内的子集，运营项）

// TenantRateLimit 租户级限流阈值（运营项；只允许比全局更严，放宽即校验拒绝）

// GroupCfg 组定义（user/group/role 三层的 group 层）

var tenantIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// 全局已知后端候选（租户路由偏好必须落在全局候选集内，Rule C）
func knownBackends() map[string]bool {
	set := map[string]bool{"llama": true, "lmstudio": true, "ollama": true}
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if cfg.Cloud.OpenAI.APIKey != "" || len(cfg.Cloud.OpenAI.Models) > 0 {
		set["openai"] = true
	}
	if cfg.Cloud.DeepSeek.APIKey != "" || len(cfg.Cloud.DeepSeek.Models) > 0 {
		set["deepseek"] = true
	}
	for _, c := range cfg.Cloud.Custom {
		if c.Name != "" {
			set[strings.ToLower(c.Name)] = true
		}
	}
	return set
}

// validateTenantsCfg 校验租户配置（schema + 值域 + Rule C 范围检查）。
// 返回错误列表（空=通过）。安全项全局优先由 schema 字段白名单实现：
// TenantCfg 只含运营项字段，租户试图覆盖安全项在「未知/多余字段」检测中拒绝。
func validateTenantsCfg(tc TenantsCfg) []string {
	var errs []string
	seen := map[string]bool{}
	sumQuota := 0
	for i := range tc.Tenants {
		t := &tc.Tenants[i]
		if !tenantIDRe.MatchString(t.ID) {
			errs = append(errs, fmt.Sprintf("tenants.list[%d].id=%q 非法（小写字母/数字/-/_，≤64 字符）", i, t.ID))
		}
		if seen[t.ID] {
			errs = append(errs, fmt.Sprintf("租户 ID 重复：%s", t.ID))
		}
		seen[t.ID] = true
		if t.Quota.TokensPerDay < 0 || t.Quota.TokensPerUserPerDay < 0 || t.Quota.TokensPerGroupPerDay < 0 {
			errs = append(errs, fmt.Sprintf("租户 %s 配额含负值", t.ID))
		}
		// Rule C：用户/组级配额不得超过租户级配额
		if t.Quota.TokensPerDay > 0 {
			if t.Quota.TokensPerUserPerDay > t.Quota.TokensPerDay {
				errs = append(errs, fmt.Sprintf("租户 %s：tokensPerUserPerDay(%d) 超过 tokensPerDay(%d)（Rule C 越界）", t.ID, t.Quota.TokensPerUserPerDay, t.Quota.TokensPerDay))
			}
			if t.Quota.TokensPerGroupPerDay > t.Quota.TokensPerDay {
				errs = append(errs, fmt.Sprintf("租户 %s：tokensPerGroupPerDay(%d) 超过 tokensPerDay(%d)（Rule C 越界）", t.ID, t.Quota.TokensPerGroupPerDay, t.Quota.TokensPerDay))
			}
		}
		// 路由偏好必须在全局候选集内
		backends := knownBackends()
		for _, b := range t.Router.PreferredBackends {
			if !backends[strings.ToLower(b)] {
				errs = append(errs, fmt.Sprintf("租户 %s：路由偏好后端 %q 不在全局候选集内（Rule C）", t.ID, b))
			}
		}
		// 限流阈值只允许比全局更严（放宽拒绝，TEAM_CONFIG_SCHEMA_FAIL）；
		// 比较基准 = 全局生效值（显式配置值，未配置时按默认 chat60/admin120/model60）
		g := v3Config()
		gec := func(v, def int) int {
			if v > 0 {
				return v
			}
			return def
		}
		gChat, gAdmin, gModel := gec(g.RateLimit.ChatPerMin, 60), gec(g.RateLimit.AdminPerMin, 120), gec(g.RateLimit.ModelPerMin, 60)
		if t.RateLimit.ChatPerMin > 0 && t.RateLimit.ChatPerMin > gChat {
			errs = append(errs, fmt.Sprintf("租户 %s：chatPerMin(%d) 超过全局阈值(%d)（只允许收紧）", t.ID, t.RateLimit.ChatPerMin, gChat))
		}
		if t.RateLimit.AdminPerMin > 0 && t.RateLimit.AdminPerMin > gAdmin {
			errs = append(errs, fmt.Sprintf("租户 %s：adminPerMin(%d) 超过全局阈值(%d)（只允许收紧）", t.ID, t.RateLimit.AdminPerMin, gAdmin))
		}
		if t.RateLimit.ModelPerMin > 0 && t.RateLimit.ModelPerMin > gModel {
			errs = append(errs, fmt.Sprintf("租户 %s：modelPerMin(%d) 超过全局阈值(%d)（只允许收紧）", t.ID, t.RateLimit.ModelPerMin, gModel))
		}
		// 组校验
		gseen := map[string]bool{}
		for j := range t.Groups {
			gc := &t.Groups[j]
			if !tenantIDRe.MatchString(gc.ID) {
				errs = append(errs, fmt.Sprintf("租户 %s 组[%d].id=%q 非法", t.ID, j, gc.ID))
			}
			if gseen[gc.ID] {
				errs = append(errs, fmt.Sprintf("租户 %s 组 ID 重复：%s", t.ID, gc.ID))
			}
			gseen[gc.ID] = true
			if gc.Quota != nil && t.Quota.TokensPerDay > 0 && gc.Quota.TokensPerDay > t.Quota.TokensPerDay {
				errs = append(errs, fmt.Sprintf("租户 %s 组 %s：组配额(%d) 超过租户配额(%d)（Rule C 越界）", t.ID, gc.ID, gc.Quota.TokensPerDay, t.Quota.TokensPerDay))
			}
			if gc.Router != nil {
				backends := knownBackends()
				for _, b := range gc.Router.PreferredBackends {
					if !backends[strings.ToLower(b)] {
						errs = append(errs, fmt.Sprintf("租户 %s 组 %s：路由偏好后端 %q 不在全局候选集内", t.ID, gc.ID, b))
					}
				}
			}
		}
		if t.Quota.TokensPerDay > 0 {
			sumQuota += t.Quota.TokensPerDay
		}
	}
	// [MT_QUOTA_HARD]：全局配额上限为各租户配额之和的硬上限
	if tc.GlobalTokenCapPerDay > 0 && sumQuota > tc.GlobalTokenCapPerDay {
		errs = append(errs, fmt.Sprintf("各租户配额之和(%d) 超过全局硬上限 globalTokenCapPerDay(%d)（[MT_QUOTA_HARD]）", sumQuota, tc.GlobalTokenCapPerDay))
	}
	return errs
}

// validateUsersTenancy 用户条目校验：角色合法、API Key 不复用（防角色混淆）、
// 用户租户与租户定义一致（跨租户绑定拒绝，[MT_META_ISOLATION] / RBAC_TENANT_MISMATCH）
func validateUsersTenancy(users []User, tc TenantsCfg) []string {
	var errs []string
	tenantIDs := map[string]bool{}
	for i := range tc.Tenants {
		tenantIDs[tc.Tenants[i].ID] = true
	}
	names := map[string]bool{}
	keys := map[string]string{}
	for i, u := range users {
		if !tenantRoles[u.Role] {
			errs = append(errs, fmt.Sprintf("users[%d].%s 角色 %q 非法（枚举：admin/user/readonly/team_lead/auditor/global_admin/global_auditor）", i, u.Name, u.Role))
		}
		if names[u.Name] {
			errs = append(errs, fmt.Sprintf("用户名重复：%s", u.Name))
		}
		names[u.Name] = true
		if prev, dup := keys[u.APIKey]; dup {
			errs = append(errs, fmt.Sprintf("API Key 复用：用户 %s 与 %s 使用同一密钥（角色混淆攻击面，拒绝加载）", prev, u.Name))
		}
		keys[u.APIKey] = u.Name
		// 租户归属校验（tenant 缺省 = default）
		t := u.Tenant
		if t == "" {
			t = tenantDefault
		}
		switch u.Role {
		case "global_admin", "global_auditor":
			// 全局角色不挂租户
		default:
			if len(tc.Tenants) > 0 && !tenantIDs[t] {
				errs = append(errs, fmt.Sprintf("用户 %s 声明租户 %q 不存在于 tenants.list（RBAC_TENANT_MISMATCH）", u.Name, t))
			}
			// 组归属校验
			tenant := tenantByID(tc, t)
			if tenant != nil && len(u.Groups) > 0 {
				gids := map[string]bool{}
				for _, g := range tenant.Groups {
					gids[g.ID] = true
				}
				for _, g := range u.Groups {
					if !gids[g] {
						errs = append(errs, fmt.Sprintf("用户 %s 声明组 %q 不存在于租户 %s", u.Name, g, t))
					}
				}
			}
		}
	}
	// 互斥角色（裁定三 3.3）：global_admin 与 auditor 建议互斥——单角色字段下
	// 同一用户不可能同时持有两种角色；同名双条目已在上面的重名校验拒绝。
	return errs
}

func tenantByID(tc TenantsCfg, id string) *TenantCfg {
	for i := range tc.Tenants {
		if tc.Tenants[i].ID == id {
			return &tc.Tenants[i]
		}
	}
	return nil
}

// ===================== 租户配置运行态（原子替换） =====================

var (
	tenantsMu sync.RWMutex
	tenantsRT TenantsCfg // 当前生效的租户配置快照
)

func tenantsConfig() TenantsCfg {
	tenantsMu.RLock()
	defer tenantsMu.RUnlock()
	return tenantsRT
}

// cloneTenantsCfg 深拷贝租户配置。
//
// tenantsConfig 返回的是结构体副本，但 Tenants / Groups / Router 里的切片仍与
// tenantsRT 共享底层数组。只读方可以直接用返回值；任何"要改内容"的路径必须先
// clone 再整体替换（v5.5.84：cascadeClampTenants 此前就是直接改共享切片）。
func cloneTenantsCfg(tc TenantsCfg) TenantsCfg {
	out := TenantsCfg{GlobalTokenCapPerDay: tc.GlobalTokenCapPerDay}
	if tc.Tenants == nil {
		return out
	}
	out.Tenants = make([]TenantCfg, len(tc.Tenants))
	for i, t := range tc.Tenants {
		cp := t
		if t.Enabled != nil {
			v := *t.Enabled
			cp.Enabled = &v
		}
		if t.Router.PreferredBackends != nil {
			cp.Router.PreferredBackends = append([]string(nil), t.Router.PreferredBackends...)
		}
		if t.Groups != nil {
			cp.Groups = make([]GroupCfg, len(t.Groups))
			for j, g := range t.Groups {
				gc := g
				if g.Quota != nil {
					q := *g.Quota
					gc.Quota = &q
				}
				if g.Router != nil {
					rr := *g.Router
					if rr.PreferredBackends != nil {
						rr.PreferredBackends = append([]string(nil), rr.PreferredBackends...)
					}
					gc.Router = &rr
				}
				cp.Groups[j] = gc
			}
		}
		out.Tenants[i] = cp
	}
	return out
}

// applyTenantsConfig 校验 + 原子替换（[CFG_ATOMIC_SWAP]）。
// prevHash 为上一版本哈希（首次为空）。校验失败 → 保持上一版本生效并返回 false。
func applyTenantsConfig(tc TenantsCfg) bool {
	errs := validateTenantsCfg(tc)
	if len(errs) > 0 {
		for _, e := range errs {
			auditLog("TEAM_CONFIG_SCHEMA_FAIL", "system", e)
		}
		return false
	}
	prev := tenantsConfig()
	prevB, _ := json.Marshal(prev)
	curB, _ := json.Marshal(tc)
	tenantsMu.Lock()
	tenantsRT = tc
	tenantsMu.Unlock()
	auditLog("TEAM_CONFIG_APPLY", "system",
		fmt.Sprintf("租户配置生效：tenants=%d before_sha256=%.12s after_sha256=%.12s（校验通过，原子替换）",
			len(tc.Tenants), shortSHA(prevB), shortSHA(curB)))
	return true
}

func shortSHA(b []byte) string {
	s := sha256Hex(b)
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// ===================== 级联规则（剩余问题 3 备案方案） =====================
//
// 全局收紧（globalTokenCapPerDay 下调）时，若既有租户配额之和超过新上限：
// 选择「自动级联收紧」而非拒绝全局变更——避免全局管理员被单租户配置锁死；
// 收紧动作逐租户审计 TEAM_CONFIG_CASCADE_CLAMP（含影响面清单），收紧后租户
// 可在旧 config.json 中看到实际生效值已被 clamp 回写。

func cascadeClampTenants() {
	// v5.5.84：先深拷贝再改，最后整体替换。此前直接改 tenantsConfig() 返回的
	// 共享切片，等于在锁外原地改生效配置，与每请求读（rate_limit/quota）竞争。
	tc := cloneTenantsCfg(tenantsConfig())
	if tc.GlobalTokenCapPerDay <= 0 || len(tc.Tenants) == 0 {
		return
	}
	sum := 0
	for _, t := range tc.Tenants {
		if t.Quota.TokensPerDay > 0 {
			sum += t.Quota.TokensPerDay
		}
	}
	if sum <= tc.GlobalTokenCapPerDay {
		return
	}
	affected := []string{}
	for i := range tc.Tenants {
		if tc.Tenants[i].Quota.TokensPerDay > 0 {
			affected = append(affected, fmt.Sprintf("%s:%d", tc.Tenants[i].ID, tc.Tenants[i].Quota.TokensPerDay))
		}
	}
	// 等比收紧至总和不超上限（保留租户间相对比例）
	scale := float64(tc.GlobalTokenCapPerDay) / float64(sum)
	for i := range tc.Tenants {
		if tc.Tenants[i].Quota.TokensPerDay > 0 {
			tc.Tenants[i].Quota.TokensPerDay = int(float64(tc.Tenants[i].Quota.TokensPerDay) * scale)
		}
	}
	tenantsMu.Lock()
	tenantsRT = tc
	tenantsMu.Unlock()
	auditLog("TEAM_CONFIG_CASCADE_CLAMP", "system",
		fmt.Sprintf("全局配额上限收紧触发级联降级：受影响租户 %v 已等比收紧至 %d 以内（影响面已审计）",
			affected, tc.GlobalTokenCapPerDay))
}

// ===================== 路由偏好过滤（裁定三 3.1：全局候选集内） =====================

// tenantPreferredBackends 租户/组路由偏好（组优先于租户，Rule A：无值取全局全集）
func tenantPreferredBackends(tenant string, groups []string) []string {
	tc := tenantsConfig()
	for _, g := range groups {
		t := tenantByID(tc, tenant)
		if t == nil {
			return nil
		}
		for _, gc := range t.Groups {
			if gc.ID == g && gc.Router != nil && len(gc.Router.PreferredBackends) > 0 {
				return gc.Router.PreferredBackends
			}
		}
	}
	if t := tenantByID(tc, tenant); t != nil && len(t.Router.PreferredBackends) > 0 {
		return t.Router.PreferredBackends
	}
	return nil
}

// filterCandidatesByPref 候选集 ∩ 偏好（偏好为空=不过滤）
func filterCandidatesByPref(cands, pref []string) []string {
	if len(pref) == 0 {
		return cands
	}
	set := map[string]bool{}
	for _, p := range pref {
		set[strings.ToLower(p)] = true
	}
	var out []string
	for _, c := range cands {
		if set[strings.ToLower(c)] {
			out = append(out, c)
		}
	}
	return out
}

// sha256Hex 便捷哈希
func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return fmt.Sprintf("%x", s)
}

// applyTenantsFromLoad loadConfig 内调用：用户归属校验 + 租户配置原子应用 + 级联收紧。
// 失败语义（[CFG_ATOMIC_SWAP]）：保持上一版本生效——
//   - 用户表校验失败 → cfg.Users 回退到上一版本有效用户表（首启为空表，单管理员回退仍可用）
//   - 租户配置校验失败 → tenantsRT 保持上一版本，cfg.Tenants 同步为生效版本（不落盘非法值）
func applyTenantsFromLoad() {
	cfgMu.RLock()
	tc := cfg.Tenants
	users := append([]User(nil), cfg.Users...)
	cfgMu.RUnlock()
	if errs := validateUsersTenancy(users, tc); len(errs) > 0 {
		for _, e := range errs {
			auditLog("RBAC_TENANT_MISMATCH", "system", e)
		}
		cfgMu.Lock()
		cfg.Users = append([]User(nil), lastValidUsers...)
		cfgMu.Unlock()
		auditLog("RBAC_USERS_ROLLBACK", "system",
			fmt.Sprintf("用户表校验失败（%d 处），已回退上一版本有效用户表（%d 用户）", len(errs), len(lastValidUsers)))
	} else if len(users) > 0 {
		lastValidUsers = users
	}
	applyTenantsConfig(tc)
	cascadeClampTenants()
	// cfg.Tenants 同步为实际生效版本（含回退 / clamp），saveConfig 落盘生效值
	rt := tenantsConfig()
	cfgMu.Lock()
	cfg.Tenants = rt
	cfgMu.Unlock()
}

// lastValidUsers 上一版本通过校验的用户表（回退用）
var lastValidUsers []User
