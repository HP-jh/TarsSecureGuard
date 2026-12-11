package main

// authz_decide.go —— v5.5.69：三条授权轨合并为一个决策函数。
//
// 合并前，同一个 HTTP 请求会经过三套各自独立的判定：
//  1. routes.go 里 `requireRole(next, roles...)`：handler 入口按静态角色白名单判，
//     用自己的循环、自己的 403 文案、自己的审计行；
//  2. tenant.go 的 `rbacCheck`：角色 × 端点类矩阵（含写方法二次判定）；
//  3. policy_bridge.go 的 `policyDecideHTTP`：把矩阵包成 policy.Decision 给中间件用。
//
// 三套结论今天恰好一致，但没有任何东西保证它们将来一致：往 routes.go 挂一个过宽的
// 角色白名单，中间件的策略审计仍报 allow，只有手工读 handler 才发现被拒。
//
// 合并后只有一个判定函数 authzDecide：
//
//	角色 × 端点类矩阵（这类事能不能做） → 路由角色下限（这条路由开给谁） → 结论
//
// 两个调用点（gatewayMiddleware、requireRole）都调它；输入相同则结论必然相同。
// handler 那一层保留为纵深，但它不再是另一套逻辑。
//
// 未合并的部分（刻意的）：身份解析仍是两处——中间件用 identityFromRequest（认 OAuth
// 会话），requireRole 仍用 userFromRequest（只认 API Key）。把后者换成前者会放宽
// OAuth 会话角色在 agent 类路由上的可达面，属于改默认安全姿态，按仓库约定须先在
// 真机验证（Windows 桌面壳 / Tauri 读钥 / 脚本部署三条线）后再合。

import (
	"fmt"
	"strings"

	"github.com/HP-jh/TarsSecureGuard/internal/policy"
)

// routeRoleFloor 路由声明的最低角色集合。
//
// 由 routes.go 的 guardRoles(...) 在注册期写入（init 阶段单线程，不加锁）；
// 中间件据此把"这条路由开给谁"也纳入同一次决策，不必等请求打进 handler 才知道。
var routeRoleFloor = map[string][]string{}

// declareRoleFloor 注册一条路由的角色下限。同路径重复声明直接覆盖并保留最后一次，
// 但 guardRoles 每个路径只会调用一次；测试会核对声明数与路由数。
func declareRoleFloor(path string, roles []string) {
	if path == "" || len(roles) == 0 {
		return
	}
	routeRoleFloor[path] = append([]string(nil), roles...)
}

// roleFloorFor 返回该路径声明的角色下限（无声明返回 nil = 不额外限制）。
func roleFloorFor(path string) []string {
	return routeRoleFloor[path]
}

// roleInRoles 角色是否在允许集合内。
func roleInRoles(roles []string, role string) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

// authzDecide 唯一的授权判定入口。
//
// floor 为 nil 时只按矩阵判（等价于旧的 policyDecideHTTP）；
// 非 nil 时在矩阵之后再加一道"路由只开给这些角色"的约束。
// 两道都必须通过，语义与合并前"中间件矩阵 + handler 白名单"的交集完全一致。
func authzDecide(id Identity, method, path string, floor []string) policy.Decision {
	okRole, reason := rbacCheck(id, method, path)
	// v5.5.59：管理面细分只做标注，不改判定。只在"写方法"或"被拒"时记一条
	// ADMIN_SCOPE，避免 5 秒轮询的读请求把审计刷满。
	if sc := routeSubClassFor(method, path); sc.Sub != "" && (isWriteMethod(method) || !okRole) {
		verdict := "allow"
		if !okRole {
			verdict = "deny"
		}
		auditLogT("ADMIN_SCOPE", id.Tenant, "", id.Name,
			fmt.Sprintf("sub=%s tier=%s verdict=%s %s %s", sc.Sub, sc.Tier, verdict, method, path))
	}
	if !okRole {
		return policy.Decision{Verdict: policy.Deny, Code: policy.CodeRoleDenied, Reason: reason}
	}
	if len(floor) > 0 && !roleInRoles(floor, id.Role) {
		return policy.Decision{
			Verdict: policy.Deny,
			Code:    policy.CodeRoleDenied,
			Reason:  "该路由仅允许角色 " + strings.Join(floor, "/") + "，当前 " + id.Role,
		}
	}
	return policy.Decision{Verdict: policy.Allow, Code: policy.CodeAllow}
}
