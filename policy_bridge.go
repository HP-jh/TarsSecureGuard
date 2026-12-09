package main

// policy_bridge.go —— v5.0：把现有五层授权接入统一决策引擎。
//
// 这里不复制各层逻辑，只把它们的返回值翻译成 policy.Decision：
//   - rbac 层：租户角色矩阵（tenant.go rbacCheck）
//   - gatekeeper 层：动作策略（gatekeeper.go gkDecide）
//   - trust 层：命令信任级（internal/shell 的 Preflight 仍在执行器内，记为不适用）
//   - capability 层：能力令牌（capVerify 由执行器校验，HTTP 决策阶段不消费）
//
// 目的只有一个：审计里出现 POLICY_DECIDE 一行，带稳定的 code 与 layer，
// 不再靠中文原因串猜是哪层拒的。

import (
	"fmt"

	"github.com/HP-jh/TarsSecureGuard/internal/policy"
)

// httpPolicyEngine HTTP 请求的决策链：当前只有 rbac 一层真正参与。
// 预留 quota/ratelimit 作为后续 Stage（它们目前有独立的 429 路径与审计，
// 不强行合并，避免改变错误码语义）。
func httpPolicyEngine() *policy.Engine {
	return policy.New(
		policy.Stage{Name: "rbac", Fn: func(in policy.Input) *policy.Decision {
			id, ok := policyIdentityFromInput(in)
			if !ok {
				return &policy.Decision{Verdict: policy.Deny, Code: policy.CodeRoleDenied, Reason: "缺少身份"}
			}
			okRole, reason := rbacCheck(id, in.Method, in.Path)
			// v5.5.59：管理面细分只做标注，不改判定。只在"写方法"或"被拒"时记一条
			// ADMIN_SCOPE，避免 5 秒轮询的读请求把审计刷满。
			if sc := routeSubClassFor(in.Method, in.Path); sc.Sub != "" && (isWriteMethod(in.Method) || !okRole) {
				verdict := "allow"
				if !okRole {
					verdict = "deny"
				}
				auditLogT("ADMIN_SCOPE", id.Tenant, "", id.Name,
					fmt.Sprintf("sub=%s tier=%s verdict=%s %s %s", sc.Sub, sc.Tier, verdict, in.Method, in.Path))
			}
			if !okRole {
				return &policy.Decision{Verdict: policy.Deny, Code: policy.CodeRoleDenied, Reason: reason}
			}
			return &policy.Decision{Verdict: policy.Allow, Code: policy.CodeAllow}
		}},
	)
}

// policyDecideHTTP 供 gatewayMiddleware 使用。
func policyDecideHTTP(id Identity, method, path string) policy.Decision {
	in := policy.Input{
		Action: policy.ActionHTTP, Role: id.Role, Method: method, Path: path,
		Extra: map[string]string{"tenant": id.Tenant, "user": id.Name},
	}
	return httpPolicyEngine().Decide(in)
}

// toolPolicyEngine 工具动作的决策链：
//   - gatekeeper：deny/confirm/allow；
//   - rbac：工具类端点在 HTTP 层已经判过，这里只对 Agent 直调的道具补一道角色检查。
func toolPolicyEngine() *policy.Engine {
	return policy.New(
		policy.Stage{Name: "gatekeeper", Fn: func(in policy.Input) *policy.Decision {
			if in.Action != policy.ActionTool || in.Tool == "" {
				return nil
			}
			v, why := gkDecide(in.Tool, nil)
			switch v {
			case gkDeny:
				return &policy.Decision{Verdict: policy.Deny, Code: policy.CodeGatekeeperDeny, Reason: why}
			case gkConfirm:
				return &policy.Decision{Verdict: policy.NeedConfirm, Code: policy.CodeConfirmRequired, Reason: why}
			default:
				return &policy.Decision{Verdict: policy.Allow, Code: policy.CodeAllow}
			}
		}},
	)
}

// policyDecideTool 在工具真正执行前给出统一结论（执行器内部仍会再判一次，
// 这是刻意的纵深：预检用于早拒与可观测，执行判定用于确认令牌消费）。
func policyDecideTool(id Identity, name string) policy.Decision {
	in := policy.Input{Action: policy.ActionTool, Tool: name, Role: id.Role,
		Extra: map[string]string{"tenant": id.Tenant, "user": id.Name}}
	return toolPolicyEngine().Decide(in)
}

// auditPolicyDecision 落一条统一决策审计。只在 deny/confirm 时写，避免每请求两条。
func auditPolicyDecision(id Identity, in, out string, d policy.Decision) {
	if d.Verdict == policy.Allow {
		return
	}
	auditLogT("POLICY_DECIDE", id.Tenant, "", id.Name,
		fmt.Sprintf("action=%s target=%s %s", in, out, d.String()))
}

// policyIdentityFromInput 从 Extra 还原最小身份（仅用于 rbac 层）。
func policyIdentityFromInput(in policy.Input) (Identity, bool) {
	if in.Extra == nil {
		return Identity{}, false
	}
	tenant := in.Extra["tenant"]
	user := in.Extra["user"]
	if user == "" {
		return Identity{}, false
	}
	// Groups 不参与 rbacCheck 的矩阵判定（组级偏好走路由，不参与权限），
	// 因此这里只还原角色与租户名即可，避免把组信息塞进 Policy 输入。
	return Identity{Name: user, Tenant: tenant, Role: in.Role}, true
}
