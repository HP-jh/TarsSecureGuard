package main

// 三条授权轨合并（v5.5.74）的回归门禁。
//
// 合并把 requireRole / rbacCheck / policyDecideHTTP 收成一个 authzDecide。
// 这类重构最大的风险不是编译失败，而是"某条路由的角色下限悄悄丢了"：
// 代码照样跑，权限却悄悄放宽。下面三条测试分别盯：
//   1. 每条带角色下限的路由都真的注册了、也进了自动生成的接口清单；
//   2. 中间件的结论与 handler 入口的结论不可能不一致（同一函数 + 同一份下限）；
//   3. 下限确实收紧了中间件：矩阵放行但下限不放行的角色，必须被拒。

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

var authzTestRoles = []string{
	"", "viewer", "user", "readonly", "admin", "global_admin",
	"global_auditor", "auditor", "team_lead", "agent", "verifier",
}

func registerAllRoutesForAuthzTest(t *testing.T) {
	t.Helper()
	if len(routeRoleFloor) > 0 {
		return
	}
	registerRoutes(http.NewServeMux())
}

// 1) 角色下限必须注册到真实存在的路由上，且出现在自动生成的接口清单里。
func TestAuthzRoleFloorCoversRegisteredRoutes(t *testing.T) {
	registerAllRoutesForAuthzTest(t)
	if len(routeRoleFloor) < 11 {
		t.Fatalf("只登记了 %d 条角色下限，routes.go 里应有 11 条（少于这个数说明有路由漏了 guardRoles）", len(routeRoleFloor))
	}
	idx, err := os.ReadFile("docs/API_ROUTES.md")
	if err != nil {
		t.Fatalf("读 docs/API_ROUTES.md 失败：%v", err)
	}
	for path, roles := range routeRoleFloor {
		if len(roles) == 0 {
			t.Errorf("%s 登记了空角色下限（等于不限制）", path)
		}
		if !strings.Contains(string(idx), path) {
			t.Errorf("%s 不在 docs/API_ROUTES.md 里（路由索引与代码已漂移）", path)
		}
	}
}

// 2) 同一输入下，中间件结论（policyDecideHTTP）与 handler 入口结论（authzDecide）
// 必须逐格相同——这是"合并成单一函数"的可执行定义。
func TestAuthzMiddlewareMatchesHandlerGate(t *testing.T) {
	registerAllRoutesForAuthzTest(t)
	if len(routeRoleFloor) == 0 {
		t.Fatal("角色下限为空，测试前置条件不成立")
	}
	for path, floor := range routeRoleFloor {
		for _, role := range authzTestRoles {
			id := Identity{Name: "u", Role: role, Tenant: "default"}
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				mw := policyDecideHTTP(id, method, path)
				hd := authzDecide(id, method, path, floor)
				if mw.Allowed() != hd.Allowed() {
					t.Errorf("%s %s role=%q：中间件=%v handler=%v（两层结论不一致）",
						method, path, role, mw.Allowed(), hd.Allowed())
				}
			}
		}
	}
}

//  3. 下限必须真正收紧中间件：矩阵允许、但不在角色下限里的角色，现在要被拦。
//     合并前这些请求会穿过中间件（策略审计记 allow），直到 handler 才被拒。
func TestAuthzRoleFloorDeniesAtMiddleware(t *testing.T) {
	registerAllRoutesForAuthzTest(t)
	checked := 0
	for path, floor := range routeRoleFloor {
		for _, role := range authzTestRoles {
			matrixOK, _ := rbacCheck(Identity{Name: "u", Role: role, Tenant: "default"}, http.MethodGet, path)
			if !matrixOK || roleInRoles(floor, role) {
				continue
			}
			// 矩阵放行、下限不放行：必须拒，且原因要能看出是路由下限拦的。
			d := policyDecideHTTP(Identity{Name: "u", Role: role, Tenant: "default"}, http.MethodGet, path)
			if d.Allowed() {
				t.Errorf("%s role=%q 穿过中间件（矩阵放行、下限不放行，应在此拒绝）", path, role)
			}
			if !strings.Contains(d.Reason, "该路由仅允许角色") {
				t.Errorf("%s role=%q 拒绝原因不是路由下限：%q", path, role, d.Reason)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("没有找到任何'矩阵放行但下限拒绝'的组合，测试实际上没验证到东西（下限可能全部宽于矩阵）")
	}
}

//  4. 静态防回退：routes.go 里带字面路径的角色守卫必须走 guardRoles，
//     不许再出现 `HandleFunc("/api/...", requireRole(...))` 这种只挂 handler 的写法，
//     否则中间件看不到下限，两层又会分叉。
func TestAuthzRouteGuardsUseGuardRoles(t *testing.T) {
	b, err := os.ReadFile("routes.go")
	if err != nil {
		t.Fatalf("读 routes.go 失败：%v", err)
	}
	for i, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, `", requireRole(`) {
			t.Errorf("routes.go:%d 仍在 HandleFunc 里直接挂 requireRole（应改为 guardRoles(\"路径\", …)）：%s",
				i+1, strings.TrimSpace(line))
		}
	}
}
