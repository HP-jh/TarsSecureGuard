package main

// 鉴权一致性（v5.5.65）。
//
// 仓库里存在三条授权路径：`requireRole(...)` 直接挂在路由上、`rbacCheck`（角色矩阵）、
// 以及统一入口 `policyDecideHTTP`。目前它们结论一致，但没有任何机制保证这一点——
// 只要有人在 routes.go 里给某个管理路由挂了一个过宽的角色，或矩阵里多开一格，
// 就会出现"绕过统一策略"的暗门，而功能测试全绿。
//
// 这条测试把 routes.go 里所有 /api/admin 路由抽出来，用统一入口逐个判一遍：
//   1. viewer 对任何管理路由都必须被拒（读写都拒）；
//   2. 空角色必须被拒；
//   3. 每个管理路由至少要有一个角色能进（否则接口是死的，等于文档撒谎）。
// 这是"三轨收口"的第一步：先证明它们今天一致，再谈合并。

import (
	"net/http"
	"os"
	"regexp"
	"sort"
	"testing"
)

var adminRouteRe = regexp.MustCompile(`"(/api/admin/[A-Za-z0-9_\-/]+)"`)

func adminRoutesFromSource(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile("routes.go")
	if err != nil {
		t.Fatalf("读 routes.go 失败：%v", err)
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range adminRouteRe.FindAllStringSubmatch(string(b), -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	sort.Strings(out)
	if len(out) < 50 {
		t.Fatalf("只抽到 %d 条管理路由，抽取规则可能失效（应 >50）", len(out))
	}
	return out
}

func TestAdminRoutesDenyLowPrivilege(t *testing.T) {
	routes := adminRoutesFromSource(t)
	viewer := Identity{Name: "viewer", Role: "viewer", Tenant: "default"}
	anon := Identity{Name: "", Role: "", Tenant: "default"}

	for _, p := range routes {
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
			if d := policyDecideHTTP(viewer, method, p); d.Allowed() {
				t.Errorf("%s %s 被 viewer 放行（管理面越权）", method, p)
			}
			if d := policyDecideHTTP(anon, method, p); d.Allowed() {
				t.Errorf("%s %s 被空角色放行（未鉴权即可进管理面）", method, p)
			}
		}
	}
}

// 每个管理路由都必须能被至少一个内置角色进入，否则就是"注册了但没人能用"。
func TestAdminRoutesReachableBySomeRole(t *testing.T) {
	routes := adminRoutesFromSource(t)
	roles := []string{"admin", "global_admin", "global_auditor", "operator"}
	for _, p := range routes {
		reachable := false
		for _, role := range roles {
			id := Identity{Name: role, Role: role, Tenant: "default", Global: role == "global_admin"}
			if d := policyDecideHTTP(id, http.MethodGet, p); d.Allowed() {
				reachable = true
				break
			}
		}
		if !reachable {
			t.Errorf("%s 对所有内置角色都不可达（接口是死的）", p)
		}
	}
}

// global_admin 必须是超集：它进不去的管理路由，等于没有管理员能操作。
func TestGlobalAdminCanReachAdminRoutes(t *testing.T) {
	routes := adminRoutesFromSource(t)
	root := Identity{Name: "root", Role: "global_admin", Tenant: "*", Global: true}
	for _, p := range routes {
		if d := policyDecideHTTP(root, http.MethodGet, p); !d.Allowed() {
			t.Errorf("global_admin 被拒：%s（%s）", p, d.Reason)
		}
	}
}

// 拒绝必须带稳定 code，否则审计里只能看到中文原因，无法按机器聚合。
func TestPolicyDenyCarriesCode(t *testing.T) {
	viewer := Identity{Name: "v", Role: "viewer", Tenant: "default"}
	d := policyDecideHTTP(viewer, http.MethodPost, "/api/admin/config")
	if d.Allowed() {
		t.Fatal("前置条件不成立：viewer 不该能改配置")
	}
	if d.Code == "" {
		t.Fatal("拒绝结论没有 code（审计无法聚合）")
	}
	if d.Reason == "" {
		t.Fatal("拒绝结论没有原因（用户看不懂为什么被拒）")
	}
}
