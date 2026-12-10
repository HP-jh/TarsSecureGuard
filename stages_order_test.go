package main

// 请求链顺序断言。这条测试是 v5.5.62 的核心产出：
// 以前 18 个阶段写在同一个函数里，谁前谁后只靠人读；现在用真实请求
// 走一遍链，把实际执行顺序和 internal/defense 的权威表逐项比对。
//
// 顺序属于安全语义：WAF 挪到鉴权之后就等于未鉴权流量先过 WAF 规则，
// 这类改动不会让任何功能测试变红，只会让防护变薄。所以必须单独钉住。

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/HP-jh/TarsSecureGuard/internal/defense"
)

// runChainTrace 走一次真实链路，返回实际执行到的阶段 ID 序列。
func runChainTrace(t *testing.T, req *http.Request) []string {
	t.Helper()
	var got []string
	setStageSink(func(id string) { got = append(got, id) })
	defer setStageSink(nil)
	h := newTestGateway(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return got
}

// 受保护路由：应走完整 18 个阶段，顺序必须与权威表完全一致。
func TestStageOrderMatchesPlan(t *testing.T) {
	onceSink.Lock()
	defer onceSink.Unlock()
	resetIPRep()

	got := runChainTrace(t, authedReq("GET", "/api/stats", m1TestKey))
	want := defense.StageIDs()

	if len(got) != len(want) {
		t.Fatalf("实际走了 %d 个阶段，权威表有 %d 个\n实际：%v\n期望：%v", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("第 %d 阶段顺序不符：实际 %q，权威表 %q\n实际全序：%v", i+1, got[i], want[i], got)
		}
	}
}

// 公开路由：在 L2.public 处短路，前面的顺序仍必须一致（前缀比对）。
func TestStageOrderPublicRoutePrefix(t *testing.T) {
	onceSink.Lock()
	defer onceSink.Unlock()
	resetIPRep()

	got := runChainTrace(t, authedReq("GET", "/", ""))
	if len(got) == 0 {
		t.Fatal("公开路由没记录到任何阶段")
	}
	want := defense.StageIDs()
	for i := range got {
		if i >= len(want) || got[i] != want[i] {
			t.Fatalf("公开路由第 %d 阶段不符：实际 %q\n实际全序：%v", i+1, got[i], got)
		}
	}
	// 短路必须发生在鉴权之前，否则"公开路由放行"这个语义就丢了。
	for _, id := range got {
		if id == "L2.auth" {
			t.Fatalf("公开路由走到了鉴权阶段（应在 L2.public 短路）：%v", got)
		}
	}
}

// 未鉴权请求：必须在 L2.auth 断，且不能走到配额/限流/出站。
func TestStageOrderUnauthorizedStopsAtAuth(t *testing.T) {
	onceSink.Lock()
	defer onceSink.Unlock()
	resetIPRep()

	got := runChainTrace(t, authedReq("GET", "/api/stats", ""))
	if len(got) == 0 || got[len(got)-1] != "L2.auth" {
		t.Fatalf("401 请求应停在 L2.auth，实际：%v", got)
	}
	for _, banned := range []string{"L2.policy", "L2.quota", "L1.ratelimit", "L3.pii"} {
		for _, id := range got {
			if id == banned {
				t.Fatalf("401 请求越过了 %s（鉴权失败后不应继续）：%v", banned, got)
			}
		}
	}
}

// 权威表必须写进矩阵文档：顺序变更 = 安全语义变更，不允许只改代码。
func TestStagePlanDocumented(t *testing.T) {
	b, err := os.ReadFile("docs/DEFAULT_SECURE_MATRIX.md")
	if err != nil {
		t.Fatalf("读矩阵文档失败：%v", err)
	}
	doc := string(b)
	for _, s := range defense.StagePlan {
		if !strings.Contains(doc, s.ID) {
			t.Errorf("矩阵文档缺少阶段 %s（%s）——顺序变更必须同步文档", s.ID, s.Title)
		}
	}
}

// 五层定义必须落在矩阵文档里，防止代码里五层、文档里三层。
func TestLayersDocumented(t *testing.T) {
	b, err := os.ReadFile("docs/DEFAULT_SECURE_MATRIX.md")
	if err != nil {
		t.Fatalf("读矩阵文档失败：%v", err)
	}
	doc := string(b)
	for _, l := range defense.Layers {
		if !strings.Contains(doc, l.ID+" "+l.Name) {
			t.Errorf("矩阵文档缺少层定义 %s %s", l.ID, l.Name)
		}
	}
}
