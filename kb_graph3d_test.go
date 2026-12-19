package main

import (
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func kb3dTestEntries() []*KnowledgeEntry {
	now := time.Now()
	return []*KnowledgeEntry{
		{ID: "waf-a", Name: "防火墙 WAF 规则 拦截 攻击", Category: "waf", Tags: []string{"waf", "防火墙", "规则"},
			Content: "防火墙 WAF 拦截 恶意 请求 规则 审计 网关 防护 策略 白名单 黑名单", UpdatedAt: now},
		{ID: "waf-b", Name: "WAF 拦截规则与防火墙审计", Category: "waf", Tags: []string{"waf", "审计", "拦截"},
			Content: "WAF 防火墙 规则 拦截 攻击 请求 审计 网关 安全 策略 日志", UpdatedAt: now.Add(-time.Minute)},
		{ID: "weather-c", Name: "周末赏花与天气", Category: "general", Tags: []string{"生活", "天气"},
			Content: "今天天气 晴朗 适合 公园 赏花 散步 野餐 周末 出游", UpdatedAt: now.Add(-2 * time.Minute)},
	}
}

func kb3dFindNode(g *kbGraph3DResponse, id string) *kbGraph3DNode {
	for i := range g.Nodes {
		if g.Nodes[i].ID == id {
			return &g.Nodes[i]
		}
	}
	return nil
}

func TestKB3DSemanticNeighborsAreCloser(t *testing.T) {
	g := kb3dBuildGraph(kb3dTestEntries(), nil)
	if g.NodeCount != 3 || len(g.Nodes) != 3 {
		t.Fatalf("节点数异常：%+v", g)
	}
	a, b, c := kb3dFindNode(g, "waf-a"), kb3dFindNode(g, "waf-b"), kb3dFindNode(g, "weather-c")
	if a == nil || b == nil || c == nil {
		t.Fatal("缺少测试节点")
	}
	va, vb, vc := kb3dVec{a.X, a.Y, a.Z}, kb3dVec{b.X, b.Y, b.Z}, kb3dVec{c.X, c.Y, c.Z}
	dAB, dAC, dBC := kb3dDist(va, vb), kb3dDist(va, vc), kb3dDist(vb, vc)
	if dAB >= dAC || dAB >= dBC {
		t.Fatalf("语义相近的 WAF 条目应更近：AB=%.3f AC=%.3f BC=%.3f", dAB, dAC, dBC)
	}
	for _, n := range g.Nodes {
		if n.X < -1.001 || n.X > 1.001 || n.Y < -1.001 || n.Y > 1.001 || n.Z < -1.001 || n.Z > 1.001 {
			t.Fatalf("节点 %s 坐标越界：%v,%v,%v", n.ID, n.X, n.Y, n.Z)
		}
	}
	foundEdge := false
	for _, e := range g.Edges {
		if (e.From == "waf-a" && e.To == "waf-b") || (e.From == "waf-b" && e.To == "waf-a") {
			foundEdge = true
			if e.Similarity < 0.15 {
				t.Fatalf("WAF 条目相似度过低：%v", e.Similarity)
			}
		}
	}
	if !foundEdge {
		t.Fatalf("语义相近的 WAF 条目之间应有边：%+v", g.Edges)
	}
	g2 := kb3dBuildGraph(kb3dTestEntries(), nil)
	a2 := kb3dFindNode(g2, "waf-a")
	if a2 == nil || math.Abs(a2.X-a.X) > 1e-6 || math.Abs(a2.Y-a.Y) > 1e-6 || math.Abs(a2.Z-a.Z) > 1e-6 {
		t.Fatalf("同一输入布局应确定：%+v vs %+v", a, a2)
	}
}

func TestKB3DLayoutOverridesPersistAndReset(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TSG_APP_DIR", dir)
	ov := map[string]kb3dVec{"waf-a": {0.8, -0.4, 0.2}}
	if err := kb3dWriteOverrides(ov); err != nil {
		t.Fatalf("写布局失败：%v", err)
	}
	path := filepath.Join(dir, "state", "kb-graph-3d.json")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("布局文件未落盘：%v", err)
	}
	got := kb3dReadOverrides()
	if v, ok := got["waf-a"]; !ok || v != ov["waf-a"] {
		t.Fatalf("读回覆盖坐标不一致：%+v", got)
	}
	g := kb3dBuildGraph(kb3dTestEntries(), got)
	a := kb3dFindNode(g, "waf-a")
	if a == nil || !a.Custom || a.X != 0.8 || a.Y != -0.4 || a.Z != 0.2 {
		t.Fatalf("覆盖坐标未生效：%+v", a)
	}
	if g.CustomCount != 1 {
		t.Fatalf("CustomCount=%d，期望 1", g.CustomCount)
	}
	if err := kb3dWriteOverrides(map[string]kb3dVec{}); err != nil {
		t.Fatalf("重置布局失败：%v", err)
	}
	if len(kb3dReadOverrides()) != 0 {
		t.Fatal("重置后仍有覆盖坐标")
	}
}
