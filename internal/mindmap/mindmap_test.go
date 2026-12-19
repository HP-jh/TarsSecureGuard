package mindmap

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentMindmapStoryTemplateValid(t *testing.T) {
	doc := NewStoryTemplate("示例")
	v := Validate(doc)
	if !v.OK {
		t.Fatalf("默认故事模板校验失败: %v", v.Errors)
	}
	if len(doc.Nodes) < 10 {
		t.Fatalf("模板节点过少: %d", len(doc.Nodes))
	}
	for _, layer := range []int{0, 1, 3, 4, 5, 6, 7, 8} {
		found := false
		for _, n := range doc.Nodes {
			if n.Layer == layer {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("模板缺少第 %d 层节点", layer)
		}
	}
	root := doc.Root()
	if root == nil || root.Type != "positioning" || root.Layer != 0 {
		t.Fatalf("根节点应为第 0 层项目定位: %+v", root)
	}
	rt := &RunState{Status: "waiting_choice", PendingChoice: &PendingChoice{
		NodeID: "choice-1", Title: "人工决策", Options: []Option{{Key: "A", Label: "路径 A"}, {Key: "B", Label: "路径 B"}},
	}}
	ctx := BuildContext(doc, rt, ContextOptions{Format: "markdown", IncludeRuns: true})
	for _, want := range []string{"项目定位", "Agent A", "多智能体协作", "自动复核", "路径 A", "路径 B", "沉淀为可复用模块", "等待人工决策"} {
		if !strings.Contains(ctx, want) {
			t.Errorf("上下文缺少 %q", want)
		}
	}
	js := BuildContext(doc, rt, ContextOptions{Format: "json"})
	if !strings.Contains(js, `"mindmapId"`) || !strings.Contains(js, `"pendingChoice"`) {
		t.Errorf("JSON 上下文缺字段: %s", js[:minInt(len(js), 200)])
	}
}

func TestAgentMindmapLayoutDeterministicAndPinned(t *testing.T) {
	doc := NewStoryTemplate("布局")
	doc.Nodes[1].Pinned = true
	doc.Nodes[1].X, doc.Nodes[1].Y, doc.Nodes[1].Z = 12, 34, 56
	Layout(doc)
	if doc.Nodes[1].X != 12 || doc.Nodes[1].Y != 34 || doc.Nodes[1].Z != 56 {
		t.Errorf("固定节点坐标被覆盖: %+v", doc.Nodes[1])
	}
	first := doc.NodeByID("collab-1")
	Layout(doc)
	second := doc.NodeByID("collab-1")
	if first.X != second.X || first.Y != second.Y || first.Z != second.Z {
		t.Errorf("布局不确定: %+v vs %+v", first, second)
	}
	if first.Z <= first.Y/2 && first.Layer == 3 {
		t.Errorf("3D 层深未体现: %+v", first)
	}
}

func TestAgentMindmapValidationRejectsBadDocs(t *testing.T) {
	if v := Validate(nil); v.OK {
		t.Fatal("nil 文档应校验失败")
	}
	doc := NewStoryTemplate("校验")
	doc.Nodes = append(doc.Nodes, Node{ID: "root2", Type: "positioning", Title: "第二个根", Layer: 0, TargetKind: "local"})
	if v := Validate(doc); v.OK || !containsSub(v.Errors, "根节点") {
		t.Errorf("双根节点应被拒绝: %+v", v.Errors)
	}
	doc = NewStoryTemplate("环")
	doc.Nodes[0].ParentID = "develop-1"
	if v := Validate(doc); v.OK || !containsSub(v.Errors, "环") {
		t.Errorf("父子环应被拒绝: %+v", v.Errors)
	}
	doc = NewStoryTemplate("坏选择")
	doc.Nodes[doc.NodeIndex("choice-1")].Options = []Option{{Key: "A", Label: "只有一条"}}
	if v := Validate(doc); v.OK {
		t.Error("选项不足的决策节点应被拒绝")
	}
	doc = NewStoryTemplate("坏类型")
	doc.Nodes[1].Type = "unknown"
	if v := Validate(doc); v.OK {
		t.Error("未知节点类型应被拒绝")
	}
	doc = NewStoryTemplate("超长")
	doc.Nodes[1].Prompt = strings.Repeat("长", MaxPrompt+1)
	if v := Validate(doc); v.OK {
		t.Error("超长提示词应被拒绝")
	}
}

func TestAgentMindmapStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(dir)
	doc := NewStoryTemplate("存储")
	doc.Nodes[1].X, doc.Nodes[1].Y, doc.Nodes[1].Z, doc.Nodes[1].Pinned = 99, 88, 77, true
	if err := store.Save(doc); err != nil {
		t.Fatalf("保存失败: %v", err)
	}
	if doc.Version != 1 {
		t.Errorf("版本应递增到 1: %d", doc.Version)
	}
	loaded, err := store.Load(doc.ID)
	if err != nil {
		t.Fatalf("读取失败: %v", err)
	}
	if loaded.Name != "存储" || loaded.Version != 1 || loaded.Nodes[1].X != 99 {
		t.Errorf("读取内容不一致: %+v", loaded.Nodes[1])
	}
	list, err := store.List()
	if err != nil || len(list) != 1 || list[0].ID != doc.ID {
		t.Fatalf("列表异常: %v %+v", err, list)
	}
	rt := &RunState{MapID: doc.ID, RunID: "r1", Status: "running", Queue: []string{"root"}}
	if err := store.SaveRuntime(doc.ID, rt); err != nil {
		t.Fatalf("保存运行态失败: %v", err)
	}
	got, err := store.LoadRuntime(doc.ID)
	if err != nil || got == nil || got.RunID != "r1" {
		t.Fatalf("运行态读取异常: %v %+v", err, got)
	}
	if _, err := store.Load("../config"); !errors.Is(err, ErrInvalid) {
		t.Errorf("路径穿越应返回 ErrInvalid: %v", err)
	}
	if err := store.Delete(doc.ID); err != nil {
		t.Fatalf("删除失败: %v", err)
	}
	if _, err := store.Load(doc.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("删除后应 NotFound: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, doc.ID+".runtime.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("运行态文件未删除: %v", err)
	}
}

func TestAgentMindmapContextTruncates(t *testing.T) {
	doc := NewStoryTemplate("截断")
	doc.Nodes[1].Prompt = strings.Repeat("很长", 3000)
	out := BuildContext(doc, nil, ContextOptions{MaxRunes: 500, OutputRunes: 100})
	if len([]rune(out)) > 520 {
		t.Errorf("上下文未按 maxRunes 截断: %d", len([]rune(out)))
	}
	if !strings.Contains(out, "已截断") {
		t.Error("截断应带标记")
	}
}

func containsSub(list []string, sub string) bool {
	for _, s := range list {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
