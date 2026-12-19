package mindmap

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

var allowedNodeTypes = map[string]bool{
	"positioning": true, "prompt": true, "agent": true, "collab": true,
	"review": true, "choice": true, "summary": true, "module": true,
	"develop": true, "kb": true, "note": true,
}

var allowedTargetKinds = map[string]bool{"": true, "local": true, "bridge": true, "client": true, "kb": true}

// IsSafeID 校验导图/节点 ID 白名单（字母数字 - _，最长 48）。
func IsSafeID(s string) bool {
	if s == "" || len(s) > MaxIDLen {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

// NewID 生成安全的导图 ID。
func NewID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err == nil {
		return "mm-" + hex.EncodeToString(b)
	}
	return "mm-" + fmt.Sprintf("%x", time.Now().UnixNano())
}

// DefaultLayerFor 按节点类型给出默认层。
func DefaultLayerFor(typ, parentType string) int {
	switch typ {
	case "positioning":
		return 0
	case "collab":
		return 3
	case "review":
		return 4
	case "choice":
		return 5
	case "summary":
		return 6
	case "module":
		return 7
	case "develop":
		return 8
	case "prompt":
		if parentType == "collab" {
			return 3
		}
		return 1
	case "agent":
		return 2
	default:
		return 1
	}
}

// Normalize 清理空白、补默认时间/层/状态/目标类型。不改变已有业务语义。
func (d *Document) Normalize() {
	now := time.Now().UTC()
	if d.SchemaVersion == 0 {
		d.SchemaVersion = SchemaVersion
	}
	if d.ID == "" {
		d.ID = NewID()
	}
	d.Name = strings.TrimSpace(d.Name)
	d.Positioning = strings.TrimSpace(d.Positioning)
	if len(d.Layers) != MaxLayers {
		d.Layers = DefaultLayers()
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = now
	}
	if d.Edges == nil {
		d.Edges = []Edge{}
	}
	parentType := map[string]string{}
	for i := range d.Nodes {
		parentType[d.Nodes[i].ID] = d.Nodes[i].Type
	}
	for i := range d.Nodes {
		n := &d.Nodes[i]
		n.ID = strings.TrimSpace(n.ID)
		n.ParentID = strings.TrimSpace(n.ParentID)
		n.Type = strings.ToLower(strings.TrimSpace(n.Type))
		n.Title = strings.TrimSpace(n.Title)
		n.TargetKind = strings.ToLower(strings.TrimSpace(n.TargetKind))
		if n.TargetKind == "" {
			n.TargetKind = "local"
		}
		n.Mode = strings.ToLower(strings.TrimSpace(n.Mode))
		if n.Status == "" {
			n.Status = "idle"
		}
		if n.UpdatedAt.IsZero() {
			n.UpdatedAt = now
		}
		if n.Prompt == "" && n.Type == "positioning" {
			n.Prompt = d.Positioning
		}
		if n.Type == "choice" && len(n.Options) == 0 {
			n.Options = []Option{{Key: "A", Label: "路径 A"}, {Key: "B", Label: "路径 B"}}
		}
		for j := range n.Options {
			n.Options[j].Key = strings.TrimSpace(n.Options[j].Key)
			n.Options[j].Label = strings.TrimSpace(n.Options[j].Label)
		}
	}
}

// Validate 返回完整校验结果；不修改文档。
func Validate(doc *Document) Validation {
	if doc == nil {
		return Validation{OK: false, Errors: []string{"导图为空"}}
	}
	v := Validation{NodeCount: len(doc.Nodes), EdgeCount: len(doc.Edges)}
	addErr := func(msg string) { v.Errors = append(v.Errors, msg) }
	addWarn := func(msg string) { v.Warnings = append(v.Warnings, msg) }
	if doc.SchemaVersion != 0 && doc.SchemaVersion != SchemaVersion {
		addErr(fmt.Sprintf("不支持的 schemaVersion: %d", doc.SchemaVersion))
	}
	if doc.ID != "" && !IsSafeID(doc.ID) {
		addErr("导图 ID 只能包含字母/数字/-/_，最长 48 字符")
	}
	if doc.Name == "" || runeLen(doc.Name) > MaxNameRunes {
		addErr("导图名称必填且不超过 120 字")
	}
	if runeLen(doc.Positioning) > 4000 {
		addErr("项目定位不超过 4000 字")
	}
	if len(doc.Nodes) == 0 {
		addErr("导图至少需要 1 个节点")
	}
	if len(doc.Nodes) > MaxNodes {
		addErr(fmt.Sprintf("节点数超过上限 %d", MaxNodes))
	}
	if len(doc.Edges) > MaxEdges {
		addErr(fmt.Sprintf("连线数超过上限 %d", MaxEdges))
	}
	byID := map[string]int{}
	roots := 0
	for i, n := range doc.Nodes {
		if !IsSafeID(n.ID) {
			addErr(fmt.Sprintf("第 %d 个节点 ID 非法", i+1))
			continue
		}
		if _, dup := byID[n.ID]; dup {
			addErr("节点 ID 重复: " + n.ID)
			continue
		}
		byID[n.ID] = i
		if !allowedNodeTypes[n.Type] {
			addErr("节点 " + n.ID + " 类型不支持: " + n.Type)
		}
		if n.Title == "" || runeLen(n.Title) > MaxTitleRunes {
			addErr("节点 " + n.ID + " 标题必填且不超过 120 字")
		}
		if runeLen(n.Prompt) > MaxPrompt {
			addErr("节点 " + n.ID + " 提示词超过 8000 字")
		}
		if n.Layer < 0 || n.Layer >= MaxLayers {
			addErr("节点 " + n.ID + " 层级需在 0-8 之间")
		}
		if !allowedTargetKinds[n.TargetKind] {
			addErr("节点 " + n.ID + " 目标类型不支持: " + n.TargetKind)
		}
		if len(n.Prompt) > 0 && strings.ContainsRune(n.Prompt, 0) {
			addErr("节点 " + n.ID + " 提示词含非法控制字符")
		}
		if n.ParentID == "" {
			roots++
		} else if n.ParentID == n.ID {
			addErr("节点 " + n.ID + " 不能以自己为父节点")
		} else if _, ok := byID[n.ParentID]; !ok {
			// 父节点可能在本节点之后定义，稍后统一检查
		}
		if n.Type == "choice" {
			if len(n.Options) < 2 {
				addErr("决策节点 " + n.ID + " 至少需要 2 个选项")
			}
			seenOpt := map[string]bool{}
			for _, opt := range n.Options {
				if strings.TrimSpace(opt.Key) == "" || strings.TrimSpace(opt.Label) == "" {
					addErr("决策节点 " + n.ID + " 的选项 key 与 label 必填")
				}
				if seenOpt[opt.Key] {
					addErr("决策节点 " + n.ID + " 选项重复: " + opt.Key)
				}
				seenOpt[opt.Key] = true
			}
			if n.Selected != "" && !seenOpt[n.Selected] {
				addErr("决策节点 " + n.ID + " 的 selected 不在选项中")
			}
		}
		if len(n.Options) > 8 {
			addErr("节点 " + n.ID + " 选项超过 8 个")
		}
	}
	if len(doc.Nodes) > 0 && roots != 1 {
		addErr(fmt.Sprintf("导图必须且只能有 1 个根节点（当前 %d 个）", roots))
	}
	// 父节点存在性与环检测
	const (
		white = 0
		gray  = 1
		black = 2
	)
	color := map[string]int{}
	var visit func(id string) bool
	visit = func(id string) bool {
		color[id] = gray
		idx, ok := byID[id]
		if ok {
			p := doc.Nodes[idx].ParentID
			if p != "" {
				if _, pok := byID[p]; !pok {
					addErr("节点 " + id + " 的父节点不存在: " + p)
				} else {
					if color[p] == gray {
						return true
					}
					if color[p] == white {
						if visit(p) {
							return true
						}
					}
				}
			}
		}
		color[id] = black
		return false
	}
	for id := range byID {
		if color[id] == white {
			if visit(id) {
				addErr("父子关系存在环")
				break
			}
		}
	}
	edgeSeen := map[string]bool{}
	for i, e := range doc.Edges {
		if _, ok := byID[e.From]; !ok {
			addErr(fmt.Sprintf("第 %d 条连线起点不存在: %s", i+1, e.From))
			continue
		}
		if _, ok := byID[e.To]; !ok {
			addErr(fmt.Sprintf("第 %d 条连线终点不存在: %s", i+1, e.To))
			continue
		}
		if e.From == e.To {
			addErr("连线不能指向自己: " + e.From)
		}
		if runeLen(e.Label) > 60 {
			addErr("连线标签不超过 60 字")
		}
		k := e.From + "\x00" + e.To
		if edgeSeen[k] {
			addWarn("存在重复连线: " + e.From + " -> " + e.To)
		}
		edgeSeen[k] = true
	}
	// choice 分支：子节点 meta.option 应对应选项 key
	for _, n := range doc.Nodes {
		if n.Type != "choice" {
			continue
		}
		branches := map[string]bool{}
		for _, c := range doc.Nodes {
			if c.ParentID == n.ID {
				k := c.Meta["option"]
				if k != "" {
					branches[k] = true
				}
			}
		}
		for _, opt := range n.Options {
			if !branches[opt.Key] {
				addWarn("决策节点 " + n.ID + " 的选项 " + opt.Key + " 没有对应子分支")
			}
		}
	}
	v.OK = len(v.Errors) == 0
	return v
}

// InferLayer 在 Normalize 后按父类型修正空层（Layer 默认 -1 时调用）。
func (d *Document) InferLayer() {
	byID := map[string]Node{}
	for _, n := range d.Nodes {
		byID[n.ID] = n
	}
	for i := range d.Nodes {
		if d.Nodes[i].Layer >= 0 && d.Nodes[i].Layer != 0 {
			continue
		}
		if d.Nodes[i].Type == "positioning" || d.Nodes[i].ParentID == "" {
			d.Nodes[i].Layer = 0
			continue
		}
		pt := byID[d.Nodes[i].ParentID].Type
		d.Nodes[i].Layer = DefaultLayerFor(d.Nodes[i].Type, pt)
	}
}

func runeLen(s string) int { return len([]rune(s)) }
