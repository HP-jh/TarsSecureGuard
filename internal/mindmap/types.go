// Package mindmap 实现 TarsSecureGuard v5.7.0 的 3D 分层思维导图领域模型。
//
// 本包不依赖根包：模型、校验、布局、文件存储、模板与上下文导出均可独立测试。
// 文件是独立可携带的 .mindmap.json；运行态单独保存在 .runtime.json。
package mindmap

import "time"

const (
	SchemaVersion = 1
	MaxNodes      = 128
	MaxEdges      = 256
	MaxLayers     = 9
	MaxIDLen      = 48
	MaxNameRunes  = 120
	MaxTitleRunes = 120
	MaxPrompt     = 8000
	MaxOutput     = 12000
	MaxDocBytes   = 2 << 20
	MaxEvents     = 500
)

// LayerDef 是 3D 分层的语义声明（layer 0 在最上方，逐层向下/向深处展开）。
type LayerDef struct {
	Index int    `json:"index"`
	Key   string `json:"key"`
	Name  string `json:"name"`
	Hint  string `json:"hint,omitempty"`
}

// DefaultLayers 返回固定 9 层语义。
func DefaultLayers() []LayerDef {
	return []LayerDef{
		{Index: 0, Key: "positioning", Name: "项目定位", Hint: "最上层：目标、边界与验收"},
		{Index: 1, Key: "prompt", Name: "提示词与任务", Hint: "给单个智能体的提示词"},
		{Index: 2, Key: "agent", Name: "智能体与客户端", Hint: "执行者与设备归属"},
		{Index: 3, Key: "collab", Name: "多智能体协作", Hint: "同一界面多分支并行"},
		{Index: 4, Key: "review", Name: "复核与审计", Hint: "自动交给下一智能体核对"},
		{Index: 5, Key: "choice", Name: "人工决策", Hint: "停下来由人选择路径 A/B"},
		{Index: 6, Key: "summary", Name: "总结", Hint: "汇总过程与结论"},
		{Index: 7, Key: "module", Name: "模块沉淀", Hint: "沉淀为可复用模块"},
		{Index: 8, Key: "develop", Name: "后续开发", Hint: "基于模块继续迭代"},
	}
}

// Option 是 decision 节点的可选路径。
type Option struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

// Node 是导图节点。Type 决定运行时行为。
type Node struct {
	ID         string            `json:"id"`
	ParentID   string            `json:"parentId,omitempty"`
	Type       string            `json:"type"`
	Title      string            `json:"title"`
	Prompt     string            `json:"prompt,omitempty"`
	Layer      int               `json:"layer"`
	X          float64           `json:"x"`
	Y          float64           `json:"y"`
	Z          float64           `json:"z"`
	Pinned     bool              `json:"pinned,omitempty"`
	Status     string            `json:"status"`
	TargetKind string            `json:"targetKind,omitempty"` // local | bridge | client | kb
	Target     string            `json:"target,omitempty"`
	Runtime    string            `json:"runtime,omitempty"`
	Skill      string            `json:"skill,omitempty"`
	Mode       string            `json:"mode,omitempty"`
	Options    []Option          `json:"options,omitempty"`
	Selected   string            `json:"selected,omitempty"`
	Output     string            `json:"output,omitempty"`
	Error      string            `json:"error,omitempty"`
	ModuleID   string            `json:"moduleId,omitempty"`
	KBDocID    string            `json:"kbDocId,omitempty"`
	Meta       map[string]string `json:"meta,omitempty"`
	UpdatedAt  time.Time         `json:"updatedAt,omitempty"`
}

// Edge 是跨链标注（父子树由 ParentID 表达，Edges 只补额外关系）。
type Edge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label,omitempty"`
}

// Document 是独立 .mindmap.json 文件内容。
type Document struct {
	SchemaVersion int        `json:"schemaVersion"`
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Positioning   string     `json:"positioning"`
	Description   string     `json:"description,omitempty"`
	Version       int        `json:"version"`
	Layers        []LayerDef `json:"layers"`
	Nodes         []Node     `json:"nodes"`
	Edges         []Edge     `json:"edges"`
	CreatedAt     time.Time  `json:"createdAt"`
	UpdatedAt     time.Time  `json:"updatedAt"`
}

// Validation 是校验结果（与画布校验字段风格一致）。
type Validation struct {
	OK        bool     `json:"ok"`
	Errors    []string `json:"errors,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
	NodeCount int      `json:"nodeCount"`
	EdgeCount int      `json:"edgeCount"`
}

// Event 是一次运行事件（时间线展示与智能体上下文共用）。
type Event struct {
	Seq        int       `json:"seq"`
	Time       time.Time `json:"time"`
	Type       string    `json:"type"`
	NodeID     string    `json:"nodeId,omitempty"`
	Title      string    `json:"title,omitempty"`
	Status     string    `json:"status,omitempty"`
	Message    string    `json:"message,omitempty"`
	DurationMs int64     `json:"durationMs,omitempty"`
}

// PendingChoice 是等待人工选择的决策状态。
type PendingChoice struct {
	NodeID    string    `json:"nodeId"`
	Title     string    `json:"title"`
	Options   []Option  `json:"options"`
	RunID     string    `json:"runId"`
	CreatedAt time.Time `json:"createdAt"`
}

// RunState 是单独持久化的运行态。
type RunState struct {
	RunID         string         `json:"runId,omitempty"`
	MapID         string         `json:"mapId"`
	Status        string         `json:"status"` // idle | running | waiting_choice | done | failed
	CurrentNode   string         `json:"currentNode,omitempty"`
	Queue         []string       `json:"queue,omitempty"`
	StartedAt     time.Time      `json:"startedAt,omitempty"`
	FinishedAt    time.Time      `json:"finishedAt,omitempty"`
	Events        []Event        `json:"events,omitempty"`
	PendingChoice *PendingChoice `json:"pendingChoice,omitempty"`
	LastError     string         `json:"lastError,omitempty"`
	Output        string         `json:"output,omitempty"`
	Model         string         `json:"model,omitempty"`
	Persona       string         `json:"persona,omitempty"`
}

// Summary 是列表页使用的轻量摘要。
type Summary struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Positioning string    `json:"positioning,omitempty"`
	Version     int       `json:"version"`
	NodeCount   int       `json:"nodeCount"`
	UpdatedAt   time.Time `json:"updatedAt"`
	Runtime     string    `json:"runtime,omitempty"`
}

// NodeByID 查找节点（返回副本）。
func (d *Document) NodeByID(id string) *Node {
	for i := range d.Nodes {
		if d.Nodes[i].ID == id {
			cp := d.Nodes[i]
			return &cp
		}
	}
	return nil
}

// NodeIndex 返回节点下标，找不到为 -1。
func (d *Document) NodeIndex(id string) int {
	for i := range d.Nodes {
		if d.Nodes[i].ID == id {
			return i
		}
	}
	return -1
}

// Root 返回唯一根节点（无 ParentID 的第一个节点）。
func (d *Document) Root() *Node {
	for i := range d.Nodes {
		if d.Nodes[i].ParentID == "" {
			cp := d.Nodes[i]
			return &cp
		}
	}
	return nil
}

// ChildrenOf 按文档顺序返回某节点的直接子节点 ID。
func (d *Document) ChildrenOf(parentID string) []string {
	out := make([]string, 0)
	for _, n := range d.Nodes {
		if n.ParentID == parentID {
			out = append(out, n.ID)
		}
	}
	return out
}

// LayerName 返回层语义名。
func LayerName(idx int) string {
	for _, l := range DefaultLayers() {
		if l.Index == idx {
			return l.Name
		}
	}
	return "其他"
}
