package mindmap

import "time"

// NewDocument 创建一张空导图（带根定位节点）。
func NewDocument(name, positioning string) *Document {
	now := time.Now().UTC()
	if name == "" {
		name = "未命名思维导图"
	}
	if positioning == "" {
		positioning = "写下这个项目要去哪里、边界是什么、怎样算完成。"
	}
	doc := &Document{
		SchemaVersion: SchemaVersion, ID: NewID(), Name: name, Positioning: positioning,
		Layers: DefaultLayers(), CreatedAt: now, UpdatedAt: now,
		Edges: []Edge{},
	}
	doc.Nodes = []Node{
		{
			ID: "root", Type: "positioning", Title: "项目定位", Prompt: positioning, Layer: 0,
			Status: "idle", TargetKind: "local", Meta: map[string]string{"persist": "true"},
			UpdatedAt: now,
		},
	}
	Layout(doc)
	return doc
}

// NewStoryTemplate 创建覆盖用户完整故事的默认模板：
// 定位 → 提示词→Agent A → 多智能体协作（多分支并行）→ 自动审计 → 人工路径 A/B →
// 总结 → 沉淀模块 → 基于模块继续开发。
func NewStoryTemplate(name string) *Document {
	if name == "" {
		name = "TSG v5.7 智能编排示范"
	}
	positioning := "用一张可携带的 3D 分层思维导图，把项目定位、提示词、智能体、跨设备协作、自动审计、人工路径选择、总结、模块沉淀和后续开发串成可执行、可追踪、可复用的链路。"
	doc := NewDocument(name, positioning)
	now := doc.CreatedAt
	doc.Description = "默认故事模板：可直接编辑提示词与执行目标，运行到人工决策节点会停下等你选择路径 A 或 B。"
	doc.Nodes[0].Title = "项目定位：TarsSecureGuard v5.7 智能编排"
	doc.Nodes = append(doc.Nodes,
		Node{
			ID: "prompt-a", ParentID: "root", Type: "prompt", Title: "给 Agent A 的提示词",
			Prompt: "你是项目分析智能体。围绕项目定位梳理本轮需求：输出 3-5 个关键步骤、主要风险、需要用户拍板的决策点和验收标准。保持简洁、可执行。",
			Layer:  1, Status: "idle", TargetKind: "local", Target: "default",
			Meta: map[string]string{"role": "planner"}, UpdatedAt: now,
		},
		Node{
			ID: "collab-1", ParentID: "root", Type: "collab", Title: "多智能体协作（并行下发）",
			Prompt: "并行协作：安全、工程、测试三个视角各自给出方案，最终由网关汇总。",
			Layer:  3, Status: "idle", TargetKind: "local",
			Meta: map[string]string{"parallel": "true"}, UpdatedAt: now,
		},
		Node{
			ID: "collab-security", ParentID: "collab-1", Type: "prompt", Title: "安全审计视角",
			Prompt: "从安全审计视角审查当前项目定位与执行方案：列出越权、密钥、数据外泄和绕过风险，以及必须保留的门禁。",
			Layer:  3, Status: "idle", TargetKind: "local", Target: "security-analyst",
			Meta: map[string]string{"option": "", "lens": "security"}, UpdatedAt: now,
		},
		Node{
			ID: "collab-engineer", ParentID: "collab-1", Type: "prompt", Title: "工程实现视角",
			Prompt: "从工程实现视角给出模块拆分、接口边界、数据结构与最小可行实现顺序，指出架构债风险。",
			Layer:  3, Status: "idle", TargetKind: "local", Target: "code-assistant",
			Meta: map[string]string{"lens": "engineering"}, UpdatedAt: now,
		},
		Node{
			ID: "collab-tester", ParentID: "collab-1", Type: "prompt", Title: "测试验收视角",
			Prompt: "从测试验收视角设计用例与门禁：正常链路、暂停恢复、权限拒绝、离线设备、回滚与回归验证。",
			Layer:  3, Status: "idle", TargetKind: "local", Target: "default",
			Meta: map[string]string{"lens": "testing"}, UpdatedAt: now,
		},
		Node{
			ID: "review-1", ParentID: "root", Type: "review", Title: "自动复核与审计",
			Prompt: "你是独立复核智能体。核对上游多智能体产出：指出遗漏、矛盾、不可信假设和高风险点，按严重程度排序，并给出是否允许进入决策的结论。",
			Layer:  4, Status: "idle", TargetKind: "local", Target: "verifier",
			Meta: map[string]string{"role": "auditor"}, UpdatedAt: now,
		},
		Node{
			ID: "choice-1", ParentID: "root", Type: "choice", Title: "人工决策：选择执行路径",
			Prompt: "请根据审计意见选择路径 A（稳妥）或路径 B（扩展）。",
			Layer:  5, Status: "idle", TargetKind: "local",
			Options: []Option{
				{Key: "A", Label: "路径 A：稳妥落地（补测试与回滚）"},
				{Key: "B", Label: "路径 B：扩展并行（更多客户端参与）"},
			},
			UpdatedAt: now,
		},
		Node{
			ID: "branch-a", ParentID: "choice-1", Type: "prompt", Title: "路径 A：稳妥落地",
			Prompt: "按路径 A 执行：只做只读增强与可回滚改动，先补齐测试、备份和验收步骤，输出可执行清单。",
			Layer:  5, Status: "idle", TargetKind: "local", Target: "default",
			Meta: map[string]string{"option": "A"}, UpdatedAt: now,
		},
		Node{
			ID: "branch-b", ParentID: "choice-1", Type: "prompt", Title: "路径 B：扩展并行",
			Prompt: "按路径 B 执行：设计多客户端/多设备并行扩展方案，明确设备分工、心跳观测与风险控制，输出执行清单。",
			Layer:  5, Status: "idle", TargetKind: "local", Target: "default",
			Meta: map[string]string{"option": "B"}, UpdatedAt: now,
		},
		Node{
			ID: "summary-1", ParentID: "root", Type: "summary", Title: "总结",
			Prompt: "汇总项目定位、Agent A 分析、多智能体协作、审计意见与所选路径的结果，形成 1 份简洁总结：结论、关键产出、未决风险、下一步建议。",
			Layer:  6, Status: "idle", TargetKind: "local", Target: "summarizer", UpdatedAt: now,
		},
		Node{
			ID: "module-1", ParentID: "root", Type: "module", Title: "沉淀为可复用模块",
			Prompt: "把本次执行过程沉淀为可复用模块：保留关键提示词、目标分工、审计与路径选择结果，并同步生成网关画布流。",
			Layer:  7, Status: "idle", TargetKind: "local", UpdatedAt: now,
		},
		Node{
			ID: "develop-1", ParentID: "root", Type: "develop", Title: "基于模块继续开发",
			Prompt: "基于上一节点沉淀的模块 {{prev}} 继续开发下一轮迭代：列出新增点、改动范围、验证方式和回滚方案。",
			Layer:  8, Status: "idle", TargetKind: "local", Target: "code-assistant", UpdatedAt: now,
		},
	)
	doc.Edges = []Edge{
		{From: "review-1", To: "choice-1", Label: "审计后决策"},
		{From: "module-1", To: "develop-1", Label: "模块复用"},
		{From: "prompt-a", To: "collab-1", Label: "完成后协作"},
	}
	Layout(doc)
	doc.Normalize()
	return doc
}
