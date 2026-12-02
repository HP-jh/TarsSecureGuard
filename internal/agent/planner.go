package agent

// planner.go —— 三种计划来源：手工、模板、模型。
//
// 关键取舍：模型只是"另一种计划来源"，不是必需品。
// 模板计划覆盖日常巡检，手工计划覆盖临时任务，两者都不需要任何后端。
// 模型生成的计划同样要过 Validate，且执行时逐步过闸门——模型没有额外权限。

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Request 规划请求。三个来源互斥，优先级：Manual > Template > LLM。
type Request struct {
	ManualSteps []Step `json:"steps,omitempty"`
	Template    string `json:"template,omitempty"`
}

// Planner 计划来源接口。
type Planner interface {
	Name() string
	Plan(goal string, req Request) (*Plan, error)
}

// ManualPlanner 手工计划：调用方直接给出步骤。
// 适合"人已经想清楚要做什么"，也是没有模型时的主力入口。
type ManualPlanner struct{}

func (ManualPlanner) Name() string { return "manual" }

func (ManualPlanner) Plan(goal string, req Request) (*Plan, error) {
	if len(req.ManualSteps) == 0 {
		return nil, fmt.Errorf("手工计划没有步骤")
	}
	p := &Plan{ID: NewID(), Goal: goal, Planner: "manual", Steps: req.ManualSteps, CreatedAt: time.Now()}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// Template 内置巡检模板。模板只用 check 与 note，天然无写操作。
type Template struct {
	Key    string `json:"key"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Steps  []Step `json:"steps"`
}

// Templates 内置模板清单（顺序稳定，便于前端渲染）。
var Templates = []Template{
	{
		Key:    "health.daily",
		Title:  "每日健康巡检",
		Detail: "磁盘/内存 + 模块拓扑 + 语义护栏状态，只读三步",
		Steps: []Step{
			{ID: "s1", Kind: KindCheck, Check: "platform.resources", Title: "系统资源快照"},
			{ID: "s2", Kind: KindCheck, Check: "modules.state", Title: "模块拓扑与档案裁剪"},
			{ID: "s3", Kind: KindCheck, Check: "guards.state", Title: "语义护栏与降级档"},
			{ID: "s4", Kind: KindNote, Title: "汇总", Expect: "把前三步的证据合成一句话结论"},
		},
	},
	{
		Key:    "audit.verify",
		Title:  "审计链完整性校验",
		Detail: "重算当日哈希链 + 在场能力令牌清点",
		Steps: []Step{
			{ID: "s1", Kind: KindCheck, Check: "audit.chain", Title: "审计哈希链重算"},
			{ID: "s2", Kind: KindCheck, Check: "caps.state", Title: "能力令牌清点"},
			{ID: "s3", Kind: KindNote, Title: "汇总", Expect: "结论 + 异常 jti 列表"},
		},
	},
	{
		Key:    "security.baseline",
		Title:  "安全基线核对",
		Detail: "零信任白名单 + 密钥脱敏 + 模块开关，三处一起看",
		Steps: []Step{
			{ID: "s1", Kind: KindCheck, Check: "whitelist.baseline", Title: "白名单基线与审计留痕"},
			{ID: "s2", Kind: KindCheck, Check: "secret.state", Title: "值层密钥枚举（只看条数）"},
			{ID: "s3", Kind: KindCheck, Check: "modules.state", Title: "安全模块开关"},
		},
	},
}

// TemplatePlanner 按 key 取内置模板；goal 为空时用模板标题。
type TemplatePlanner struct{}

func (TemplatePlanner) Name() string { return "template" }

func (TemplatePlanner) Plan(goal string, req Request) (*Plan, error) {
	if req.Template == "" {
		return nil, fmt.Errorf("模板计划缺少 template key")
	}
	for _, t := range Templates {
		if t.Key != req.Template {
			continue
		}
		g := strings.TrimSpace(goal)
		if g == "" {
			g = t.Title
		}
		p := &Plan{ID: NewID(), Goal: g, Planner: "template:" + t.Key, Steps: append([]Step(nil), t.Steps...), CreatedAt: time.Now()}
		if err := p.Validate(); err != nil {
			return nil, err
		}
		return p, nil
	}
	return nil, fmt.Errorf("未知模板 %q（可用：%s）", req.Template, TemplateKeys())
}

// TemplateKeys 返回可用模板 key 的逗号串（错误信息与 /api 提示用）。
func TemplateKeys() string {
	keys := make([]string, 0, len(Templates))
	for _, t := range Templates {
		keys = append(keys, t.Key)
	}
	return strings.Join(keys, ",")
}

// LLMPlanner 用模型产出计划。Generate 由主程序注入（本地模型或云端，
// 都没有时注入的函数直接返回错误，由调用方降级到模板/手工）。
//
// Checks 是接线方提供的检查器名称清单：既写进提示词（模型不必猜名字），
// 也用于生成后核验——模型仍可能写出不存在的名字，这一步是兜底而不是信任。
type LLMPlanner struct {
	Generate func(prompt string) (string, error)
	Checks   []string
}

func (LLMPlanner) Name() string { return "llm" }

const llmPlanPrompt = `你是网关运维规划器。只输出一个 JSON 对象，不要解释、不要代码块围栏。
结构：{"steps":[{"kind":"check|shell|note","title":"...","check":"...","command":"...","args":["..."],"intent":"...","expect":"..."}]}
规则：
1. 最多 %d 步；优先用 check（只读检查器），只有确有必要才用 shell；
2. check 步骤的 check 字段只能取以下名字之一（%s），不要自造或改写；
3. shell 步骤必须给出真实存在的命令名与一句话 intent；
4. 任何步骤都不得包含删除数据、改权限、改防火墙、外发网络的动作；
5. 不确定就少写一步，宁缺毋滥。
目标：%s`

// checksHint 把检查器清单整理成提示词里的一句可用列表。
func checksHint(known []string) string {
	if len(known) == 0 {
		return "清单未提供，尽量用 note 步骤"
	}
	return strings.Join(known, "、")
}

func (l LLMPlanner) Plan(goal string, req Request) (*Plan, error) {
	if l.Generate == nil {
		return nil, fmt.Errorf("模型规划器未接线")
	}
	raw, err := l.Generate(fmt.Sprintf(llmPlanPrompt, MaxSteps, checksHint(l.Checks), goal))
	if err != nil {
		return nil, fmt.Errorf("模型调用失败: %w", err)
	}
	body := extractJSONObject(raw)
	if body == "" {
		return nil, fmt.Errorf("模型输出里找不到 JSON 计划")
	}
	var parsed struct {
		Steps []Step `json:"steps"`
	}
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		return nil, fmt.Errorf("模型输出不是合法计划 JSON: %w", err)
	}
	p := &Plan{ID: NewID(), Goal: goal, Planner: "llm", Steps: parsed.Steps, CreatedAt: time.Now()}
	if err := p.ValidateWithChecks(l.Checks); err != nil {
		return nil, fmt.Errorf("模型给出的计划不合法: %w", err)
	}
	p.Warnings = append(p.Warnings, "计划由模型生成，执行前请逐步核对 command 与 intent")
	return p, nil
}

// extractJSONObject 从模型输出里抠出第一个平衡的 JSON 对象（容忍围栏与前后废话）。
func extractJSONObject(s string) string {
	start := strings.Index(s, "{")
	if start < 0 {
		return ""
	}
	depth := 0
	inStr := false
	esc := false
	for i := start; i < len(s); i++ {
		c := s[i]
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return ""
}

// Choose 按优先级选来源：手工 > 模板 > 模型。
// 模型不可用不算失败——返回明确错误让调用方展示模板与手工入口即可。
func Choose(goal string, req Request, llm *LLMPlanner) (*Plan, error) {
	if len(req.ManualSteps) > 0 {
		return (ManualPlanner{}).Plan(goal, req)
	}
	if req.Template != "" {
		return (TemplatePlanner{}).Plan(goal, req)
	}
	if llm != nil && llm.Generate != nil {
		return llm.Plan(goal, req)
	}
	return nil, fmt.Errorf("没有可用计划来源：可提交 steps（手工）或 template（模板 %s）；模型规划未启用", TemplateKeys())
}
