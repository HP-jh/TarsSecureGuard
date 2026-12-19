package main

// keypoint_orchestration.go —— v5.5.98 关键点编排。
//
// 网关把一次请求经过的关键步骤显式建模为关键点（安全入站、职业提示、模型选择、
// 策略调优、智能体规划、工具守门、模型执行、复核验证、审计留痕），并允许在
// 约束内调整顺序/启用状态/模型与策略。安全边界（security.inbound / tool.guard /
// model.execute / audit.trace）锁定为不可关闭，且阶段顺序由安全等级强制排序，
// 不允许通过配置或画布绕过。

import (
	"strings"
	"sync/atomic"
	"time"
)

// KeypointDef 关键点静态定义（注册表）。
type KeypointDef struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Description      string `json:"description"`
	Phase            string `json:"phase"`
	PhaseLabel       string `json:"phaseLabel"`
	Order            int    `json:"order"`
	Locked           bool   `json:"locked"`
	Module           string `json:"module,omitempty"`
	SupportsModel    bool   `json:"supportsModel"`
	SupportsStrategy bool   `json:"supportsStrategy"`
	DefaultEnabled   bool   `json:"defaultEnabled"`
	Configurable     bool   `json:"configurable"`
}

// keypointPhaseRank 安全等级固定：安全 -> 上下文 -> 路由 -> 编排 -> 执行 -> 复核 -> 审计。
var keypointPhaseRank = map[string]int{
	"security": 10, "context": 20, "routing": 30, "orchestration": 40,
	"execution": 50, "verify": 60, "audit": 70,
}

var keypointPhaseLabel = map[string]string{
	"security": "安全入站", "context": "上下文", "routing": "路由决策",
	"orchestration": "编排", "execution": "执行", "verify": "复核", "audit": "审计",
}

// keypointRegistry 关键点为有序注册表；任何新增关键点必须在此声明，未知 ID 一律拒绝。
var keypointRegistry = []KeypointDef{
	{
		ID: "security.inbound", Name: "入站安全", Phase: "security", Order: 10, Locked: true,
		Description:    "WAF / RBAC / 限流 / PII 脱敏 / tripwire / 语义护栏；不可关闭、不可后移。",
		DefaultEnabled: true,
	},
	{
		ID: "persona.profile", Name: "职业提示词", Phase: "context", Order: 20, Module: "persona",
		Description:      "把当前职业的角色约束注入系统提示词；不重复追加同一职业提示。",
		SupportsStrategy: true, DefaultEnabled: true, Configurable: true,
	},
	{
		ID: "model.select", Name: "模型选择", Phase: "routing", Order: 30, Module: "modelLibrary",
		Description:   "按职业×模型库组合选择主力/复核/兜底模型；显式请求模型优先。",
		SupportsModel: true, SupportsStrategy: true, DefaultEnabled: true, Configurable: true,
	},
	{
		ID: "policy.tune", Name: "策略调优", Phase: "routing", Order: 40,
		Description:      "应用速度/均衡/稳定档，推导超时、重试与缓存；用户显式策略优先。",
		SupportsStrategy: true, DefaultEnabled: true, Configurable: true,
	},
	{
		ID: "agent.plan", Name: "智能体规划", Phase: "orchestration", Order: 50, Module: "chatApi",
		Description:   "决定是否允许模型规划与智能体循环执行。",
		SupportsModel: true, DefaultEnabled: true, Configurable: true,
	},
	{
		ID: "tool.guard", Name: "工具守门", Phase: "execution", Order: 60, Locked: true,
		Description:    "工具调用白名单、权限分档与守门人校验；不可关闭、不可后移。",
		DefaultEnabled: true,
	},
	{
		ID: "model.execute", Name: "模型执行", Phase: "execution", Order: 70, Locked: true,
		Description:   "真实调用模型后端并执行超时/重试/兜底；不可关闭。",
		SupportsModel: true, SupportsStrategy: true, DefaultEnabled: true,
	},
	{
		ID: "review.verify", Name: "复核验证", Phase: "verify", Order: 80,
		Description:   "智能体循环/画布完成后调用复核模型检查目标与错误。",
		SupportsModel: true, DefaultEnabled: false, Configurable: true,
	},
	{
		ID: "audit.trace", Name: "审计留痕", Phase: "audit", Order: 90, Locked: true,
		Description:    "请求与关键点执行结果写入审计链；不可关闭、不可前移。",
		DefaultEnabled: true,
	},
}

// KeypointStep 解析后的单个关键点状态。
type KeypointStep struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Description   string `json:"description"`
	Phase         string `json:"phase"`
	PhaseLabel    string `json:"phaseLabel"`
	Order         int    `json:"order"`
	Locked        bool   `json:"locked"`
	Enabled       bool   `json:"enabled"`
	Module        string `json:"module,omitempty"`
	ModuleEnabled bool   `json:"moduleEnabled"`
	Model         string `json:"model,omitempty"`
	Strategy      string `json:"strategy,omitempty"`
	Source        string `json:"source,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// KeypointPlan 针对某职业/画布解析出的完整执行计划。
type KeypointPlan struct {
	ID            string                `json:"id"`
	Persona       string                `json:"persona"`
	PersonaName   string                `json:"personaName,omitempty"`
	Canvas        string                `json:"canvas,omitempty"`
	Mode          string                `json:"mode"`
	ModeSource    string                `json:"modeSource"`
	Steps         []KeypointStep        `json:"steps"`
	Active        []string              `json:"active"`
	PrimaryModel  string                `json:"primaryModel,omitempty"`
	ReviewerModel string                `json:"reviewerModel,omitempty"`
	FallbackModel string                `json:"fallbackModel,omitempty"`
	ComboID       string                `json:"comboId,omitempty"`
	Profile       orchestrationProfile  `json:"profile"`
	Policy        GatewayPolicySnapshot `json:"policy"`
	Warnings      []string              `json:"warnings,omitempty"`
	ResolvedAt    time.Time             `json:"resolvedAt"`
}

var keypointPlanSeq uint64

func newKeypointPlanID() string {
	n := atomic.AddUint64(&keypointPlanSeq, 1)
	return "kp-" + time.Now().Format("20060102150405") + "-" + itoaUint(n)
}

func itoaUint(n uint64) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func keypointByID(id string) (KeypointDef, bool) {
	for _, d := range keypointRegistry {
		if d.ID == id {
			return d, true
		}
	}
	return KeypointDef{}, false
}

func keypointLocked(id string) bool {
	d, ok := keypointByID(id)
	return ok && d.Locked
}

func cloneKeypointCfg(k KeypointCfg) KeypointCfg {
	out := KeypointCfg{Preset: k.Preset, ActiveCanvas: k.ActiveCanvas}
	out.Order = append([]string(nil), k.Order...)
	out.Disabled = append([]string(nil), k.Disabled...)
	if len(k.Overrides) > 0 {
		out.Overrides = make(map[string]KeypointOverride, len(k.Overrides))
		for id, ov := range k.Overrides {
			cp := ov
			if ov.Enabled != nil {
				v := *ov.Enabled
				cp.Enabled = &v
			}
			if len(ov.Options) > 0 {
				cp.Options = map[string]string{}
				for ok, vv := range ov.Options {
					cp.Options[ok] = vv
				}
			}
			out.Overrides[id] = cp
		}
	}
	return out
}

func cloneCanvasFlow(f CanvasFlow) CanvasFlow {
	out := f
	out.Nodes = make([]CanvasNode, len(f.Nodes))
	for i, n := range f.Nodes {
		out.Nodes[i] = n
		if len(n.Config) > 0 {
			out.Nodes[i].Config = make(map[string]string, len(n.Config))
			for k, v := range n.Config {
				out.Nodes[i].Config[k] = v
			}
		}
	}
	out.Edges = append([]CanvasEdge(nil), f.Edges...)
	if f.Schedule != nil {
		sc := *f.Schedule
		out.Schedule = &sc
	}
	return out
}

func findCanvasFlow(flows []CanvasFlow, id string) *CanvasFlow {
	for i := range flows {
		if flows[i].ID == id {
			return &flows[i]
		}
	}
	return nil
}

// keypointModeFromInputs 解析有效执行模式，优先级：
// 用户显式网关策略 > 画布 policy.tune 节点 > 关键点预设 > 职业默认档 > balanced。
func keypointModeFromInputs(k KeypointCfg, g GatewayPolicyCfg, personaID string, flow *CanvasFlow) (string, string) {
	if m := strings.ToLower(strings.TrimSpace(g.Mode)); validGatewayPolicyMode(m) {
		return m, "gatewayPolicy"
	}
	if flow != nil {
		for _, n := range flow.Nodes {
			if n.Type != "keypoint" || n.Keypoint != "policy.tune" {
				continue
			}
			m := strings.ToLower(strings.TrimSpace(n.Config["strategy"]))
			if m == "" {
				m = strings.ToLower(strings.TrimSpace(n.Config["mode"]))
			}
			if validGatewayPolicyMode(m) {
				return m, "canvas"
			}
		}
	}
	if p := strings.ToLower(strings.TrimSpace(k.Preset)); p != "" && p != "auto" && validGatewayPolicyMode(p) {
		return p, "keypointPreset"
	}
	if p := personaByID(personaID); p != nil {
		if p.ResourceStrategy.StabilityFirst {
			return policyModeStability, "persona"
		}
		if p.ChainOpt.OptimizeTextGen {
			return policyModeSpeed, "persona"
		}
	}
	return policyModeBalanced, "default"
}

// keypointEffectivePolicyMode 供 effectiveModelPolicy 热路径查询；模块关闭时返回空（沿用原行为）。
func keypointEffectivePolicyMode() string {
	if !moduleEnabledByID("keypointOrchestration") {
		return ""
	}
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	var flow *CanvasFlow
	if cfg.Keypoint.ActiveCanvas != "" {
		flow = findCanvasFlow(cfg.Canvas.Flows, cfg.Keypoint.ActiveCanvas)
	}
	pid := cfg.V38Config.Persona.CurrentID
	if pid == "" {
		pid = "general"
	}
	mode, _ := keypointModeFromInputs(cfg.Keypoint, cfg.GatewayPolicy, pid, flow)
	return mode
}

// validateKeypointCfg 校验关键点配置。返回的人类可读错误列表为空表示通过。
func validateKeypointCfg(k KeypointCfg, flows []CanvasFlow) []string {
	var errs []string
	preset := strings.ToLower(strings.TrimSpace(k.Preset))
	if preset != "" && preset != "auto" && !validGatewayPolicyMode(preset) {
		errs = append(errs, "preset 只能是 auto / speed / balanced / stability")
	}
	if len(k.Order) > len(keypointRegistry)+4 {
		errs = append(errs, "order 条目过多")
	}
	seenOrder := map[string]bool{}
	for _, id := range k.Order {
		if _, ok := keypointByID(id); !ok {
			errs = append(errs, "order 含未知关键点: "+id)
			continue
		}
		if seenOrder[id] {
			errs = append(errs, "order 重复关键点: "+id)
		}
		seenOrder[id] = true
	}
	if len(k.Order) > 0 {
		if k.Order[0] != "security.inbound" {
			errs = append(errs, "security.inbound 必须排在第一位（安全入站不可后移）")
		}
		for i, id := range k.Order {
			if id == "audit.trace" && i != len(k.Order)-1 {
				errs = append(errs, "audit.trace 必须排在最后一位（审计不可前移）")
			}
		}
	}
	if len(k.Disabled) > len(keypointRegistry) {
		errs = append(errs, "disabled 条目过多")
	}
	seenDisabled := map[string]bool{}
	for _, id := range k.Disabled {
		def, ok := keypointByID(id)
		if !ok {
			errs = append(errs, "disabled 含未知关键点: "+id)
			continue
		}
		if def.Locked {
			errs = append(errs, id+" 是安全锁定关键点，不可禁用")
		}
		if seenDisabled[id] {
			errs = append(errs, "disabled 重复关键点: "+id)
		}
		seenDisabled[id] = true
	}
	if len(k.Overrides) > len(keypointRegistry)+4 {
		errs = append(errs, "overrides 条目过多")
	}
	for id, ov := range k.Overrides {
		def, ok := keypointByID(id)
		if !ok {
			errs = append(errs, "overrides 含未知关键点: "+id)
			continue
		}
		if def.Locked && ov.Enabled != nil && !*ov.Enabled {
			errs = append(errs, id+" 是安全锁定关键点，不可禁用")
		}
		if len(ov.Model) > 128 || strings.ContainsAny(ov.Model, "\r\n\t") {
			errs = append(errs, id+" 的 model 过长或含控制字符")
		}
		if st := strings.ToLower(strings.TrimSpace(ov.Strategy)); st != "" && !validGatewayPolicyMode(st) {
			errs = append(errs, id+" 的 strategy 只能是 speed / balanced / stability")
		}
		if len(ov.Options) > 16 {
			errs = append(errs, id+" 的 options 过多")
		}
		for ok2, vv := range ov.Options {
			if len(ok2) > 48 || len(vv) > 160 || strings.ContainsAny(ok2+vv, "\r\n\t") {
				errs = append(errs, id+" 的 options 键值过长或含控制字符")
				break
			}
		}
	}
	if ac := strings.TrimSpace(k.ActiveCanvas); ac != "" {
		if findCanvasFlow(flows, ac) == nil {
			errs = append(errs, "activeCanvas 指向不存在的画布: "+ac)
		}
	}
	return errs
}

// resolveKeypointPlan 为当前（或指定）职业解析关键点计划。
func resolveKeypointPlan(personaID string) KeypointPlan {
	return resolveKeypointPlanWith(personaID, nil)
}

// resolveKeypointPlanWith 允许传入草稿/指定画布（nil 时读取配置里的 activeCanvas）。
func resolveKeypointPlanWith(personaID string, flowOverride *CanvasFlow) KeypointPlan {
	cfgMu.RLock()
	k := cloneKeypointCfg(cfg.Keypoint)
	g := cfg.GatewayPolicy
	pid := strings.TrimSpace(personaID)
	if pid == "" {
		pid = cfg.V38Config.Persona.CurrentID
	}
	var flow *CanvasFlow
	if flowOverride != nil {
		cp := cloneCanvasFlow(*flowOverride)
		flow = &cp
	} else if k.ActiveCanvas != "" {
		if f := findCanvasFlow(cfg.Canvas.Flows, k.ActiveCanvas); f != nil {
			cp := cloneCanvasFlow(*f)
			flow = &cp
		}
	}
	cfgMu.RUnlock()
	if pid == "" {
		pid = "general"
	}
	if personaByID(pid) == nil {
		pid = "general"
	}
	return resolveKeypointPlanSnapshot(pid, k, g, flow)
}

type canvasKeypointOverride struct {
	enabled  *bool
	model    string
	strategy string
	source   string
}

func resolveKeypointPlanSnapshot(personaID string, k KeypointCfg, g GatewayPolicyCfg, flow *CanvasFlow) KeypointPlan {
	p := personaByID(personaID)
	if p == nil {
		p = personaByID("general")
		personaID = "general"
	}
	profile := orchestrationForPersona(personaID)
	plan := KeypointPlan{
		ID: newKeypointPlanID(), Persona: personaID, PersonaName: p.Name,
		Profile: profile, ResolvedAt: time.Now(),
	}
	if flow != nil {
		plan.Canvas = flow.ID
	}

	// 1) 画布覆盖项（仅显式节点；安全关键点的禁用会被忽略）
	canvasOv := map[string]canvasKeypointOverride{}
	canvasModel := ""
	canvasReviewer := ""
	if flow != nil {
		for _, n := range flow.Nodes {
			switch n.Type {
			case "keypoint":
				if n.Keypoint == "" {
					continue
				}
				if _, ok := keypointByID(n.Keypoint); !ok {
					plan.Warnings = append(plan.Warnings, "画布节点 "+n.ID+" 引用了未知关键点 "+n.Keypoint)
					continue
				}
				ov := canvasOv[n.Keypoint]
				if en, exists := n.Config["enabled"]; exists {
					v := strings.ToLower(strings.TrimSpace(en)) != "false"
					ov.enabled = &v
				}
				if strings.TrimSpace(n.Model) != "" {
					ov.model = strings.TrimSpace(n.Model)
				}
				st := strings.ToLower(strings.TrimSpace(n.Config["strategy"]))
				if st == "" {
					st = strings.ToLower(strings.TrimSpace(n.Config["mode"]))
				}
				if st != "" {
					ov.strategy = st
				}
				ov.source = "canvas"
				canvasOv[n.Keypoint] = ov
			case "model":
				if m := strings.TrimSpace(n.Model); m != "" {
					canvasModel = m
				}
			case "review":
				if m := strings.TrimSpace(n.Model); m != "" {
					canvasReviewer = m
				}
				ov := canvasOv["review.verify"]
				en := true
				ov.enabled = &en
				if canvasReviewer != "" {
					ov.model = canvasReviewer
				}
				ov.source = "canvas"
				canvasOv["review.verify"] = ov
			}
		}
	}

	// 2) 职业×模型库模型组合
	primary, reviewer, fallback, comboID := "", "", "", ""
	if moduleEnabledByID("modelLibrary") {
		combos := comboAt(profile.Persona)
		if len(combos) > 0 {
			comboID = combos[0].ID
			reviewer = routeArgOf(combos[0].Reviewer)
			fallback = routeArgOf(combos[0].Fallback)
		}
		if m, combo, ok := primaryReadyModel(profile.Persona); ok {
			primary = m
			comboID = combo.ID
			reviewer = routeArgOf(combo.Reviewer)
			fallback = routeArgOf(combo.Fallback)
		} else {
			plan.Warnings = append(plan.Warnings, "模型库暂无就绪的职业主力模型，模型选择保留自动路由")
		}
	} else {
		plan.Warnings = append(plan.Warnings, "模型库模块已关闭，跳过职业×模型库组合")
	}
	if canvasModel != "" {
		primary = canvasModel
	}
	if canvasReviewer != "" {
		reviewer = canvasReviewer
	}
	// 关键点覆盖的模型优先于画布/模型库
	if ov, ok := k.Overrides["model.select"]; ok && strings.TrimSpace(ov.Model) != "" {
		primary = strings.TrimSpace(ov.Model)
	}
	if ov, ok := k.Overrides["model.execute"]; ok && strings.TrimSpace(ov.Model) != "" {
		primary = strings.TrimSpace(ov.Model)
	}
	if ov, ok := canvasOv["model.select"]; ok && ov.model != "" {
		primary = ov.model
	}
	if ov, ok := canvasOv["model.execute"]; ok && ov.model != "" {
		primary = ov.model
	}
	if ov, ok := k.Overrides["review.verify"]; ok && strings.TrimSpace(ov.Model) != "" {
		reviewer = strings.TrimSpace(ov.Model)
	}
	if ov, ok := canvasOv["review.verify"]; ok && ov.model != "" {
		reviewer = ov.model
	}
	plan.PrimaryModel, plan.ReviewerModel, plan.FallbackModel, plan.ComboID = primary, reviewer, fallback, comboID

	// 3) 有效模式与策略
	mode, modeSource := keypointModeFromInputs(k, g, personaID, flow)
	plan.Mode, plan.ModeSource = mode, modeSource
	policyRaw := g
	policyRaw.Mode = mode
	plan.Policy = effectiveModelPolicyWithMode(mode, primary, nil, policyRaw)
	if strings.TrimSpace(policyRaw.FallbackModel) == "" && fallback != "" {
		plan.Policy.FallbackModel = fallback
	}

	// 4) 排序提示：同阶段内按 order 列出的相对顺序（安全阶段强制）
	orderPos := map[string]int{}
	for i, id := range k.Order {
		orderPos[id] = i
	}
	disabled := map[string]bool{}
	for _, id := range k.Disabled {
		disabled[id] = true
	}

	for _, def := range keypointRegistry {
		step := KeypointStep{
			ID: def.ID, Name: def.Name, Description: def.Description, Phase: def.Phase,
			PhaseLabel: keypointPhaseLabel[def.Phase], Order: def.Order, Locked: def.Locked,
			Module: def.Module, ModuleEnabled: true, Enabled: def.DefaultEnabled, Source: "default",
		}
		moduleOK := true
		if def.Module != "" && !moduleEnabledByID(def.Module) {
			moduleOK = false
			step.ModuleEnabled = false
			step.Enabled = false
			step.Reason = "依赖模块 " + def.Module + " 已关闭"
			step.Source = "module"
		}
		// 用户禁用列表（锁定关键点不可禁用）
		if disabled[def.ID] && !def.Locked {
			step.Enabled = false
			step.Source = "user"
			step.Reason = "已禁用于关键点配置"
		}
		// 用户覆盖
		if ov, ok := k.Overrides[def.ID]; ok {
			if ov.Enabled != nil && !def.Locked && moduleOK {
				step.Enabled = *ov.Enabled
				step.Source = "user"
				if !step.Enabled {
					step.Reason = "已禁用于关键点覆盖"
				}
			}
			if strings.TrimSpace(ov.Model) != "" {
				step.Model = strings.TrimSpace(ov.Model)
			}
			if st := strings.ToLower(strings.TrimSpace(ov.Strategy)); st != "" {
				step.Strategy = st
			}
		}
		// 画布覆盖
		if ov, ok := canvasOv[def.ID]; ok && moduleOK {
			if ov.enabled != nil && !def.Locked {
				step.Enabled = *ov.enabled
				if !step.Enabled {
					step.Reason = "画布节点未启用"
				}
			}
			if ov.model != "" {
				step.Model = ov.model
			}
			if ov.strategy != "" {
				step.Strategy = ov.strategy
			}
			step.Source = "canvas"
		}
		if def.ID == "model.select" || def.ID == "model.execute" {
			if step.Model == "" {
				step.Model = primary
			}
			if step.Model == "" && step.Enabled {
				step.Enabled = false
				step.Reason = "无可用模型（自动路由）"
			}
		}
		if def.ID == "policy.tune" {
			if step.Strategy == "" {
				step.Strategy = mode
			}
		}
		if def.ID == "review.verify" {
			if step.Model == "" {
				step.Model = reviewer
			}
			if !moduleOK {
				step.Enabled = false
			} else if _, hasCfg := canvasOv["review.verify"]; hasCfg {
				// 画布 review 节点已显式启用
			} else if _, hasOv := k.Overrides["review.verify"]; !hasOv && profile.Verifier == "strict" && step.Model != "" && !disabled[def.ID] {
				step.Enabled = true
				step.Source = "persona"
			}
			if step.Enabled && step.Model == "" {
				step.Enabled = false
				step.Reason = "已启用复核但未配置复核模型"
				plan.Warnings = append(plan.Warnings, "review.verify 未配置复核模型，已跳过")
			}
		}
		if def.ID == "agent.plan" && step.Model == "" {
			step.Model = primary
		}
		if step.Locked {
			// 锁定关键点永远启用；给出忽略禁用的提示
			if !step.Enabled {
				step.Enabled = true
				step.Reason = ""
				step.Source = "locked"
			}
			if def.ID == "security.inbound" && (step.Source == "locked" || step.Source == "default") {
				step.Source = "locked"
			}
		}
		plan.Steps = append(plan.Steps, step)
	}

	// 按阶段安全等级排序；同阶段内按用户 order 的相对顺序，未列出的按默认 Order。
	plan.Steps = sortKeypointSteps(plan.Steps, orderPos)
	for _, s := range plan.Steps {
		if s.Enabled {
			plan.Active = append(plan.Active, s.ID)
		}
	}
	if flow != nil && flow.ID != "" && flow.Persona != "" && flow.Persona != personaID {
		plan.Warnings = append(plan.Warnings, "画布归属职业为 "+flow.Persona+"，当前按 "+personaID+" 解析")
	}
	return plan
}

func sortKeypointSteps(steps []KeypointStep, orderPos map[string]int) []KeypointStep {
	// 稳定排序：阶段 rank 优先；同阶段若有显式 order，则按显式 order 在阶段内的相对位置。
	pos := func(id string) (int, bool) {
		v, ok := orderPos[id]
		return v, ok
	}
	// 复制后做插入排序，避免引入排序闭包的状态错误。
	out := append([]KeypointStep(nil), steps...)
	for i := 1; i < len(out); i++ {
		cur := out[i]
		j := i - 1
		for j >= 0 && keypointStepLess(cur, out[j], pos) {
			out[j+1] = out[j]
			j--
		}
		out[j+1] = cur
	}
	return out
}

func keypointStepLess(a, b KeypointStep, pos func(string) (int, bool)) bool {
	ra, rb := keypointPhaseRank[a.Phase], keypointPhaseRank[b.Phase]
	if ra != rb {
		return ra < rb
	}
	pa, oka := pos(a.ID)
	pb, okb := pos(b.ID)
	if oka && okb {
		return pa < pb
	}
	if oka != okb {
		// 显式排序的关键点优先于未列出的同阶段关键点，但锁定安全关键点不参与此比较。
		if a.Locked {
			return true
		}
		if b.Locked {
			return false
		}
		return oka
	}
	return a.Order < b.Order
}

func keypointStepEnabled(plan KeypointPlan, id string) bool {
	for _, s := range plan.Steps {
		if s.ID == id {
			return s.Enabled
		}
	}
	return false
}

func keypointStepModel(plan KeypointPlan, id string) string {
	for _, s := range plan.Steps {
		if s.ID == id {
			return s.Model
		}
	}
	return ""
}

// keypointSummary 写入审计的精简链路（不含提示词/正文）。
func keypointSummary(plan KeypointPlan) string {
	var b strings.Builder
	b.WriteString("persona=")
	b.WriteString(plan.Persona)
	if plan.Canvas != "" {
		b.WriteString(" canvas=")
		b.WriteString(plan.Canvas)
	}
	b.WriteString(" mode=")
	b.WriteString(plan.Mode)
	b.WriteString(" active=")
	b.WriteString(strings.Join(plan.Active, ">"))
	if plan.PrimaryModel != "" {
		b.WriteString(" model=")
		b.WriteString(plan.PrimaryModel)
	}
	return b.String()
}

// keypointPersonaHint 生成职业系统提示词追加段。general 不追加。
func keypointPersonaHint(personaID string) string {
	p := personaByID(personaID)
	if p == nil || p.ID == "general" || strings.TrimSpace(p.MemoryPrompt) == "" {
		return ""
	}
	return "\n\n[职业链路：" + p.Name + "]\n" + p.MemoryPrompt
}

// applyKeypointPersonaHint 仅当 persona.profile 启用时，把职业提示注入消息；已有则跳过。
func applyKeypointPersonaHint(msgs []Message, personaID string, plan KeypointPlan) []Message {
	if !keypointStepEnabled(plan, "persona.profile") {
		return msgs
	}
	hint := keypointPersonaHint(personaID)
	if hint == "" {
		return msgs
	}
	marker := "[职业链路："
	for _, m := range msgs {
		if strings.Contains(m.Content, marker) && strings.Contains(m.Content, strings.TrimSpace(keypointPersonaHint(personaID))) {
			return msgs
		}
	}
	out := make([]Message, 0, len(msgs)+1)
	injected := false
	for _, m := range msgs {
		if !injected && m.Role == "system" {
			m.Content += hint
			injected = true
		}
		out = append(out, m)
	}
	if !injected {
		out = append([]Message{{Role: "system", Content: strings.TrimPrefix(hint, "\n\n")}}, out...)
	}
	return out
}
