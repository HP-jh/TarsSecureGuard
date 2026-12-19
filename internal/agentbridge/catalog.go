package agentbridge

// catalog.go —— 开源智能体运行时目录（v5.6.2）。
//
// 这里不是"把第三方代码 vendor 进仓库"，而是把网关适配层做厚：
//   - runtime：网关负责探测、沙箱拉起、JSONL 事件解析、审计与组网派工；
//   - embedded：网关内嵌编排脚本/工作流模板，只调用本机可选运行时；
//   - connect：把已有 CLI/IDE 插件经 TSG OpenAI 兼容端或 MCP 生态接线。
//
// 许可证字段按 GitHub API / 上游 LICENSE 如实标注：Codex、Cline、Aider 是
// Apache-2.0，不是 MIT；OpenCode、MetaGPT、CrewAI、SWE-agent、OpenClaw、
// microsoft/agent-framework 为 MIT。写错许可证会误导分发场景，门禁也有测试锁死。

// RuntimeSpec 描述一个开源智能体项目在 TSG 中的适配形态。
type RuntimeSpec struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	License       string   `json:"license"`
	Homepage      string   `json:"homepage"`
	Description   string   `json:"description"`
	Integration   string   `json:"integration"` // runtime | embedded | connect
	Runnable      bool     `json:"runnable"`
	MultiAgent    bool     `json:"multiAgent"`
	WriteMode     bool     `json:"writeMode"`
	Capabilities  []string `json:"capabilities"`
	MeshCap       string   `json:"meshCap"`
	InstallHint   string   `json:"installHint,omitempty"`
	SecurityNotes string   `json:"securityNotes,omitempty"`
}

// Catalog 是只读目录；返回副本避免调用方修改全局状态。
var Catalog = []RuntimeSpec{
	{
		ID: "codex", Name: "Codex CLI", License: "Apache-2.0",
		Homepage:    "https://github.com/openai/codex",
		Description: "OpenAI 开源终端编码智能体，支持 codex exec 无头 JSONL 事件与只读/工作区写沙箱。",
		Integration: "runtime", Runnable: true, MultiAgent: false, WriteMode: true,
		Capabilities:  []string{"coding", "shell", "jsonl", "sandbox-policy"},
		MeshCap:       "native",
		InstallHint:   "安装 codex CLI 并先完成 codex login；网关不复用你的聊天密钥，默认只传最小环境变量。",
		SecurityNotes: "默认 --sandbox read-only --ephemeral；写模式必须管理员显式开启，并在临时工作区副本内以 workspace-write 运行。",
	},
	{
		ID: "opencode", Name: "OpenCode", License: "MIT",
		Homepage:    "https://github.com/sst/opencode",
		Description: "MIT 开源终端编码智能体，opencode run --format json 提供无头事件流。",
		Integration: "runtime", Runnable: true, MultiAgent: false, WriteMode: false,
		Capabilities:  []string{"coding", "jsonl", "headless"},
		MeshCap:       "native",
		InstallHint:   "安装 opencode 并配置 provider；需要模型密钥时在桥接配置 allowEnv 中显式放行变量名。",
		SecurityNotes: "网关拒绝自动传 --auto（它会自动批准权限请求）；只在临时沙箱目录运行，超时强制清理进程树。",
	},
	{
		ID: "metagpt", Name: "MetaGPT", License: "MIT",
		Homepage:    "https://github.com/FoundationAgents/MetaGPT",
		Description: "MIT 多智能体软件公司框架（产品经理/架构师/工程师 SOP），支持 CLI 生成方案与代码。",
		Integration: "runtime", Runnable: true, MultiAgent: true, WriteMode: true,
		Capabilities:  []string{"multi-agent", "sop", "planning", "coding"},
		MeshCap:       "multi-agent",
		InstallHint:   "pip install metagpt，并在 ~/.metagpt/config2.yaml 配置模型；需要通过环境变量供密钥时显式 allowEnv。",
		SecurityNotes: "只读模式强制 --no-implement --no-code-review；写模式仅在临时工作区副本中执行，不触碰原目录。",
	},
	{
		ID: "crewai", Name: "CrewAI", License: "MIT",
		Homepage:    "https://github.com/crewAIInc/crewAI",
		Description: "MIT 多角色协作框架；网关内嵌 Crew 编排脚本，按研究员→编辑两角色协作输出报告。",
		Integration: "embedded", Runnable: true, MultiAgent: true, WriteMode: false,
		Capabilities:  []string{"multi-agent", "crew", "roles", "report"},
		MeshCap:       "multi-agent",
		InstallHint:   "pip install crewai（本机需有 python3）；模型凭据由 CrewAI 自身配置或显式 allowEnv 注入。",
		SecurityNotes: "内嵌脚本不注册任何外部工具，仅做纯推理协作；子进程限制内存/CPU/进程数并最小化环境变量。",
	},
	{
		ID: "sweagent", Name: "SWE-agent", License: "MIT",
		Homepage:    "https://github.com/SWE-agent/SWE-agent",
		Description: "MIT 软件工程智能体研究框架，适合接成按仓库修复的专用运行器。",
		Integration: "connect", Runnable: false, MultiAgent: false, WriteMode: false,
		Capabilities:  []string{"coding", "benchmark"},
		MeshCap:       "connect",
		InstallHint:   "当前以生态目录/接入片段呈现：安装 sweagent 后可通过 Extender 或 MCP 插件接入网关。",
		SecurityNotes: "未核实稳定无头 CLI 契约前不自动拉起，避免把实验性参数当成生产能力。",
	},
	{
		ID: "openclaw", Name: "OpenClaw", License: "MIT",
		Homepage:    "https://github.com/openclaw/openclaw",
		Description: "MIT 个人 AI 助手框架，支持 openai-compatible provider，可直接接 TSG 端点。",
		Integration: "connect", Runnable: false, MultiAgent: false, WriteMode: false,
		Capabilities:  []string{"assistant", "provider", "config"},
		MeshCap:       "connect",
		InstallHint:   "使用 Extender 一键生成 ~/.openclaw/openclaw.json 接入片段。",
		SecurityNotes: "配置级对接，不执行第三方二进制。",
	},
	{
		ID: "agentframework", Name: "Microsoft Agent Framework", License: "MIT",
		Homepage:    "https://github.com/microsoft/agent-framework",
		Description: "MIT 多智能体编排 SDK（Python/.NET），适合以 TSG Sidecar 插件形态扩展。",
		Integration: "connect", Runnable: false, MultiAgent: true, WriteMode: false,
		Capabilities:  []string{"multi-agent", "sdk"},
		MeshCap:       "multi-agent",
		InstallHint:   "通过 modules.d 插件清单声明 multi-agent 能力，经 /api/ext/{id}/ 代理接入。",
		SecurityNotes: "SDK 无统一 CLI，按插件契约接入由 sidecarHub 做进程与环境隔离。",
	},
	{
		ID: "aider", Name: "Aider", License: "Apache-2.0",
		Homepage:    "https://github.com/Aider-AI/aider",
		Description: "终端结对编程工具，可把模型端点指向 TSG OpenAI 兼容层。",
		Integration: "connect", Runnable: false, MultiAgent: false, WriteMode: false,
		Capabilities:  []string{"coding", "provider"},
		MeshCap:       "connect",
		InstallHint:   "使用 Extender 生成 .aider.conf.yml 接入片段。",
		SecurityNotes: "配置级对接；不是 MIT，分发时保留 Apache-2.0 声明。",
	},
}

// CatalogCopy 返回目录副本。
func CatalogCopy() []RuntimeSpec {
	out := make([]RuntimeSpec, len(Catalog))
	for i, s := range Catalog {
		s.Capabilities = append([]string(nil), s.Capabilities...)
		out[i] = s
	}
	return out
}

// SpecByID 按 ID 查找运行时规格。
func SpecByID(id string) (RuntimeSpec, bool) {
	for _, s := range Catalog {
		if s.ID == id {
			s.Capabilities = append([]string(nil), s.Capabilities...)
			return s, true
		}
	}
	return RuntimeSpec{}, false
}

// binaryCandidates 每个运行时在 PATH 中探测的可执行文件名。
func binaryCandidates(id string) []string {
	switch id {
	case "codex":
		return []string{"codex", "codex.exe"}
	case "opencode":
		return []string{"opencode", "opencode.exe"}
	case "metagpt":
		return []string{"metagpt", "metagpt.exe"}
	case "crewai":
		return []string{"python3", "python", "python3.exe", "python.exe"}
	case "sweagent":
		return []string{"sweagent", "sweagent.exe"}
	case "openclaw":
		return []string{"openclaw", "openclaw.exe"}
	case "aider":
		return []string{"aider", "aider.exe"}
	default:
		return nil
	}
}
