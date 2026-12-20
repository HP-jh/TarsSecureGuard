package state

// 本文件由根包 config 类型族搬迁而来（ADR-0013 A 案）：
// 只装配置数据形状，不含任何业务逻辑；根包以类型别名引用，调用点零改动。

import (
	"encoding/json"
	"time"
)

// ---- 来自 audit_v2.go ----

type AuditCfg struct {
	// RetentionDays 审计文件保留天数；0 = 永久保留（默认）
	RetentionDays int            `json:"retentionDays"`
	Anchor        AuditAnchorCfg `json:"anchor"`
}

// AuditAnchorCfg 可选审计外部锚定（v5.8.1，默认关闭）。
// Enabled=true 且 URL 为空时只写本地签名检查点；URL 非空时额外 POST 到外部服务。
type AuditAnchorCfg struct {
	Enabled         bool   `json:"enabled"`
	URL             string `json:"url"`
	IntervalMinutes int    `json:"intervalMinutes"` // 0 = 默认 60；范围 1-1440
}

// ---- 来自 config.go ----

type V4101Config struct {
	ModelAliases []ModelAlias `json:"modelAliases"` // 模型别名表

}

type Config struct {
	// SchemaVersion 配置版本号（迁移链见 configschema.go）。缺省 0 视为历史配置。
	SchemaVersion int `json:"schemaVersion"`
	Cloud         struct {
		OpenAI   CloudCfg   `json:"openai"`
		DeepSeek CloudCfg   `json:"deepseek"`
		Custom   []CloudCfg `json:"custom"`
	} `json:"cloud"`
	Search struct {
		Engine string `json:"engine"` // builtin | serper
		APIKey string `json:"apiKey"`
	} `json:"search"`
	// Update 发布物签名策略（对 SHA256SUMS 清单的 Ed25519 分离签名）
	Update struct {
		TrustedKeys      []string `json:"trustedKeys"`      // base64 Ed25519 公钥，可多把轮换
		TrustedPQKeys    []string `json:"trustedPQKeys"`    // base64 ML-DSA 公钥；非空则钉住允许的后量子钥
		RequireSignature bool     `json:"requireSignature"` // true = 无签名拒装
		RequirePQ        bool     `json:"requirePQ"`        // true = 必须有可验证的 ML-DSA 附加签名
	} `json:"update"`
	// Mesh 去中心化组网（v5.0 最小实现，默认关闭）
	Mesh struct {
		Enabled             bool     `json:"enabled"`
		NodeID              string   `json:"nodeId"`
		AgentID             string   `json:"agentId"`
		Level               int      `json:"level"`
		Endpoint            string   `json:"endpoint"`
		Peers               []string `json:"peers"`
		AutoDiscover        bool     `json:"autoDiscover"`        // v5.5.89：局域网自动发现；enabled 时默认开
		TrustedFingerprints []string `json:"trustedFingerprints"` // 已信任设备公钥指纹（sha256 前 16 位），不是 NodeID
		RequirePQ           bool     `json:"requirePQ"`           // true = 能力卡/信封必须带可验证的 ML-DSA 证明
		// v5.5.89：团队身份。昵称/角色随发现信标签名广播；访问密钥只存 sha256，
		// 明文只在生成那一次返回，避免配置备份把组网口令一起带走。
		Nickname         string `json:"nickname"`
		Role             string `json:"role"`             // owner（老板）| admin（管理员）| member（员工）
		AccessKeyHash    string `json:"accessKeyHash"`    // sha256(accessKey) 十六进制
		AccessKeyHint    string `json:"accessKeyHint"`    // 末尾 6 位，仅用于界面识别
		OwnerFingerprint string `json:"ownerFingerprint"` // 接收通知时只认这台“老板设备”
	} `json:"mesh"`
	// Community 社区 MCP 包信任策略（验证锚 + 未签名策略）
	Community struct {
		TrustedKeys   []string `json:"trustedKeys"`   // base64 Ed25519 公钥，可多把轮换
		TrustedPQKeys []string `json:"trustedPQKeys"` // base64 ML-DSA 公钥，可多把轮换
		AllowUnsigned bool     `json:"allowUnsigned"` // 显式放行未签名包（默认 false）
		RequirePQ     bool     `json:"requirePQ"`     // true = 必须带可验证的 ML-DSA 证明
	} `json:"community"`
	Security struct {
		WAFEnabled bool   `json:"wafEnabled"`
		Mode       string `json:"mode"` // normal | strict（off 已废弃：安全模块不可关闭）
		APIKey     string `json:"apiKey"`
		// v5.8.0 双击即用桌面客户端：首次启动自动生成高强度随机管理密钥并记录元信息
		// （只记录是否生成与生成时间，不落任何额外明文；明文只在 config.json / gateway-key.txt）
		APIKeyGenerated   bool        `json:"apiKeyGenerated,omitempty"`
		APIKeyCreatedAt   string      `json:"apiKeyCreatedAt,omitempty"`
		FirewallLock      *bool       `json:"firewallLock"`    // v1 兼容字段：默认 true（见 firewallPolicyLegacy）
		AuditLogEnabled   bool        `json:"auditLogEnabled"` // 审计日志开关（默认 true）
		Firewall          FirewallCfg `json:"firewall"`
		DefaultKeyAllowed *bool       `json:"defaultKeyAllowed"` // v3.0.4 零信任：默认密钥通道显式 enable（nil=false，见 whitelist.go [ZT_DEFAULT_DENY]）
		PIIMaskEnabled    bool        `json:"piimaskEnabled"`    // v4.31.0：响应流出 PII 自动脱敏开关
		PIIMaskLevel      string      `json:"piimaskLevel"`      // v4.31.0：脱敏强度 full | partial | hash（默认 full）
		DLPEnabled        *bool       `json:"dlpEnabled"`        // v5.2：工具出站参数 DLP（nil=默认开启）
		CSP               CSPConfig   `json:"csp"`               // v4.34.0：CSP 策略自动生成与 report-only 模式
		// v5.5 L1/L4：安全分档（balanced 默认 / strict / relaxed），按路由类可覆盖。
		// 空值等价于 balanced，保证存量配置行为不变。
		// v5.5：中信号命中走"人工确认一次"（nil=开启）。关掉即回到字段命中直接 403。
		ChallengeEnabled *bool `json:"challengeEnabled,omitempty"`
		// v5.5 L0：字段层影子模式（nil=关）。开启后中信号命中只记录不阻断，用于规则灰度。
		ShadowFields *bool `json:"shadowFields,omitempty"`
		// v5.5 L3-2：链式越权告警（读敏感源 → 外写，nil=开启）。只告警不阻断。
		ChainRiskWarn    *bool             `json:"chainRiskWarn,omitempty"`
		RustGuardShadow  *bool             `json:"rustGuardShadow,omitempty"` // v5.5 P2-R1：Rust 守卫 sidecar 影子对拍（nil=关）
		Profile          string            `json:"profile,omitempty"`
		ProfileOverrides map[string]string `json:"profileOverrides,omitempty"`
		// v5.5.16：自定义反代头增补扫描清单（不动默认清单，只增不减）。
		// 面向"反代自己造了一条头、但要把它当不可信输入审"的部署（如 X-Real-IP、X-Client-Info）。
		ExtraWAFHeaders []string `json:"extraWafHeaders,omitempty"`
	} `json:"security"`
	Users   []User     `json:"users"`   // 多用户 RBAC（空则回退单管理员模式）
	Tenants TenantsCfg `json:"tenants"` // v3.0.4 多租户配置（user/group/role 三层，见 tenant.go）
	MCP     struct {
		ExternalServers []ExtServer `json:"externalServers"`
	} `json:"mcp"`
	Paths struct {
		ModelDir     string   `json:"modelDir"`
		LlamaDir     string   `json:"llamaDir"`
		AllowedRoots []string `json:"allowedRoots"`
	} `json:"paths"`
	// v2.0.0 模块化：「决策即配置」——所有可选项均为 config 分选项，默认最优安全档
	Modules      map[string]bool  `json:"modules"`      // 功能模块开关（security-core 不在此列，不可关闭）
	CustomTools  []CustomTool     `json:"customTools"`  // 用户自定义 HTTP 转发工具（SSRF 加固）
	CustomAgents []CustomAgentDef `json:"customAgents"` // 用户自定义 agent 角色
	Direct       DirectCfg        `json:"direct"`       // 系统直连层传输切换点
	// v3.0.1 修复：v3 扩展段（resource / rateLimit / ipReputation / semanticGuard /
	// router / tier1 均为顶层键）此前不在 Config 主结构内，saveConfig 重写 config.json
	// 时整段丢失——tier1.enabled 等开关一次热重载即被静默重置（违反 [TIER1_TOGGLE]）。
	// 匿名内嵌后字段按各自 JSON 标签提升到顶层、随 cfg 持久化；运行时读值仍统一走
	// v3Config() 快照（guardsupport.go），此处只作落盘载体。
	V3Config
	// v3.2.0 连接层扩展段（provider registry / circuit / responseCache / pool），
	// 同样匿名内嵌提升到顶层，随 cfg 持久化（见 providerregistry.go / circuit.go /
	// adapters.go / pool.go）。
	V32Config
	// v3.3.0 转换中枢扩展段（顶层键：capabilities / modelCaps）
	V33Config
	V34Config
	V35Config
	// v3.2.2 治理层扩展段（顶层键：oauth / gatekeeper / audit）——
	// 共享记忆 / 共享信息的上限段（sharedMemory）为松散 map 段，走 cfgInt 读取。
	OAuth      OAuthCfg      `json:"oauth"`
	Gatekeeper GatekeeperCfg `json:"gatekeeper"`
	Audit      AuditCfg      `json:"audit"`
	// v5.5.58：权限后果档（看/动/管）。只约束外部工具（mcp/conn），
	// 内置工具的安全语义仍由守门人硬编码规则负责。见 perm_tier.go。
	PermTier PermTierCfg `json:"permTier"`
	// v3.8.0 职业系统扩展段（顶层键：persona）
	V38Config
	// v4.3.1 接线：tripwire 入站/出站扫描开关（默认 true）与零信任 mTLS（默认关，
	// 仅当显式 enabled 且证书材料齐备时才切换 TLS 监听）
	Tripwire *TripwireCfg `json:"tripwire"`
	MTLS     MTLSConfig   `json:"mtls"`
	V4101Config
	// v5.5.98 模型库自动同步与网关模型策略（用户可在面板选择速度/均衡/稳定）
	ModelLibrary  ModelLibraryCfg  `json:"modelLibrary"`
	GatewayPolicy GatewayPolicyCfg `json:"gatewayPolicy"`
	// v5.5.98 关键点编排与画布工作流（职业系统/模型库/智能体统一链路）
	Keypoint KeypointCfg `json:"keypointOrchestration"`
	Canvas   CanvasCfg   `json:"canvas"`
	// v4.15.1 unified install path + persistent data
	InstallRoot string `json:"installRoot"` // empty = platform default
	DataRoot    string `json:"dataRoot"`    // empty = platform default
	// v5.8.0 双击即用客户端：本机管理员身份（自动补齐，不覆盖旧配置密钥/用户）
	Identity ClientIdentity `json:"identity"`
}

// ClientIdentity 本机客户端身份元数据。多用户 RBAC 启用后，Users 仍是权限来源；
// 这里记录单管理员模式的展示名与本机自动初始化时间。
type ClientIdentity struct {
	DisplayName string `json:"displayName,omitempty"`
	CreatedAt   string `json:"createdAt,omitempty"`
	AutoKey     bool   `json:"autoKey,omitempty"`
}

// ModelLibraryCfg 模型库自动更新设置。零值表示默认：开启、每 24 小时、最多 300 条 HF 索引。
type ModelLibraryCfg struct {
	AutoUpdate  *bool  `json:"autoUpdate,omitempty"`
	UpdateHours int    `json:"updateHours,omitempty"`
	MaxModels   int    `json:"maxModels,omitempty"`
	Query       string `json:"query,omitempty"`
}

// GatewayPolicyCfg 基于模型的网关执行策略。Mode 为空等价 balanced；
// TimeoutMs/MaxRetries 为零值/空表示跟随模式自动推导。
type GatewayPolicyCfg struct {
	Mode          string `json:"mode,omitempty"`          // speed | balanced | stability
	TimeoutMs     int    `json:"timeoutMs,omitempty"`     // 0 = 自动
	MaxRetries    *int   `json:"maxRetries,omitempty"`    // nil = 自动
	FallbackModel string `json:"fallbackModel,omitempty"` // 失败时可选兜底模型
	CacheMode     string `json:"cacheMode,omitempty"`     // auto | prefer | bypass
}

type TripwireCfg struct {
	Enabled *bool `json:"enabled"`
}

type FirewallCfg struct {
	Policy      string `json:"policy"`
	BanDuration string `json:"banDuration"` // dynamic-ban 封禁时长，默认 10m
}

type DirectCfg struct {
	Transport   string `json:"transport"`
	GRPCSidecar struct {
		Address string `json:"address"` // 仅允许 127.0.0.1/localhost/unix socket
	} `json:"grpcSidecar"`
}

type CustomAgentDef struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Prompt string `json:"prompt"`
	Model  string `json:"model"` // 绑定模型（可空 = auto）
}

type User struct {
	ID          string   `json:"id,omitempty"`          // v5.8.0 稳定用户 ID（桌面身份/多端共用）
	DisplayName string   `json:"displayName,omitempty"` // v5.8.0 显示名（可改昵称）
	Avatar      string   `json:"avatar,omitempty"`      // v5.8.0 头像（emoji 或 data URL）
	Name        string   `json:"name"`
	APIKey      string   `json:"apiKey"`
	Role        string   `json:"role"`   // admin | user | readonly | team_lead | auditor | global_admin | global_auditor
	Tenant      string   `json:"tenant"` // v3.0.4 所属租户（空 = default；全局角色忽略）
	Groups      []string `json:"groups"` // v3.0.4 所属组（组级配额 / 组级审计视图）
	Enabled     bool     `json:"enabled"`
	CreatedAt   string   `json:"createdAt,omitempty"` // v5.8.0 创建时间（RFC3339）
}

type CloudCfg struct {
	Name    string   `json:"name"`
	BaseURL string   `json:"baseUrl"`
	APIKey  string   `json:"apiKey"`
	Models  []string `json:"models"`
}

type ProviderOverride struct {
	APIKey  string   `json:"apiKey"`
	BaseURL string   `json:"baseUrl"`
	Enabled *bool    `json:"enabled"`
	Models  []string `json:"models"`
}

type V32Config struct {
	Providers map[string]ProviderOverride `json:"providers"`
	Circuit   struct {
		FailureThreshold int `json:"failureThreshold"` // 连续失败熔断阈值，默认 5
		OpenSeconds      int `json:"openSeconds"`      // 熔断冷却时长，默认 30
		ProbeIntervalSec int `json:"probeIntervalSec"` // 健康探测间隔，默认 60；0 = 关闭
	} `json:"circuit"`
	ResponseCache struct {
		Enabled    *bool `json:"enabled"`    // 默认 true
		TTLSec     int   `json:"ttlSec"`     // 默认 300
		MaxEntries int   `json:"maxEntries"` // 默认 256
	} `json:"responseCache"`
	Pool struct {
		MaxIdleConnsPerHost int `json:"maxIdleConnsPerHost"` // 默认 32
	} `json:"pool"`
}

type V35Config struct {
	UI struct {
		Mode string `json:"mode"` // beginner | advanced（默认 advanced）
	} `json:"ui"`
	ModuleProfiles map[string]map[string]bool `json:"moduleProfiles"` // 自定义裁剪档案（快照）
}

type V34Config struct {
	Pricing struct {
		Overrides map[string]*Pricing `json:"overrides"` // 定价覆盖层：provider/model 或裸模型 → 定价
	} `json:"pricing"`
	Connectors []ConnectorInstance `json:"connectors"` // 连接器实例（v3.4.0 连接器生态）
}

type V33Config struct {
	Capabilities struct {
		AutoReroute *bool `json:"autoReroute"` // 能力改道开关（默认 true）
	} `json:"capabilities"`
	ModelCaps map[string][]string `json:"modelCaps"` // 能力覆盖层：模型名或 provider/model → 能力数组
}

type ExtServer struct {
	Name    string   `json:"name"`
	Command string   `json:"command"`
	Args    []string `json:"args"`
	Enabled bool     `json:"enabled"`
	// v5.8.0 自动发现的仓库 MCP：进程工作目录（为空=沿用旧行为）
	WorkDir string `json:"workDir,omitempty"`
}

// ---- 来自 connectors.go ----

type ConnectorInstance struct {
	Template string            `json:"template"` // 模板 ID
	Name     string            `json:"name,omitempty"`
	Params   map[string]string `json:"params,omitempty"`
	Enabled  bool              `json:"enabled"`
}

// ---- 来自 csp.go ----

type CSPConfig struct {
	Enabled      bool   `json:"cspEnabled"`      // 默认 true
	ReportOnly   bool   `json:"cspReportOnly"`   // report-only 模式（默认 false）
	CustomPolicy string `json:"cspCustomPolicy"` // 自定义策略覆盖（空则自动推导）
	ReportURI    string `json:"cspReportURI"`    // 违规报告接收地址（空则使用内置端点）
	NonceEnabled bool   `json:"cspNonceEnabled"` // 使用 nonce 替代 'unsafe-inline'（默认 false，需前端配合）
}

// ---- 来自 custom_tools.go ----

type CustomTool struct {
	Name          string            `json:"name"`
	Description   string            `json:"description"`
	Endpoint      string            `json:"endpoint"`
	Method        string            `json:"method"` // GET | POST（默认 GET）
	Headers       map[string]string `json:"headers,omitempty"`
	SecretHeaders map[string]string `json:"secretHeaders,omitempty"` // 值支持 env:VAR 引用
}

// ---- 来自 gatekeeper.go ----

type GKRule struct {
	Tools       []string `json:"tools"`  // 工具名模式（尾部 * 通配）
	Action      string   `json:"action"` // allow | deny | confirm
	Description string   `json:"description"`
}

type GatekeeperCfg struct {
	Enabled *bool    `json:"enabled"` // 默认 true
	Rules   []GKRule `json:"rules"`   // 配置规则（只能加严）
}

// ---- 来自 guardsupport.go ----

type V3Config struct {
	Resource struct {
		MemLimitMB int `json:"memLimitMB"` // 0 = auto（min(物理10%,384MB)，eco 档 128MB）
	} `json:"resource"`
	RateLimit struct {
		ChatPerMin  int `json:"chatPerMin"`  // chat 类默认 60
		AdminPerMin int `json:"adminPerMin"` // admin 类默认 120（控制台首屏并行读多个管理接口）
		ModelPerMin int `json:"modelPerMin"` // 模型操作默认 60
		PerIPTotal  int `json:"perIpTotal"`  // 单 IP 总量默认 600/分（防洗端点绕过分维度）
		WindowSec   int `json:"windowSec"`   // 全局滑窗秒数，默认 10
		MaxReq      int `json:"maxReq"`      // 全局滑窗最大请求数，默认 120
	} `json:"rateLimit"`
	IPReputation struct {
		Enabled   *bool    `json:"enabled"`   // 默认 true
		Whitelist []string `json:"whitelist"` // 白名单 IP 不参与评分
	} `json:"ipReputation"`
	SemanticGuard struct {
		Enabled      *bool  `json:"enabled"`      // 默认 true（security-core 静态 deny 不受此开关影响）
		EngineURL    string `json:"engineUrl"`    // 本地 0.5B-1.5B 小模型引擎端点
		FallbackMode string `json:"fallbackMode"` // 仅接受 "block"（安全评审裁定 1）
		GrayIPPerMin int    `json:"grayIpPerMin"` // 灰区单 IP 上限，默认 5/分钟
		CacheTTLMin  int    `json:"cacheTtlMin"`  // 指纹缓存 TTL，默认 60 分钟
		Degrade      *bool  `json:"degrade"`      // 引擎不可用时降级为规则判定，默认 true；false 回退旧 503 语义
	} `json:"semanticGuard"`
	Router struct {
		EpsilonStart float64 `json:"epsilonStart"` // ε-greedy 初始探索率，默认 0.1
		EpsilonMin   float64 `json:"epsilonMin"`   // 衰减下限，默认 0.02
		Enabled      *bool   `json:"enabled"`      // 默认 true（静态路由不受影响，仅叠加探索）
	} `json:"router"`
	// Tier1 v3.0.1 系统原生命令探测（安全评审裁定 TSG-TIER1-2026-0929）。
	// 关闭仅影响硬件评估精度（回退 Tier 0），security-core 不受影响。
	Tier1 struct {
		Enabled         *bool `json:"enabled"`         // 默认 true，用户可关（[TIER1_TOGGLE]）
		CacheTTLSeconds int   `json:"cacheTtlSeconds"` // 静态属性缓存 TTL，60-3600 clamp，默认 300
	} `json:"tier1"`
	// Sidecar v3.0.1 外置模块宿主（v3.0.0 定稿协议）：modules.d/{id}.json manifest
	// 声明模块入口，artifact 的 SHA-256 摘要由管理员钉扎于此（安全评审裁定 3）——
	// 校验不过拒绝加载并审计；config 为经 /init 下发给模块的配置（模块自声明 schema）。
	Sidecar struct {
		Modules map[string]SidecarPin `json:"modules"`
	} `json:"sidecar"`
}

type SidecarPin struct {
	SHA256 string          `json:"sha256"` // modules.d/{id}/<artifact> 的 SHA-256（hex，小写）
	Config json.RawMessage `json:"config"` // 可选：POST /init 下发给模块的配置原文
}

// ---- 来自 model_alias.go ----

type ModelAlias struct {
	Alias      string `json:"alias"`      // 短别名，如 "c37"
	Target     string `json:"target"`     // 目标完整模型名，如 "claude-3-7-sonnet-20250219"
	ProviderID string `json:"providerId"` // 可选：强制路由到指定 provider（空则走自动解析）
}

// ---- 来自 mtls.go ----

type MTLSConfig struct {
	Enabled            bool   `json:"enabled"`
	ServerCertPath     string `json:"server_cert_path"`
	ServerKeyPath      string `json:"server_key_path"`
	ClientCAPath       string `json:"client_ca_path"`       // for server-side client validation
	ClientCertPath     string `json:"client_cert_path"`     // for outbound client cert
	ClientKeyPath      string `json:"client_key_path"`      // for outbound client key
	InsecureSkipVerify bool   `json:"insecure_skip_verify"` // dev only, default false
	SessionTickets     bool   `json:"session_tickets"`      // 0-RTT style resumption
}

// ---- 来自 oauth.go ----

type OAuthCfg struct {
	Enabled           bool              `json:"enabled"`
	IssuerURL         string            `json:"issuerUrl"` // 如 https://idp.example.com/realms/main
	ClientID          string            `json:"clientId"`
	ClientSecret      string            `json:"clientSecret"`
	RedirectURL       string            `json:"redirectUrl"` // 如 http://127.0.0.1:18889/oauth/callback
	Scope             string            `json:"scope"`       // 默认 openid profile
	RoleClaim         string            `json:"roleClaim"`   // 默认 roles
	RoleMap           map[string]string `json:"roleMap"`     // IdP 角色 → TSG 角色
	DefaultRole       string            `json:"defaultRole"` // 无映射时回退（空=拒绝）
	SessionTTLMinutes int               `json:"sessionTtlMinutes"`
	UserClaim         string            `json:"userClaim"` // 默认 preferred_username
}

// ---- 来自 perm_tier.go ----

type PermTierCfg struct {
	Mode       string `json:"mode"`       // observe（默认，观察期）| auto（生效）| off（关闭）
	L3         string `json:"l3"`         // deny（默认，直接拒）| confirm（每次确认后放行一次）
	ObservedAt string `json:"observedAt"` // 观察期起点（RFC3339）；空 = 用户显式选了观察模式，不到期
}

// ---- 来自 persona.go ----

type Persona struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Description       string            `json:"description"`
	Icon              string            `json:"icon"`
	AgeRange          string            `json:"ageRange"`  // 适配年龄段
	ShortTags         []string          `json:"shortTags"` // 快捷标签
	DefaultModules    map[string]bool   `json:"defaultModules"`
	DefaultConnectors []string          `json:"defaultConnectors"`
	DefaultMCPTools   []string          `json:"defaultMCPTools"`
	DefaultChatbox    string            `json:"defaultChatbox"` // 默认 chatbox 角色
	ModelPrefs        PersonaModelPrefs `json:"modelPrefs"`
	ResourceStrategy  ResourceStrategy  `json:"resourceStrategy"`
	ChainOpt          ChainOptimization `json:"chainOptimization"`
	MemoryPrompt      string            `json:"memoryPrompt"` // 写入全局记忆的提示词
}

type PersonaModelPrefs struct {
	PreferredProviders []string `json:"preferredProviders"` // 优先 provider 顺序
	RequiredCaps       []string `json:"requiredCaps"`       // 必需能力
	NiceToHaveCaps     []string `json:"niceToHaveCaps"`     // 锦上添花能力
	FallbackTier       string   `json:"fallbackTier"`       // 降档目标 tier
	ContextWindowMin   int      `json:"contextWindowMin"`   // 最小上下文窗口需求
}

type ResourceStrategy struct {
	MaxConcurrent  int      `json:"maxConcurrent"`  // 最大并发请求
	CachePriority  bool     `json:"cachePriority"`  // 优先走缓存
	LowPowerMode   bool     `json:"lowPowerMode"`   // 低功耗模式
	StabilityFirst bool     `json:"stabilityFirst"` // 稳定性优先（学生等）
	PreloadModels  []string `json:"preloadModels"`  // 预加载模型列表
}

type ChainOptimization struct {
	OptimizeTextGen bool   `json:"optimizeTextGen"` // 文字生成链路优化
	FloatingWidget  bool   `json:"floatingWidget"`  // 启用悬浮框
	ToolChainPref   string `json:"toolChainPref"`   // 工具链偏好
	RetryPolicy     string `json:"retryPolicy"`     // 重试策略：gentle / aggressive
	TimeoutBoostMs  int    `json:"timeoutBoostMs"`  // 超时增益（ms）
}

type PersonaState struct {
	CurrentID          string    `json:"currentId"`
	SelectedAt         time.Time `json:"selectedAt"`
	AutoModulesApplied bool      `json:"autoModulesApplied"`
	AutoMemoryWritten  bool      `json:"autoMemoryWritten"`
}

type V38Config struct {
	Persona PersonaState `json:"persona"`
}

// KeypointCfg 关键点编排持久化配置。预设/顺序/禁用与按关键点的覆盖都保存在 config.json。
type KeypointCfg struct {
	Preset       string                      `json:"preset,omitempty"`   // auto | speed | balanced | stability
	Order        []string                    `json:"order,omitempty"`    // 同阶段内的排序提示；跨阶段由安全等级强制排序
	Disabled     []string                    `json:"disabled,omitempty"` // 禁用列表；安全关键点永远忽略禁用
	Overrides    map[string]KeypointOverride `json:"overrides,omitempty"`
	ActiveCanvas string                      `json:"activeCanvas,omitempty"` // 当前生效的画布工作流 ID
}

// KeypointOverride 单个关键点的覆盖项。Enabled 为 nil 表示跟随默认。
type KeypointOverride struct {
	Enabled  *bool             `json:"enabled,omitempty"`
	Model    string            `json:"model,omitempty"`
	Strategy string            `json:"strategy,omitempty"`
	Options  map[string]string `json:"options,omitempty"`
}

// CanvasCfg 画布工作流集合。
type CanvasCfg struct {
	Flows []CanvasFlow `json:"flows,omitempty"`
}

// CanvasFlow 一张可保存/激活/编译为智能体计划的节点图。
type CanvasFlow struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Persona     string          `json:"persona,omitempty"`
	Nodes       []CanvasNode    `json:"nodes"`
	Edges       []CanvasEdge    `json:"edges"`
	Schedule    *CanvasSchedule `json:"schedule,omitempty"`
	Version     int             `json:"version,omitempty"`
	UpdatedAt   time.Time       `json:"updatedAt,omitempty"`
}

// CanvasSchedule 画布定时触发配置（v5.5.98）：intervalMinutes 与 cron 二选一。
type CanvasSchedule struct {
	Enabled         bool   `json:"enabled"`
	Mode            string `json:"mode,omitempty"` // interval | cron
	IntervalMinutes int    `json:"intervalMinutes,omitempty"`
	Cron            string `json:"cron,omitempty"` // 5 字段：分 时 日 月 周
	Timezone        string `json:"timezone,omitempty"`
	Goal            string `json:"goal,omitempty"`
	Model           string `json:"model,omitempty"`
	Persona         string `json:"persona,omitempty"`
}

// CanvasNode 画布节点。Type 决定哪些字段生效。
type CanvasNode struct {
	ID          string            `json:"id"`
	Type        string            `json:"type"` // trigger|keypoint|model|agent|tool|module|plugin|collab|condition|review|note
	Label       string            `json:"label,omitempty"`
	Keypoint    string            `json:"keypoint,omitempty"`
	Model       string            `json:"model,omitempty"`
	AgentID     string            `json:"agentId,omitempty"`
	Tool        string            `json:"tool,omitempty"`
	Module      string            `json:"module,omitempty"`
	Action      string            `json:"action,omitempty"`
	Plugin      string            `json:"plugin,omitempty"`
	RemoteAgent string            `json:"remoteAgent,omitempty"`
	Skill       string            `json:"skill,omitempty"`
	Input       string            `json:"input,omitempty"`
	Config      map[string]string `json:"config,omitempty"`
	X           float64           `json:"x,omitempty"`
	Y           float64           `json:"y,omitempty"`
}

// CanvasEdge 画布有向边。Condition 节点用 Label=true/false 区分分支。
type CanvasEdge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label,omitempty"`
}

// ---- 来自 tenant.go ----

type TenantsCfg struct {
	GlobalTokenCapPerDay int         `json:"globalTokenCapPerDay"` // 全局 token 硬上限（各租户配额之和不得超过）
	Tenants              []TenantCfg `json:"list"`
}

type TenantCfg struct {
	ID                 string          `json:"id"`
	Name               string          `json:"name"`
	Enabled            *bool           `json:"enabled"` // 默认 true
	Quota              TenantQuota     `json:"quota"`
	Router             TenantRouter    `json:"router"`
	RateLimit          TenantRateLimit `json:"rateLimit"`
	Groups             []GroupCfg      `json:"groups"`
	AuditRetentionDays int             `json:"auditRetentionDays"` // 运营项：租户审计保留期（天，0=随全局）
}

type TenantQuota struct {
	TokensPerDay         int `json:"tokensPerDay"`         // 租户日配额（0=不限）
	TokensPerUserPerDay  int `json:"tokensPerUserPerDay"`  // 单用户日配额
	TokensPerGroupPerDay int `json:"tokensPerGroupPerDay"` // 单组日配额
}

type TenantRouter struct {
	PreferredBackends []string `json:"preferredBackends"`
}

type TenantRateLimit struct {
	ChatPerMin  int `json:"chatPerMin"`
	AdminPerMin int `json:"adminPerMin"`
	ModelPerMin int `json:"modelPerMin"`
}

type GroupCfg struct {
	ID     string        `json:"id"`
	Name   string        `json:"name"`
	Quota  *TenantQuota  `json:"quota,omitempty"`  // 组级配额（Rule C：须 ≤ 租户配额）
	Router *TenantRouter `json:"router,omitempty"` // 组级路由偏好（取值范围同租户）
}

// ---- 来自 token_meter.go ----

type Pricing struct {
	Input  float64 `json:"input"`
	Output float64 `json:"output"`
}
