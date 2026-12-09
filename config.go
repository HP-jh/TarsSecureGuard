package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// ===================== 配置 =====================
// V4101Config v4.10.1 Surpass 扩展段（顶层键：modelAliases / stickyRouter）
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
		TrustedKeys      []string `json:"trustedKeys"`      // base64 公钥，可多把轮换
		RequireSignature bool     `json:"requireSignature"` // true = 无签名拒装
	} `json:"update"`
	// Mesh 去中心化组网（v5.0 最小实现，默认关闭）
	Mesh struct {
		Enabled  bool     `json:"enabled"`
		NodeID   string   `json:"nodeId"`
		AgentID  string   `json:"agentId"`
		Level    int      `json:"level"`
		Endpoint string   `json:"endpoint"`
		Peers    []string `json:"peers"`
	} `json:"mesh"`
	// Community 社区 MCP 包信任策略（验证锚 + 未签名策略）
	Community struct {
		TrustedKeys   []string `json:"trustedKeys"`   // base64 Ed25519 公钥，可多把轮换
		AllowUnsigned bool     `json:"allowUnsigned"` // 显式放行未签名包（默认 false）
	} `json:"community"`
	Security struct {
		WAFEnabled        bool        `json:"wafEnabled"`
		Mode              string      `json:"mode"` // normal | strict（off 已废弃：安全模块不可关闭）
		APIKey            string      `json:"apiKey"`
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
	// v4.15.1 unified install path + persistent data
	InstallRoot string `json:"installRoot"` // empty = platform default
	DataRoot    string `json:"dataRoot"`    // empty = platform default
}

// TripwireCfg tripwire 扫描开关（nil 或未填 = 默认启用）
type TripwireCfg struct {
	Enabled *bool `json:"enabled"`
}

// FirewallCfg 防火墙策略档位（passive | dynamic-ban | os-link，默认 passive）
type FirewallCfg struct {
	Policy      string `json:"policy"`
	BanDuration string `json:"banDuration"` // dynamic-ban 封禁时长，默认 10m
}

// DirectCfg 系统直连层传输切换（native | grpc-sidecar，默认 native）
type DirectCfg struct {
	Transport   string `json:"transport"`
	GRPCSidecar struct {
		Address string `json:"address"` // 仅允许 127.0.0.1/localhost/unix socket
	} `json:"grpcSidecar"`
}

// CustomAgentDef 用户自定义 agent 角色
type CustomAgentDef struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Prompt string `json:"prompt"`
	Model  string `json:"model"` // 绑定模型（可空 = auto）
}

// User 单用户配置（RBAC）
type User struct {
	Name    string   `json:"name"`
	APIKey  string   `json:"apiKey"`
	Role    string   `json:"role"`   // admin | user | readonly | team_lead | auditor | global_admin | global_auditor
	Tenant  string   `json:"tenant"` // v3.0.4 所属租户（空 = default；全局角色忽略）
	Groups  []string `json:"groups"` // v3.0.4 所属组（组级配额 / 组级审计视图）
	Enabled bool     `json:"enabled"`
}

type CloudCfg struct {
	Name    string   `json:"name"`
	BaseURL string   `json:"baseUrl"`
	APIKey  string   `json:"apiKey"`
	Models  []string `json:"models"`
}

// ProviderOverride v3.2.0 单个 provider 的运行时覆盖（config.json providers 段）
type ProviderOverride struct {
	APIKey  string   `json:"apiKey"`
	BaseURL string   `json:"baseUrl"`
	Enabled *bool    `json:"enabled"`
	Models  []string `json:"models"`
}

// V32Config v3.2.0 连接层扩展段（顶层键：providers / circuit / responseCache / pool）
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

// V35Config v3.5.0 极致模块化与自适应扩展段（顶层键：ui / moduleProfiles）
type V35Config struct {
	UI struct {
		Mode string `json:"mode"` // beginner | advanced（默认 advanced）
	} `json:"ui"`
	ModuleProfiles map[string]map[string]bool `json:"moduleProfiles"` // 自定义裁剪档案（快照）
}

// V33Config v3.3.0 转换中枢扩展段（顶层键：capabilities / modelCaps）
// V34Config v3.4.0 测量器扩展段（顶层键：pricing）
type V34Config struct {
	Pricing struct {
		Overrides map[string]*Pricing `json:"overrides"` // 定价覆盖层：provider/model 或裸模型 → 定价
	} `json:"pricing"`
	Connectors []ConnectorInstance `json:"connectors"` // 连接器实例（v3.4.0 连接器生态）
}

// V33Config v3.3.0 转换中枢扩展段（顶层键：capabilities / modelCaps）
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
}

func loadConfig() {
	// 配置变了，值层密钥缓存必须立刻失效，否则新 key 不会被清洗
	defer invalidateSecretCache()
	// v5.0 接线：别名表随配置加载/热重载重建（此前 initModelAliases 从未被调用，
	// 导致 modelAliases 配置项完全失效）
	defer initModelAliases()
	cfg = Config{}
	cfg.Security.WAFEnabled = true
	cfg.Security.Mode = "normal"
	cfg.Security.APIKey = apiKeyDefault
	// v5.4.1 修复：审计与 PII 脱敏的默认开启必须在"无配置文件"路径上同样生效。
	// 此前默认 true 只在"读到配置且文件里没有该键"的分支里补——全新安装第一次
	// loadConfig 走不到那个分支，saveConfig 把零值 false 固化进 config.json，
	// 之后每次启动都当成"用户显式关闭"，审计哈希链默认静默不落盘。
	cfg.Security.AuditLogEnabled = true
	cfg.Security.PIIMaskEnabled = true
	cfg.Search.Engine = "builtin"
	cfg.MCP.ExternalServers = []ExtServer{}
	parsed := false
	freshInstall := false
	if _, statErr := os.Stat(configPath); statErr != nil {
		freshInstall = true // v3.0.4：全新安装（无 config.json）——默认密钥通道显式化的判定依据
	}
	if data, err := os.ReadFile(configPath); err == nil {
		// 剥离 UTF-8 BOM：记事本等编辑器保存的 JSON 可能带 BOM，Go 解析会失败
		data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
		// 版本化：迁移到当前 schema；失败即记录并拒绝使用这份配置（fail-closed）
		migratedData, schemaChanged, schemaErr := applyConfigSchema(data, configPath)
		if schemaErr != nil {
			configLoadErr = schemaErr
			logMsg(fmt.Sprintf("[config] schema 校验失败：%v", schemaErr))
			return
		}
		if schemaChanged {
			data = migratedData
		}
		var c Config
		if json.Unmarshal(data, &c) == nil {
			cfg = c
			parsed = true
			// v3.0.0：加载 v3 扩展段（resource / rateLimit / ipReputation）
			loadV3Config(data)
			// v3.0.1：cfg 侧扩展段布尔指针默认值补齐（nil → true），避免落盘 "enabled": null；
			// 语义与 v3Config() 读取侧默认（nil = 开启）一致
			for _, p := range []**bool{
				&cfg.V3Config.IPReputation.Enabled,
				&cfg.V3Config.SemanticGuard.Enabled,
				&cfg.V3Config.Router.Enabled,
				&cfg.V3Config.Tier1.Enabled,
			} {
				if *p == nil {
					t := true
					*p = &t
				}
			}
			// 配置中未显式声明 wafEnabled 时保持默认开启（bool 零值会误关 WAF）
			if !bytes.Contains(data, []byte(`"wafEnabled"`)) {
				cfg.Security.WAFEnabled = true
			}
			// 审计日志默认开启
			if !bytes.Contains(data, []byte(`"auditLogEnabled"`)) {
				cfg.Security.AuditLogEnabled = true
			}
			// v4.34.0 CSP 默认启用（未显式声明时保持开启）
			if !bytes.Contains(data, []byte(`"cspEnabled"`)) {
				cfg.Security.CSP.Enabled = true
			}
		}
	}
	// 默认值兜底
	if cfg.Security.APIKey == "" {
		cfg.Security.APIKey = apiKeyDefault
	}
	if cfg.Security.Mode == "" {
		cfg.Security.Mode = "normal"
	}
	if cfg.Search.Engine == "" {
		cfg.Search.Engine = "builtin"
	}
	if cfg.MCP.ExternalServers == nil {
		cfg.MCP.ExternalServers = []ExtServer{}
	}
	// v4.34.0 CSP 默认值兜底
	if !cfg.Security.CSP.Enabled && cfg.Security.CSP.CustomPolicy == "" && cfg.Security.CSP.ReportURI == "" {
		cfg.Security.CSP.Enabled = true
	}
	// v5.5.58：权限三档默认观察期。mode 空 → observe（只记不拦），并记下起点，
	// 满 7 天后 permTierMode() 自动折算成 auto，用户不需要手动改配置。
	// 用户显式写 mode=observe 但没写 observedAt 时，视为"我要一直观察"，不到期。
	if cfg.PermTier.Mode == "" {
		cfg.PermTier.Mode = "observe"
		if cfg.PermTier.ObservedAt == "" {
			cfg.PermTier.ObservedAt = time.Now().Format(time.RFC3339)
		}
	}
	if cfg.PermTier.L3 == "" {
		cfg.PermTier.L3 = "deny"
	}
	// v3.2.0：providers 段默认空 map（避免落盘 null）；响应缓存开关 nil → true
	if cfg.V32Config.Providers == nil {
		cfg.V32Config.Providers = map[string]ProviderOverride{}
	}
	if cfg.V32Config.ResponseCache.Enabled == nil {
		t := true
		cfg.V32Config.ResponseCache.Enabled = &t
	}
	// 环境变量可覆盖敏感 Key（防止明文落盘）
	if v := os.Getenv("TARS_API_KEY"); v != "" {
		cfg.Security.APIKey = v
	}
	if v := os.Getenv("TARS_OPENAI_KEY"); v != "" {
		cfg.Cloud.OpenAI.APIKey = v
	}
	if v := os.Getenv("TARS_DEEPSEEK_KEY"); v != "" {
		cfg.Cloud.DeepSeek.APIKey = v
	}
	if v := os.Getenv("TARS_SEARCH_KEY"); v != "" {
		cfg.Search.APIKey = v
	}
	// 解析应用路径（模型目录 / llama 引擎目录 / 授权读写根）
	resolvePaths()
	// v2.0.0：安全纠正 + 模块开关应用 + 直连/防火墙档位校验
	// （loadConfig 是启动加载与热重载的共同入口，两条路径都生效）
	validateAndCorrectConfig()
	applyModulesFromConfig()
	// v3.0.4 [ZT_EXPLICIT]：白名单值域校验——IP 白名单禁 CIDR/通配（精确 IP 才可放行）、
	// 文件根必须绝对路径且无通配；非法值剔除并审计（不拒绝整份配置，坏值出局）
	wlValidateOnLoad()
	// v3.0.4 零信任：默认密钥通道处置（全新安装显式化 / 存量升级自动轮换）。
	// 仅在配置解析成功或全新安装时执行——解析失败（损坏文件）保持内存默认态待修复，
	// 避免每次启动都随机轮换导致密钥漂移。
	if parsed || freshInstall {
		enforceDefaultKeyChannel(freshInstall)
	}
	// v3.0.4 多租户：用户归属校验（失败回退上一版本用户表）+ 租户配置校验
	// （失败保持上一版本生效，[CFG_ATOMIC_SWAP]）+ 全局收紧级联
	applyTenantsFromLoad()
	// 仅当配置解析成功（或全新安装首建）时才回写（解析失败时绝不覆盖用户文件）；
	// 回写必须发生在纠正之后，确保后门值（wafEnabled:false / mode:"off"）不会原样落盘
	if parsed || freshInstall {
		saveConfig()
	}
	// v3.0.4 零信任：白名单基线对账（boot 建基线/完整性校验；热重载 diff 审计）。
	// 置于 saveConfig 之后：基线失配回退的值已随本次回写持久化，篡改值被淘汰出局。
	wlReconcile("load")
	// 记录当前配置文件指纹，作为热重载的基线（含纠正后回写的内容，防止自触发）
	markConfigLoaded()
}

// validateAndCorrectConfig 安全铁律校验：安全保护模块不可关闭。
// v1.x 的 security.wafEnabled:false 与 mode:"off" 是「关安全模块」的后门，v2.0 封堵：
// 配置校验遇到即自动纠正并落审计 CONFIG_CORRECTED（记录原始值与纠正值）。
func validateAndCorrectConfig() {
	if !cfg.Security.WAFEnabled {
		auditLog("CONFIG_CORRECTED", "system", "security.wafEnabled=false -> true（安全模块不可关闭）")
		cfg.Security.WAFEnabled = true
	}
	if cfg.Security.Mode != "strict" && cfg.Security.Mode != "normal" {
		auditLog("CONFIG_CORRECTED", "system", fmt.Sprintf("security.mode=%q -> \"normal\"（off 已废弃）", cfg.Security.Mode))
		cfg.Security.Mode = "normal"
	}
	// 防火墙档位白名单；空值按 v1 兼容逻辑解析（firewallLock 启用且 Windows -> os-link，否则 passive）
	switch cfg.Security.Firewall.Policy {
	case "", fwPolicyPassive, fwPolicyDynamicBan, fwPolicyOSLink:
	default:
		auditLog("CONFIG_CORRECTED", "system", fmt.Sprintf("security.firewall.policy=%q -> \"passive\"", cfg.Security.Firewall.Policy))
		cfg.Security.Firewall.Policy = fwPolicyPassive
	}
	if cfg.Security.Firewall.Policy == "" {
		if firewallLockEnabled() && runtime.GOOS == "windows" {
			cfg.Security.Firewall.Policy = fwPolicyOSLink // 保持 v1 Windows 行为
		} else {
			cfg.Security.Firewall.Policy = fwPolicyPassive
		}
	}
	// 直连档位白名单
	switch cfg.Direct.Transport {
	case "", "native", "grpc-sidecar":
	default:
		auditLog("CONFIG_CORRECTED", "system", fmt.Sprintf("direct.transport=%q -> \"native\"", cfg.Direct.Transport))
		cfg.Direct.Transport = "native"
	}
	if cfg.Direct.Transport == "" {
		cfg.Direct.Transport = "native"
	}
}

func saveConfig() {
	defer invalidateSecretCache()
	// 落盘永远带当前 schemaVersion，避免老配置反复被迁移
	cfg.SchemaVersion = currentSchemaVersion
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return
	}
	if err := writeConfigAtomic(data); err != nil {
		logMsg("[CONFIG] 保存失败: " + err.Error())
	}
}

// saveConfigChecked v3.3.0：带错误返回的保存（能力覆盖层写入用）
func saveConfigChecked() error {
	defer invalidateSecretCache()
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeConfigAtomic(data)
}

// writeConfigAtomic 先写同目录临时文件、fsync、再 rename，避免进程崩溃/断电
// 把 config.json 截成半截；落盘后强制 0600，修复“文件已存在时 WriteFile
// 不改变原权限”导致含密钥配置可能保持 0644 的问题。
func writeConfigAtomic(data []byte) error {
	dir := filepath.Dir(configPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tsg-config-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	_ = tmp.Chmod(0o600)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, configPath); err != nil {
		// Windows 某些文件系统不允许 rename 覆盖目标：退回直接写，仍强制 0600。
		if werr := os.WriteFile(configPath, data, 0o600); werr != nil {
			return werr
		}
	}
	return os.Chmod(configPath, 0o600)
}

// ===================== 路径解析（开源化：默认以 exe 所在目录为基准） =====================

// appDir 返回应用数据目录；所有默认路径都以此为基准，解压即用。
// v3.2.1：桌面客户端（Tauri 壳）通过 TSG_APP_DIR 指向系统用户数据目录——
// 桌面安装位置（Windows Program Files、Linux /usr/bin、macOS /Applications、
// AppImage 只读 squashfs）对普通用户不可写，直接沿用 exe 目录会导致
// config.json / logs / gateway-key.txt 落盘失败。
// CLI / systemd / Docker 部署不设该变量，行为与历史版本完全一致。
func appDir() string {
	if d := os.Getenv("TSG_APP_DIR"); d != "" {
		return d
	}
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

func isDir(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// resolveConfigPath 决定配置文件位置：
// -config 参数 > 环境变量 TARS_CONFIG > exe 同目录 config.json > exe 父目录 config.json > 当前目录
func resolveConfigPath() {
	for i, a := range os.Args {
		if (a == "-config" || a == "--config") && i+1 < len(os.Args) {
			configPath = os.Args[i+1]
			return
		}
	}
	if v := os.Getenv("TARS_CONFIG"); v != "" {
		configPath = v
		return
	}
	d := appDir()
	for _, c := range []string{filepath.Join(d, "config.json"), filepath.Join(d, "..", "config.json")} {
		if fileExists(c) {
			configPath = c
			return
		}
	}
	if fileExists("config.json") {
		configPath = "config.json"
		return
	}
	configPath = filepath.Join(d, "config.json")
}

// resolvePaths 依据配置（cfg.Paths）或默认布局解析应用路径，
// 并把探测结果回写 cfg.Paths 以便 saveConfig 持久化、用户可手工编辑。
func resolvePaths() {
	exeDir := appDir()
	if cfg.Paths.ModelDir != "" {
		modelDir = cfg.Paths.ModelDir
	} else {
		modelDir = filepath.Join(exeDir, "Models")
		for _, c := range []string{
			filepath.Join(exeDir, "Models"),
			filepath.Join(exeDir, "..", "Models"),
			filepath.Join(exeDir, "..", "..", "Models"),
		} {
			if isDir(c) {
				modelDir = c
				break
			}
		}
		cfg.Paths.ModelDir = modelDir
	}
	if cfg.Paths.LlamaDir != "" {
		llamaDir = cfg.Paths.LlamaDir
	} else {
		llamaDir = filepath.Join(exeDir, "llama")
		for _, c := range []string{
			filepath.Join(exeDir, "llama"),
			filepath.Join(exeDir, "..", "llama"),
			filepath.Join(exeDir, "..", "..", "llama"),
		} {
			if isDir(c) {
				llamaDir = c
				break
			}
		}
		cfg.Paths.LlamaDir = llamaDir
	}
	if len(cfg.Paths.AllowedRoots) > 0 {
		allowedRoots = append([]string(nil), cfg.Paths.AllowedRoots...)
		return
	}
	roots := []string{exeDir}
	if home, err := os.UserHomeDir(); err == nil {
		for _, sub := range []string{"Desktop", "Documents", "Downloads", "Doubao"} {
			if isDir(filepath.Join(home, sub)) {
				roots = append(roots, filepath.Join(home, sub))
			}
		}
	}
	parent := filepath.Dir(exeDir)
	if isDir(parent) && filepath.Clean(parent) != filepath.Clean(exeDir) {
		roots = append(roots, parent)
	}
	allowedRoots = roots
	cfg.Paths.AllowedRoots = append([]string(nil), roots...)
}

// exeDrive 返回磁盘占用统计的基准路径（v2.1.0 跨平台修复）：
//   - Windows：exe 所在盘符根（如 C:\），保持 v1/v2.0 行为
//   - Linux / macOS：exe 所在目录（此前硬编码回落 C:\，导致 Statfs 恒失败、
//     硬件评估磁盘分恒为 0 的哑分）
func exeDrive() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	if runtime.GOOS == "windows" && len(exe) >= 3 && exe[1] == ':' {
		return string(exe[0]) + `:\`
	}
	return filepath.Dir(exe)
}

// ===================== 配置路径写入 =====================
func setJSONPath(root map[string]interface{}, path string, value interface{}) {
	parts := strings.Split(path, ".")
	cur := root
	for i, p := range parts {
		if i == len(parts)-1 {
			cur[p] = value
			return
		}
		next, ok := cur[p].(map[string]interface{})
		if !ok {
			next = map[string]interface{}{}
			cur[p] = next
		}
		cur = next
	}
}

// ===================== 配置热重载（新增：v1.0.2 功能强化） =====================
//
// 采用轮询 + 文件内容哈希的方式监听 config.json 变化（不引入外部依赖），
// 检测到变化且文件可完整解析时自动调用 loadConfig 重载，无需重启服务。

var lastCfgHash string // 上次加载时 config.json 的 SHA-256 指纹
var prevCfgJSON []byte // 热重载前一份合法配置的 JSON 快照（供回滚）
var prevCfgHash string // 回滚基线的指纹

// configHash 计算配置文件的 SHA-256 指纹；读取失败返回空串
func configHash() string {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum)
}

// markConfigLoaded 记录当前配置文件指纹（loadConfig 完成后调用，作为变更检测基线）
func markConfigLoaded() {
	lastCfgHash = configHash()
}

// configParsable 预检配置文件当前内容是否为合法 JSON（容忍 UTF-8 BOM）。
// 用于过滤编辑器保存过程中的“半写状态”，避免把瞬时不完整的文件重载进来。
func configParsable() bool {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return false
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	var probe Config
	return json.Unmarshal(data, &probe) == nil
}

// configDiff 生成两段 JSON 的字段级差异摘要（扁平键值对）
func configDiff(oldJSON, newJSON []byte) string {
	var oldM, newM map[string]interface{}
	json.Unmarshal(oldJSON, &oldM)
	json.Unmarshal(newJSON, &newM)
	var changes []string
	flattenDiff("", oldM, newM, &changes)
	if len(changes) == 0 {
		return "无字段级差异"
	}
	if len(changes) > 20 {
		changes = append(changes[:20], "...")
	}
	return strings.Join(changes, "; ")
}
func flattenDiff(prefix string, oldM, newM map[string]interface{}, out *[]string) {
	allKeys := map[string]bool{}
	for k := range oldM {
		allKeys[k] = true
	}
	for k := range newM {
		allKeys[k] = true
	}
	for k := range allKeys {
		path := k
		if prefix != "" {
			path = prefix + "." + k
		}
		ov, oe := oldM[k]
		nv, ne := newM[k]
		if !oe && ne {
			*out = append(*out, path+"=新增")
			continue
		}
		if oe && !ne {
			*out = append(*out, path+"=删除")
			continue
		}
		om, oIsMap := ov.(map[string]interface{})
		nm, nIsMap := nv.(map[string]interface{})
		if oIsMap && nIsMap {
			flattenDiff(path, om, nm, out)
		} else {
			oldS := fmt.Sprintf("%v", ov)
			newS := fmt.Sprintf("%v", nv)
			if oldS != newS {
				// R3：密钥类字段只记"变更了"，绝不把新值写进审计
				if isSecretKeyName(k) {
					*out = append(*out, path+"=变更(***)")
					continue
				}
				*out = append(*out, path+"="+scrubSecretValues(newS))
			}
		}
	}
}

// revertConfig 回滚到上一份合法配置
func revertConfig() error {
	if len(prevCfgJSON) == 0 {
		return fmt.Errorf("无可用回滚快照")
	}
	var c Config
	if err := json.Unmarshal(prevCfgJSON, &c); err != nil {
		return fmt.Errorf("回滚配置解析失败: %w", err)
	}
	cfgMu.Lock()
	cfg = c
	cfgMu.Unlock()
	// 回滚后同步持久化并触发对齐
	saveConfig()
	loadConfig()
	return nil
}

// watchConfig 每 2 秒轮询一次配置文件指纹，变化时自动重载并记录日志。
// 说明：loadConfig 解析成功后会 saveConfig 回写文件（规范化格式），
// 重载完成后以回写后的指纹为新基线，避免自我触发循环重载。
func watchConfig() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		h := configHash()
		if h == "" || h == lastCfgHash {
			continue // 文件不可读或无变化
		}
		if !configParsable() {
			continue // 文件写入未完成（半写状态），等下一轮再试
		}
		// 保存当前合法配置作为回滚基线
		cfgMu.RLock()
		oldJSON, _ := json.Marshal(cfg)
		cfgMu.RUnlock()
		logMsg("[CONFIG] 检测到配置文件变化，自动重载...")
		loadConfig()
		// v5.0 接线：issuer 变更后 OIDC 缓存必须失效；工具白名单/pin 变更同轮失效
		oidcInvalidateMeta()
		invalidateToolAllowCache()
		// 生成差异并审计
		cfgMu.RLock()
		newJSON, _ := json.Marshal(cfg)
		cfgMu.RUnlock()
		diff := configDiff(oldJSON, newJSON)
		prevCfgJSON = oldJSON
		prevCfgHash = lastCfgHash
		auditLog("CONFIG_CHANGE", "system", "外部 config.json 变更已热重载；差异: "+diff)
		// v3.0.1 Tier 1：配置热重载触发缓存全量失效
		//（[TIER1_CACHE_DEGRADE] 条件 3：热重载 / 安全级别变更 / 开关切换 / POLICY_VIOLATION）
		tier1CacheInvalidate("config_hot_reload")
		// v3.2.0：协议适配缓存 / 响应缓存同样全量失效（provider 密钥与端点可能已变）
		v32CacheInvalidate("config_hot_reload")
		// v2.0.0：模块工作者与防火墙档位随配置对齐（路由经 moduleRoute 包装即时生效）
		reconcileModuleWorkers()
		// v3.0.1：sidecar 钉扎 / manifest / 下发配置变化时按需重载（changeKey 不变者不动）
		sidecarHotRescan()
		firewallReconcile()
		// loadConfig 内部 markConfigLoaded 已刷新基线（含 saveConfig 回写后的内容）
		logMsg("[CONFIG] 配置重载完成")
	}
}
