package main

import (
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/kingdom"
	"github.com/HP-jh/TarsSecureGuard/pkg/mcp"
	"github.com/HP-jh/TarsSecureGuard/pkg/mcp/community"
)

// ===================== 常量 =====================
const (
	port          = 18889
	modelPort     = 18890
	lmStudioBase  = "http://127.0.0.1:1234"
	ollamaBase    = "http://127.0.0.1:11434"
	apiKeyDefault = "tars-gateway-key"
	// 安全边界常量
	maxBodyBytes          = 5 << 20  // 单个 API 请求体上限 5MB
	maxFetchBytes         = 2 << 20  // 网页抓取/搜索单次读取上限 2MB
	maxOpenAPIBytes       = 10 << 20 // OpenAPI 文档读取上限 10MB
	maxModelDownloadBytes = 64 << 30 // 模型下载大小上限 64GB
	rateLimitWindow       = 10 * time.Second
	rateLimitMax          = 120 // 每 IP 每窗口最大请求数
	wafLogLimit           = 500
	memoryLimit           = 1024
)

// 版本号（v2.1.0 起为 var：构建时经 -ldflags "-X main.version=..." 注入，源码内为默认值）
var version = "5.5.96"

// 运行时解析的应用路径（默认以 exe 所在目录为基准，见 resolvePaths）
var (
	modelDir   string
	llamaDir   string
	configPath string
)

// 授权读写根（文件工具安全边界，由 resolvePaths 依据配置与默认布局填充）
var allowedRoots []string

// ===================== 全局状态 =====================
var (
	// 按状态域拆锁（v5.5.96）：日志、WAF 日志、请求统计、本地模型生命周期互不阻塞。
	logMu        sync.Mutex
	wafLogMu     sync.Mutex
	statsMu      sync.Mutex
	modelMu      sync.Mutex
	logs         []string
	wafLogs      []string
	startTime    = time.Now()
	totalReq     int
	successReq   int
	failReq      int
	wafBlocks    int
	respTotalMs  int64 // 已处理请求的累计耗时（毫秒），用于计算平均响应时间
	respSamples  int64 // 已计时的请求次数
	modelProcess *os.Process
	modelRunning bool
	currentModel string // 当前加载的本地 GGUF 模型 id
	cfg          Config
	cfgMu        sync.RWMutex
	memory       = map[string]string{}
	memoryMu     sync.Mutex
	// 本地模型启动互斥（防止并发重复拉起 llama-server）
	starting bool
	// WAF 速率限制状态
	rlMu   sync.Mutex
	rlHits = map[string]*rlEntry{}
	// 可复用的 HTTP 客户端（避免每次请求新建连接）
	// v4.6.3 SSRF 统一防护：出站按「目标是否用户/模型可控」分两池——
	//   fetchClient / downloadClient：目标 URL 来自工具参数 / API 请求体，
	//     走 ssrfGuardedClient（连接时实际 IP 校验 + 禁自动重定向）；
	//   httpClientShort / httpClientLong：固定端点（127.0.0.1 运行时、云端
	//     provider baseURL 由运维配置决定），保留共享连接池，但 Transport
	//     接入 ssrfSafeDialContext(true,true)——仅放行回环+私网，链路本地/
	//     云元数据/组播/未指定仍拒绝。
	httpClientShort = &http.Client{Timeout: 30 * time.Second}
	httpClientLong  = &http.Client{Timeout: 300 * time.Second}
	fetchClient     = ssrfGuardedClient(30 * time.Second) // 网页抓取 / OpenAPI 文档 / 搜索源
	downloadClient  = ssrfGuardedClient(0)                // 模型下载专用：超时由请求 context 控制
	// v4.9.0 kingdom：动物分类学架构注册中心
	kingdomRegistry *kingdom.Registry
	// v4.16.0 MCP Marketplace
	mcpMarketplace *mcp.Marketplace
	// v4.17.0 Community Marketplace
	mcpCommunity *community.CommunityMarketplace
)
