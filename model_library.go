package main

// model_library.go —— v5.5.95 统一模型库（内置主流模型 + provider 注册表 + Hugging Face 索引）。
//
// 设计约束：
//   1. 零第三方依赖：Hugging Face 通过标准 net/http 读取公开模型元数据；
//   2. 核心事实仍来自 providers/*.json / 本地发现；本库只补充"承认的模型谱系"与
//      开源模型目录，不覆盖 provider 是否就绪的判定；
//   3. Hugging Face 仓库规模是百万级，不在二进制里硬编码全量快照。默认按下载量
//      拉取前 N 条生成模型（默认 300，最高 1000），并支持按关键字 refresh 合并；
//      自动读取本地缓存、定期检查更新，状态明确展示待更新数量；
//   4. 所有错误只包装不吞：静态错误用 errors.New，格式化错误全部 %w 包装。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	librarySourceBuiltin     = "builtin"
	librarySourceProvider    = "provider"
	librarySourceLocal       = "local"
	librarySourceHuggingFace = "huggingface"
)

var (
	// hfModelsAPIURL / modelLibraryHTTPClient 可在测试中替换为 httptest 地址。
	hfModelsAPIURL         = "https://huggingface.co/api/models"
	modelLibraryHTTPClient *http.Client
	modelLibraryCacheFile  string

	modelLibraryMu         sync.RWMutex
	modelLibrarySyncMu     sync.Mutex
	modelLibraryCache      = modelLibraryCacheData{Version: 1}
	modelLibraryLoaded     bool
	modelLibraryLastError  string
	modelLibraryLastReport *ModelLibraryUpdateReport
	modelLibrarySyncing    atomic.Bool

	errModelLibraryHTTPStatus = errors.New("Hugging Face 响应状态异常")
)

// LibraryModel 统一模型库条目。规格为近似元数据，以厂商 / Hugging Face 为准。
type LibraryModel struct {
	ID          string   `json:"id"`
	Name        string   `json:"name,omitempty"`
	Provider    string   `json:"provider"`
	Model       string   `json:"model"`
	Family      string   `json:"family,omitempty"`
	Source      string   `json:"source"` // builtin | provider | local | huggingface
	Tier        string   `json:"tier"`   // cloud | local | open
	ContextLen  int      `json:"contextLen,omitempty"`
	MaxOutput   int      `json:"maxOutput,omitempty"`
	Caps        []string `json:"caps,omitempty"`
	Strengths   []string `json:"strengths,omitempty"`
	ParamsB     float64  `json:"paramsB,omitempty"`
	License     string   `json:"license,omitempty"`
	Downloads   int64    `json:"downloads,omitempty"`
	Likes       int      `json:"likes,omitempty"`
	OpenWeights bool     `json:"openWeights,omitempty"`
	Ready       bool     `json:"ready"`
	Version     string   `json:"version,omitempty"`
	UpdatedAt   string   `json:"updatedAt,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Notes       string   `json:"notes,omitempty"`
}

type modelLibraryCacheData struct {
	Version        int                       `json:"version"`
	Query          string                    `json:"query,omitempty"`
	UpdatedAt      time.Time                 `json:"updatedAt"`
	CheckedAt      time.Time                 `json:"checkedAt"`
	PendingNew     int                       `json:"pendingNew"`
	PendingUpdated int                       `json:"pendingUpdated"`
	PendingRemoved int                       `json:"pendingRemoved"`
	LastReport     *ModelLibraryUpdateReport `json:"lastReport,omitempty"`
	Models         []LibraryModel            `json:"models"`
}

// ModelLibraryUpdateReport 一次刷新 / 更新检查的结果。
type ModelLibraryUpdateReport struct {
	Source    string    `json:"source"`
	Query     string    `json:"query,omitempty"`
	Fetched   int       `json:"fetched"`
	Added     int       `json:"added"`
	Updated   int       `json:"updated"`
	Removed   int       `json:"removed"`
	Applied   bool      `json:"applied"`
	CheckedAt time.Time `json:"checkedAt"`
}

// ModelLibraryStatus 模型库对外状态（前端/运维只读快照）。
type ModelLibraryStatus struct {
	Builtin         int                       `json:"builtin"`
	Providers       int                       `json:"providers"`
	Local           int                       `json:"local"`
	HuggingFace     int                       `json:"huggingface"`
	Total           int                       `json:"total"`
	AutoUpdate      bool                      `json:"autoUpdate"`
	UpdateHours     int                       `json:"updateHours"`
	MaxModels       int                       `json:"maxModels"`
	Query           string                    `json:"query,omitempty"`
	LastUpdated     string                    `json:"lastUpdated,omitempty"`
	LastChecked     string                    `json:"lastChecked,omitempty"`
	PendingUpdates  int                       `json:"pendingUpdates"`
	PendingNew      int                       `json:"pendingNew"`
	PendingUpdated  int                       `json:"pendingUpdated"`
	PendingRemoved  int                       `json:"pendingRemoved"`
	UpdateAvailable bool                      `json:"updateAvailable"`
	Syncing         bool                      `json:"syncing"`
	LastError       string                    `json:"lastError,omitempty"`
	LastReport      *ModelLibraryUpdateReport `json:"lastReport,omitempty"`
}

func modelLibraryConfigSnapshot() (auto bool, hours, max int, query string) {
	cfgMu.RLock()
	c := cfg.ModelLibrary
	cfgMu.RUnlock()
	auto = true
	if c.AutoUpdate != nil {
		auto = *c.AutoUpdate
	}
	hours = c.UpdateHours
	if hours <= 0 {
		hours = 24
	}
	if hours > 168 {
		hours = 168
	}
	max = c.MaxModels
	if max <= 0 {
		max = 300
	}
	if max > 1000 {
		max = 1000
	}
	if max < 20 {
		max = 20
	}
	query = strings.TrimSpace(c.Query)
	return
}

func modelLibraryCachePath() string {
	if modelLibraryCacheFile != "" {
		return modelLibraryCacheFile
	}
	return filepath.Join(appDir(), "state", "model-library-hf.json")
}

// modelLibraryInit 从本地缓存恢复 Hugging Face 索引（缺失/损坏时不阻塞启动）。
func modelLibraryInit() {
	modelLibraryMu.Lock()
	if modelLibraryLoaded {
		modelLibraryMu.Unlock()
		return
	}
	modelLibraryLoaded = true
	modelLibraryMu.Unlock()

	path := modelLibraryCachePath()
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var c modelLibraryCacheData
	if err := json.Unmarshal(b, &c); err != nil {
		modelLibraryMu.Lock()
		modelLibraryLastError = "模型库缓存损坏，已忽略"
		modelLibraryMu.Unlock()
		return
	}
	if c.Version == 0 {
		c.Version = 1
	}
	modelLibraryMu.Lock()
	modelLibraryCache = c
	modelLibraryMu.Unlock()
}

func ensureModelLibraryLoaded() {
	modelLibraryMu.RLock()
	loaded := modelLibraryLoaded
	modelLibraryMu.RUnlock()
	if !loaded {
		modelLibraryInit()
	}
}

func saveModelLibraryCacheCopy(c modelLibraryCacheData) error {
	path := modelLibraryCachePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("创建模型库缓存目录失败: %w", err)
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化模型库缓存失败: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("写入模型库缓存失败: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("替换模型库缓存失败: %w", err)
	}
	return nil
}

func modelLibraryCacheSnapshot() modelLibraryCacheData {
	ensureModelLibraryLoaded()
	modelLibraryMu.RLock()
	defer modelLibraryMu.RUnlock()
	c := modelLibraryCache
	c.Models = append([]LibraryModel(nil), modelLibraryCache.Models...)
	if modelLibraryCache.LastReport != nil {
		r := *modelLibraryCache.LastReport
		c.LastReport = &r
	}
	return c
}

// builtinLibraryModel 构造内置种子条目（规格为近似值）。
func builtinLibraryModel(provider, model, family string, ctxLen int, caps, strengths []string, paramsB float64, open bool, license string) LibraryModel {
	return LibraryModel{
		ID: provider + "/" + model, Provider: provider, Model: model, Family: family,
		Source: librarySourceBuiltin, Tier: "cloud", ContextLen: ctxLen,
		Caps: caps, Strengths: strengths, ParamsB: paramsB,
		OpenWeights: open, License: license,
		Notes: "内置主流模型种子（规格为近似值，以厂商/HF 实时数据为准）",
	}
}

// builtinLibraryModels 覆盖主流闭源与开源模型家族。provider 注册表里出现的同名模型
// 会在合并时升级为 provider 条目，并保留这里的上下文/侧重元数据。
func builtinLibraryModels() []LibraryModel {
	type row struct {
		provider, model, family string
		ctx                     int
		caps, strengths         []string
		paramsB                 float64
		open                    bool
		license                 string
	}
	rows := []row{
		// OpenAI
		{"openai", "gpt-4o", "gpt-4o", 128000, []string{capVision, capTools}, []string{strWriting, strVision, strStable}, 0, false, ""},
		{"openai", "gpt-4o-mini", "gpt-4o", 128000, []string{capVision, capTools}, []string{strCheap, strFast}, 0, false, ""},
		{"openai", "gpt-4.1", "gpt-4.1", 1000000, []string{capVision, capTools, capLongContext}, []string{strCode, strWriting}, 0, false, ""},
		{"openai", "gpt-4.1-mini", "gpt-4.1", 1000000, []string{capTools, capLongContext}, []string{strCheap, strFast}, 0, false, ""},
		{"openai", "gpt-4.1-nano", "gpt-4.1", 1000000, []string{capTools, capLongContext}, []string{strFast, strCheap}, 0, false, ""},
		{"openai", "o3", "o-series", 200000, []string{capReasoning, capTools}, []string{strReasoning, strCode}, 0, false, ""},
		{"openai", "o3-mini", "o-series", 200000, []string{capReasoning, capTools}, []string{strReasoning, strCheap}, 0, false, ""},
		{"openai", "o4-mini", "o-series", 200000, []string{capReasoning, capTools}, []string{strReasoning, strFast}, 0, false, ""},
		{"openai", "gpt-5", "gpt-5", 400000, []string{capReasoning, capTools, capLongContext}, []string{strReasoning, strWriting, strStable}, 0, false, ""},
		// Anthropic
		{"anthropic", "claude-sonnet-4-5", "claude-4", 200000, []string{capVision, capTools, capLongContext}, []string{strWriting, strCode, strStable}, 0, false, ""},
		{"anthropic", "claude-opus-4-1", "claude-4", 200000, []string{capVision, capTools, capLongContext}, []string{strWriting, strReasoning}, 0, false, ""},
		{"anthropic", "claude-opus-4", "claude-4", 200000, []string{capVision, capTools, capLongContext}, []string{strWriting, strReasoning}, 0, false, ""},
		{"anthropic", "claude-sonnet-4", "claude-4", 200000, []string{capVision, capTools, capLongContext}, []string{strWriting, strCode}, 0, false, ""},
		{"anthropic", "claude-haiku-4-5", "claude-4", 200000, []string{capVision, capTools, capLongContext}, []string{strCheap, strFast}, 0, false, ""},
		// Google
		{"google-gemini", "gemini-2.5-pro", "gemini-2.5", 1000000, []string{capReasoning, capVision, capTools, capLongContext}, []string{strReasoning, strVision}, 0, false, ""},
		{"google-gemini", "gemini-2.5-flash", "gemini-2.5", 1000000, []string{capVision, capTools, capLongContext}, []string{strCheap, strFast, strVision}, 0, false, ""},
		{"google-gemini", "gemini-2.5-flash-lite", "gemini-2.5", 1000000, []string{capVision, capTools, capLongContext}, []string{strFast, strCheap}, 0, false, ""},
		{"google-gemini", "gemini-2.0-flash", "gemini-2.0", 1000000, []string{capVision, capTools, capLongContext}, []string{strFast, strCheap, strVision}, 0, false, ""},
		// DeepSeek
		{"deepseek", "deepseek-chat", "deepseek-v3", 131072, []string{capTools, capLongContext}, []string{strCode, strCheap, strChinese}, 0, false, ""},
		{"deepseek", "deepseek-reasoner", "deepseek-r1", 131072, []string{capReasoning, capTools}, []string{strReasoning, strChinese}, 0, false, ""},
		{"deepseek", "deepseek-v3", "deepseek-v3", 131072, []string{capTools, capLongContext}, []string{strCode, strCheap, strChinese}, 0, true, "MIT"},
		{"deepseek", "deepseek-r1", "deepseek-r1", 131072, []string{capReasoning, capTools}, []string{strReasoning, strChinese}, 671, true, "MIT"},
		// 通义千问
		{"qwen", "qwen-max", "qwen", 131072, []string{capTools, capLongContext}, []string{strChinese, strWriting}, 0, false, ""},
		{"qwen", "qwen-plus", "qwen", 131072, []string{capTools, capLongContext}, []string{strChinese, strCheap}, 0, false, ""},
		{"qwen", "qwen-turbo", "qwen", 131072, []string{capTools, capLongContext}, []string{strCheap, strFast}, 0, false, ""},
		{"qwen", "qwen3-max", "qwen3", 262144, []string{capReasoning, capTools, capLongContext}, []string{strChinese, strReasoning}, 0, false, ""},
		{"qwen", "qwen3-coder-plus", "qwen3-coder", 262144, []string{capTools, capLongContext}, []string{strCode, strChinese}, 0, false, ""},
		{"qwen", "qwen3-235b-a22b", "qwen3", 131072, []string{capReasoning, capTools}, []string{strReasoning, strChinese}, 235, true, "Apache-2.0"},
		{"qwen", "qwen3-32b", "qwen3", 131072, []string{capReasoning, capTools}, []string{strReasoning, strChinese}, 32, true, "Apache-2.0"},
		{"qwen", "qwen2.5-72b-instruct", "qwen2.5", 131072, []string{capTools, capLongContext}, []string{strChinese, strStable}, 72, true, "Qwen"},
		// 智谱 / Kimi / 豆包 / 文心 / 混元 / MiniMax
		{"zhipu", "glm-4.6", "glm-4", 200000, []string{capReasoning, capTools, capLongContext}, []string{strChinese, strReasoning}, 0, false, ""},
		{"zhipu", "glm-4.5", "glm-4", 131072, []string{capReasoning, capTools}, []string{strChinese, strReasoning}, 0, true, "MIT"},
		{"zhipu", "glm-4-flash", "glm-4", 131072, []string{capTools}, []string{strCheap, strChinese}, 0, false, ""},
		{"kimi", "kimi-k2-0711-preview", "kimi-k2", 262144, []string{capReasoning, capTools, capLongContext}, []string{strChinese, strReasoning}, 1000, true, "Modified-MIT"},
		{"kimi", "kimi-k2", "kimi-k2", 262144, []string{capReasoning, capTools, capLongContext}, []string{strChinese, strReasoning, strCode}, 1000, true, "Modified-MIT"},
		{"kimi", "moonshot-v1-128k", "moonshot", 131072, []string{capLongContext, capTools}, []string{strChinese, strWriting}, 0, false, ""},
		{"doubao", "doubao-seed-1-6-250615", "doubao-seed", 262144, []string{capVision, capTools, capReasoning, capLongContext}, []string{strChinese, strVision, strFast}, 0, false, ""},
		{"doubao", "doubao-1.5-pro-32k", "doubao-1.5", 32768, []string{capTools}, []string{strChinese, strFast}, 0, false, ""},
		{"ernie", "ernie-4.5-turbo-128k", "ernie-4.5", 131072, []string{capTools, capLongContext}, []string{strChinese, strCheap}, 0, false, ""},
		{"hunyuan", "hunyuan-turbos", "hunyuan", 32768, []string{capTools}, []string{strChinese, strFast}, 0, false, ""},
		{"hunyuan", "hunyuan-large", "hunyuan", 131072, []string{capReasoning, capTools}, []string{strChinese, strStable}, 389, true, "Tencent"},
		{"minimax", "minimax-m2", "minimax", 200000, []string{capReasoning, capTools}, []string{strChinese, strFast}, 230, true, "MIT"},
		// Mistral / Meta / xAI / Cohere / Perplexity / Amazon / Microsoft
		{"mistral", "mistral-large-latest", "mistral-large", 131072, []string{capTools, capLongContext}, []string{strWriting, strCode}, 0, false, ""},
		{"mistral", "mistral-small-latest", "mistral-small", 131072, []string{capTools}, []string{strCheap, strFast}, 0, false, ""},
		{"mistral", "codestral-latest", "codestral", 256000, []string{capTools, capLongContext}, []string{strCode, strFast}, 0, false, ""},
		{"mistral", "devstral-small", "devstral", 131072, []string{capTools}, []string{strCode, strCheap}, 24, true, "Apache-2.0"},
		{"meta", "llama-4-maverick", "llama-4", 1000000, []string{capVision, capTools, capLongContext}, []string{strCode, strStable}, 400, true, "Llama-4"},
		{"meta", "llama-4-scout", "llama-4", 10000000, []string{capVision, capTools, capLongContext}, []string{strFast, strCode}, 109, true, "Llama-4"},
		{"meta", "llama-3.3-70b", "llama-3.3", 131072, []string{capTools}, []string{strCode, strStable}, 70, true, "Llama-3.3"},
		{"meta", "llama-3.1-405b", "llama-3.1", 131072, []string{capTools, capLongContext}, []string{strReasoning, strStable}, 405, true, "Llama-3.1"},
		{"xai", "grok-4", "grok-4", 131072, []string{capReasoning, capTools}, []string{strReasoning, strFast}, 0, false, ""},
		{"xai", "grok-4-fast", "grok-4", 131072, []string{capReasoning, capTools}, []string{strFast, strReasoning}, 0, false, ""},
		{"cohere", "command-a", "command", 256000, []string{capTools, capLongContext}, []string{strWriting, strStable}, 111, true, "CC-BY-NC-4.0"},
		{"cohere", "command-r-plus", "command", 131072, []string{capTools, capLongContext}, []string{strWriting, strChinese}, 104, true, "CC-BY-NC-4.0"},
		{"perplexity", "sonar-pro", "sonar", 200000, []string{capLongContext}, []string{strStable, strWriting}, 0, false, ""},
		{"amazon", "nova-pro", "nova", 300000, []string{capVision, capTools, capLongContext}, []string{strWriting, strStable}, 0, false, ""},
		{"amazon", "nova-lite", "nova", 300000, []string{capVision, capTools, capLongContext}, []string{strFast, strCheap}, 0, false, ""},
		{"microsoft", "phi-4", "phi", 16384, []string{capReasoning, capTools}, []string{strCheap, strFast}, 14, true, "MIT"},
		{"google", "gemma-3-27b-it", "gemma-3", 128000, []string{capVision, capTools, capLongContext}, []string{strCheap, strStable}, 27, true, "Gemma"},
		{"ibm", "granite-3.3-8b-instruct", "granite", 131072, []string{capTools, capLongContext}, []string{strCheap, strStable}, 8, true, "Apache-2.0"},
		// 本地 GGUF 种子（与 local/<id> 合并）
		{"local", "qwen2.5-3b", "qwen2.5", 32768, []string{capTools}, []string{strCheap, strPrivacy, strFast}, 3, true, "Apache-2.0"},
		{"local", "qwen2.5-7b", "qwen2.5", 32768, []string{capTools}, []string{strCheap, strPrivacy}, 7, true, "Apache-2.0"},
		{"local", "qwen2.5-coder-3b", "qwen2.5-coder", 32768, []string{capTools}, []string{strCode, strPrivacy, strCheap}, 3, true, "Apache-2.0"},
	}
	out := make([]LibraryModel, 0, len(rows))
	for _, r := range rows {
		tier := "cloud"
		if r.open && r.provider != "local" {
			tier = "open"
		}
		if r.provider == "local" {
			tier = "local"
		}
		m := builtinLibraryModel(r.provider, r.model, r.family, r.ctx, r.caps, r.strengths, r.paramsB, r.open, r.license)
		m.Tier = tier
		out = append(out, m)
	}
	return out
}

func libraryModelFromCard(c ModelCard) LibraryModel {
	source := librarySourceProvider
	if c.Provider == "local" || c.Tier == "local" {
		source = librarySourceLocal
	}
	tier := c.Tier
	if tier == "" {
		tier = "cloud"
	}
	return LibraryModel{
		ID: c.ID, Provider: c.Provider, Model: c.Model, Source: source, Tier: tier,
		ContextLen: c.ContextLen, Caps: append([]string(nil), c.Caps...),
		Strengths: append([]string(nil), c.Strengths...), Ready: c.Ready, Notes: c.Notes,
	}
}

func mergeLibraryModel(dst, src LibraryModel) LibraryModel {
	// src 是更权威的来源（provider/local > builtin）；保留 builtin 的谱系元数据。
	if src.ContextLen == 0 {
		src.ContextLen = dst.ContextLen
	}
	if len(src.Caps) == 0 {
		src.Caps = dst.Caps
	}
	if len(src.Strengths) == 0 {
		src.Strengths = dst.Strengths
	}
	if src.Family == "" {
		src.Family = dst.Family
	}
	if src.ParamsB == 0 {
		src.ParamsB = dst.ParamsB
	}
	if src.License == "" {
		src.License = dst.License
	}
	if !src.OpenWeights {
		src.OpenWeights = dst.OpenWeights
	}
	if src.Tier == "" {
		src.Tier = dst.Tier
	}
	if src.Notes == "" {
		src.Notes = dst.Notes
	}
	return src
}

// modelLibrarySnapshot 汇总内置种子、provider/本地目录、Hugging Face 缓存并去重。
func modelLibrarySnapshot() []LibraryModel {
	ensureModelLibraryLoaded()
	byID := make(map[string]LibraryModel)
	for _, m := range builtinLibraryModels() {
		byID[m.ID] = m
	}
	for _, c := range modelCatalog() {
		lm := libraryModelFromCard(c)
		if old, ok := byID[lm.ID]; ok {
			lm = mergeLibraryModel(old, lm)
		}
		byID[lm.ID] = lm
	}
	cache := modelLibraryCacheSnapshot()
	for _, m := range cache.Models {
		if _, exists := byID[m.ID]; !exists {
			byID[m.ID] = m
		}
	}
	out := make([]LibraryModel, 0, len(byID))
	for _, m := range byID {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// filterLibraryModels 支持 q / source / provider / tier / cap 过滤与分页。
func filterLibraryModels(models []LibraryModel, q, source, provider, tier, capability string, limit, offset int) ([]LibraryModel, int) {
	q = strings.ToLower(strings.TrimSpace(q))
	source = strings.ToLower(strings.TrimSpace(source))
	provider = strings.ToLower(strings.TrimSpace(provider))
	tier = strings.ToLower(strings.TrimSpace(tier))
	capability = strings.ToLower(strings.TrimSpace(capability))
	matched := make([]LibraryModel, 0, len(models))
	for _, m := range models {
		if source != "" && source != "all" && m.Source != source {
			continue
		}
		if provider != "" && provider != "all" && strings.ToLower(m.Provider) != provider {
			continue
		}
		if tier != "" && tier != "all" && strings.ToLower(m.Tier) != tier {
			continue
		}
		if capability != "" && capability != "all" && !containsStr(m.Caps, capability) {
			continue
		}
		if q != "" {
			hay := strings.ToLower(m.ID + " " + m.Provider + " " + m.Model + " " + m.Family + " " + strings.Join(m.Caps, " ") + " " + strings.Join(m.Strengths, " ") + " " + strings.Join(m.Tags, " "))
			if !strings.Contains(hay, q) {
				continue
			}
		}
		matched = append(matched, m)
	}
	total := len(matched)
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	if offset >= total {
		return []LibraryModel{}, total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return matched[offset:end], total
}

func libraryCounts(models []LibraryModel) (builtin, providers, local, hf int) {
	for _, m := range models {
		switch m.Source {
		case librarySourceBuiltin:
			builtin++
		case librarySourceProvider:
			providers++
		case librarySourceLocal:
			local++
		case librarySourceHuggingFace:
			hf++
		}
	}
	return
}

func modelLibraryStatusSnapshot() ModelLibraryStatus {
	auto, hours, max, query := modelLibraryConfigSnapshot()
	models := modelLibrarySnapshot()
	builtin, providers, local, hf := libraryCounts(models)
	cache := modelLibraryCacheSnapshot()
	modelLibraryMu.RLock()
	lastErr := modelLibraryLastError
	lastReport := modelLibraryLastReport
	modelLibraryMu.RUnlock()
	pending := cache.PendingNew + cache.PendingUpdated + cache.PendingRemoved
	st := ModelLibraryStatus{
		Builtin: builtin, Providers: providers, Local: local, HuggingFace: hf,
		Total: len(models), AutoUpdate: auto, UpdateHours: hours, MaxModels: max, Query: query,
		PendingUpdates: pending, PendingNew: cache.PendingNew,
		PendingUpdated: cache.PendingUpdated, PendingRemoved: cache.PendingRemoved,
		UpdateAvailable: pending > 0, LastError: lastErr,
	}
	if !cache.UpdatedAt.IsZero() {
		st.LastUpdated = cache.UpdatedAt.Format(time.RFC3339)
	}
	if !cache.CheckedAt.IsZero() {
		st.LastChecked = cache.CheckedAt.Format(time.RFC3339)
	}
	if cache.LastReport != nil {
		r := *cache.LastReport
		st.LastReport = &r
	} else if lastReport != nil {
		r := *lastReport
		st.LastReport = &r
	}
	st.Syncing = modelLibrarySyncing.Load()
	return st
}

// ===================== Hugging Face 同步 =====================

type hfRawModel struct {
	ID           string                 `json:"id"`
	Author       string                 `json:"author"`
	PipelineTag  string                 `json:"pipeline_tag"`
	LibraryName  string                 `json:"library_name"`
	Tags         []string               `json:"tags"`
	Downloads    int64                  `json:"downloads"`
	Likes        int                    `json:"likes"`
	LastModified string                 `json:"lastModified"`
	CreatedAt    string                 `json:"createdAt"`
	SHA          string                 `json:"sha"`
	Private      bool                   `json:"private"`
	Gated        interface{}            `json:"gated"`
	Config       map[string]interface{} `json:"config"`
	CardData     map[string]interface{} `json:"cardData"`
	Safetensors  *struct {
		Total      int64            `json:"total"`
		Parameters map[string]int64 `json:"parameters"`
	} `json:"safetensors"`
}

func anyJSONFloat(v interface{}) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case json.Number:
		f, _ := n.Float64()
		return f
	}
	return 0
}

func hfConfigInt(cfg map[string]interface{}, keys ...string) int {
	for _, k := range keys {
		if v, ok := cfg[k]; ok {
			if n := int(anyJSONFloat(v)); n > 0 {
				return n
			}
		}
	}
	for _, v := range cfg {
		if sub, ok := v.(map[string]interface{}); ok {
			if n := hfConfigInt(sub, keys...); n > 0 {
				return n
			}
		}
	}
	return 0
}

func hfModelToLibrary(raw hfRawModel) LibraryModel {
	id := strings.TrimSpace(raw.ID)
	author := strings.TrimSpace(raw.Author)
	if author == "" && strings.Contains(id, "/") {
		author = strings.SplitN(id, "/", 2)[0]
	}
	ctxLen := hfConfigInt(raw.Config, "max_position_embeddings", "n_positions", "max_sequence_length", "seq_length", "sliding_window")
	if ctxLen <= 0 {
		ctxLen = inferContextLen(id)
	}
	var paramsB float64
	if raw.Safetensors != nil {
		total := raw.Safetensors.Total
		if total <= 0 {
			for _, n := range raw.Safetensors.Parameters {
				total += n
			}
		}
		if total > 0 {
			paramsB = float64(total) / 1e9
		}
	}
	lower := strings.ToLower(id + " " + raw.PipelineTag + " " + strings.Join(raw.Tags, " "))
	caps := []string{}
	strengths := []string{}
	addCap := func(c string) {
		if !containsStr(caps, c) {
			caps = append(caps, c)
		}
	}
	addStrength := func(s string) {
		if !containsStr(strengths, s) {
			strengths = append(strengths, s)
		}
	}
	addCap("text")
	if strings.Contains(lower, "image-text-to-text") || strings.Contains(lower, "image-to-text") || strings.Contains(lower, "visual-question-answering") || strings.Contains(lower, "vision") {
		addCap(capVision)
		addStrength(strVision)
	}
	if strings.Contains(lower, "tool-use") || strings.Contains(lower, "function-calling") || strings.Contains(lower, "tool_calling") || strings.Contains(lower, "tools") {
		addCap(capTools)
	}
	if strings.Contains(lower, "reasoning") || strings.Contains(lower, "thinking") || strings.Contains(lower, "deepseek-r1") || strings.Contains(lower, "qwq") || strings.Contains(lower, "o3") {
		addCap(capReasoning)
		addStrength(strReasoning)
	}
	if ctxLen >= 128000 {
		addCap(capLongContext)
	}
	if strings.Contains(lower, "json") || strings.Contains(lower, "structured-output") {
		addCap(capJSONMode)
	}
	if strings.Contains(lower, "coder") || strings.Contains(lower, "code") || strings.Contains(lower, "codestral") || strings.Contains(lower, "devstral") {
		addStrength(strCode)
	}
	if strings.Contains(lower, "qwen") || strings.Contains(lower, "deepseek") || strings.Contains(lower, "glm") || strings.Contains(lower, "kimi") || strings.Contains(lower, "yi") || strings.Contains(lower, "minimax") || strings.Contains(lower, "chinese") {
		addStrength(strChinese)
	}
	if paramsB > 0 && paramsB <= 15 || strings.Contains(lower, "-mini") || strings.Contains(lower, "-1b") || strings.Contains(lower, "-3b") || strings.Contains(lower, "-7b") || strings.Contains(lower, "-8b") {
		addStrength(strFast)
		addStrength(strCheap)
	}
	if len(strengths) == 0 {
		addStrength(strStable)
	}
	license := ""
	for _, t := range raw.Tags {
		if strings.HasPrefix(strings.ToLower(t), "license:") {
			license = strings.TrimSpace(t[len("license:"):])
			break
		}
	}
	if license == "" && raw.CardData != nil {
		if l, ok := raw.CardData["license"].(string); ok {
			license = l
		}
	}
	tags := raw.Tags
	if len(tags) > 20 {
		tags = tags[:20]
	}
	version := raw.SHA
	if version == "" {
		version = raw.LastModified
	}
	display := strings.TrimPrefix(id, author+"/")
	return LibraryModel{
		ID: "hf/" + id, Provider: "huggingface", Model: id,
		Name: "", Family: display, Source: librarySourceHuggingFace, Tier: "open",
		ContextLen: ctxLen, Caps: caps, Strengths: strengths,
		ParamsB: paramsB, License: license, Downloads: raw.Downloads, Likes: raw.Likes,
		OpenWeights: true, Version: version, UpdatedAt: raw.LastModified,
		Tags: append([]string(nil), tags...), Notes: "Hugging Face 模型索引（在线元数据，本地可跑性取决于运行环境）",
	}
}

func modelLibraryFetchHF(ctx context.Context, query string, limit int) ([]LibraryModel, error) {
	if limit <= 0 {
		limit = 300
	}
	if limit > 1000 {
		limit = 1000
	}
	u, err := url.Parse(hfModelsAPIURL)
	if err != nil {
		return nil, fmt.Errorf("解析 Hugging Face API 地址失败: %w", err)
	}
	q := u.Query()
	q.Set("limit", strconv.Itoa(limit))
	q.Set("sort", "downloads")
	q.Set("direction", "-1")
	q.Set("full", "true")
	if strings.TrimSpace(query) != "" {
		q.Set("search", strings.TrimSpace(query))
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("构造 Hugging Face 请求失败: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "TarsSecureGuard/"+version)
	client := modelLibraryHTTPClient
	if client == nil {
		client = httpClientShort
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 Hugging Face 模型索引失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("%w: status=%d", errModelLibraryHTTPStatus, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, fmt.Errorf("读取 Hugging Face 模型索引失败: %w", err)
	}
	var raw []hfRawModel
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("解析 Hugging Face 模型索引失败: %w", err)
	}
	out := make([]LibraryModel, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, r := range raw {
		if strings.TrimSpace(r.ID) == "" || r.Private || seen[r.ID] {
			continue
		}
		seen[r.ID] = true
		out = append(out, hfModelToLibrary(r))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func libraryModelDiff(oldModels, newModels []LibraryModel) (added, updated, removed int) {
	oldByID := make(map[string]LibraryModel, len(oldModels))
	for _, m := range oldModels {
		oldByID[m.ID] = m
	}
	newByID := make(map[string]bool, len(newModels))
	for _, m := range newModels {
		newByID[m.ID] = true
		if old, ok := oldByID[m.ID]; !ok {
			added++
		} else if old.Version != m.Version || old.UpdatedAt != m.UpdatedAt {
			updated++
		}
	}
	for _, m := range oldModels {
		if !newByID[m.ID] {
			removed++
		}
	}
	return
}

func mergeLibraryModels(base, incoming []LibraryModel) []LibraryModel {
	byID := make(map[string]LibraryModel, len(base)+len(incoming))
	for _, m := range base {
		byID[m.ID] = m
	}
	for _, m := range incoming {
		byID[m.ID] = m
	}
	out := make([]LibraryModel, 0, len(byID))
	for _, m := range byID {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// modelLibraryCheckUpdates 拉取上游索引并与本地缓存比对，只记录待更新状态不落模型。
func modelLibraryCheckUpdates(ctx context.Context, query string, limit int) (ModelLibraryUpdateReport, error) {
	modelLibrarySyncMu.Lock()
	modelLibrarySyncing.Store(true)
	defer func() {
		modelLibrarySyncing.Store(false)
		modelLibrarySyncMu.Unlock()
	}()
	_, _, max, defQuery := modelLibraryConfigSnapshot()
	if limit <= 0 {
		limit = max
	}
	query = strings.TrimSpace(query)
	if query == "" {
		query = defQuery
	}
	now := time.Now()
	report := ModelLibraryUpdateReport{Source: librarySourceHuggingFace, Query: query, CheckedAt: now}
	incoming, err := modelLibraryFetchHF(ctx, query, limit)
	if err != nil {
		modelLibraryMu.Lock()
		modelLibraryLastError = err.Error()
		modelLibraryMu.Unlock()
		return report, err
	}
	current := modelLibraryCacheSnapshot()
	added, updated, removed := libraryModelDiff(current.Models, incoming)
	report.Fetched = len(incoming)
	report.Added = added
	report.Updated = updated
	report.Removed = 0 // 上游按下载量排序的截断列表不把"掉出前 N"当作删除
	_ = removed
	modelLibraryMu.Lock()
	modelLibraryCache.CheckedAt = now
	modelLibraryCache.PendingNew = added
	modelLibraryCache.PendingUpdated = updated
	modelLibraryCache.PendingRemoved = 0
	modelLibraryCache.LastReport = &report
	modelLibraryLastError = ""
	modelLibraryLastReport = &report
	toSave := modelLibraryCache
	toSave.Models = append([]LibraryModel(nil), modelLibraryCache.Models...)
	modelLibraryMu.Unlock()
	if err := saveModelLibraryCacheCopy(toSave); err != nil {
		modelLibraryMu.Lock()
		modelLibraryLastError = err.Error()
		modelLibraryMu.Unlock()
		return report, err
	}
	return report, nil
}

// modelLibraryRefresh 拉取并应用 Hugging Face 索引。query 非空时与现有缓存合并，
// 避免一次关键字刷新把默认 Top 列表覆盖掉。
func modelLibraryRefresh(ctx context.Context, source, query string, limit int) (ModelLibraryUpdateReport, error) {
	modelLibrarySyncMu.Lock()
	modelLibrarySyncing.Store(true)
	defer func() {
		modelLibrarySyncing.Store(false)
		modelLibrarySyncMu.Unlock()
	}()
	source = strings.ToLower(strings.TrimSpace(source))
	if source == "" || source == "all" {
		source = librarySourceHuggingFace
	}
	report := ModelLibraryUpdateReport{Source: source, Query: query, Applied: true, CheckedAt: time.Now()}
	if source == "providers" || source == "local" || source == "registry" {
		ensureProviderRegistry()
		if source == "local" {
			refreshDiscoveredModels()
		}
		report.Fetched = len(modelLibrarySnapshot())
		return report, nil
	}
	if source != librarySourceHuggingFace && source != "hf" {
		return report, fmt.Errorf("%w: %s", errModelLibraryUnknownSource, source)
	}
	_, _, max, defQuery := modelLibraryConfigSnapshot()
	if limit <= 0 {
		limit = max
	}
	if strings.TrimSpace(query) == "" {
		query = defQuery
	}
	incoming, err := modelLibraryFetchHF(ctx, query, limit)
	if err != nil {
		modelLibraryMu.Lock()
		modelLibraryLastError = err.Error()
		modelLibraryMu.Unlock()
		return report, err
	}
	current := modelLibraryCacheSnapshot()
	added, updated, removed := libraryModelDiff(current.Models, incoming)
	if strings.TrimSpace(query) != "" {
		incoming = mergeLibraryModels(current.Models, incoming)
		report.Removed = 0
	} else {
		report.Removed = removed
	}
	report.Fetched = len(incoming)
	report.Added = added
	report.Updated = updated
	now := report.CheckedAt
	modelLibraryMu.Lock()
	modelLibraryCache.Version = 1
	modelLibraryCache.Query = query
	modelLibraryCache.UpdatedAt = now
	modelLibraryCache.CheckedAt = now
	modelLibraryCache.PendingNew = 0
	modelLibraryCache.PendingUpdated = 0
	modelLibraryCache.PendingRemoved = 0
	modelLibraryCache.LastReport = &report
	modelLibraryCache.Models = incoming
	modelLibraryLastError = ""
	modelLibraryLastReport = &report
	toSave := modelLibraryCache
	toSave.Models = append([]LibraryModel(nil), modelLibraryCache.Models...)
	modelLibraryMu.Unlock()
	if err := saveModelLibraryCacheCopy(toSave); err != nil {
		modelLibraryMu.Lock()
		modelLibraryLastError = err.Error()
		modelLibraryMu.Unlock()
		return report, err
	}
	return report, nil
}

var errModelLibraryUnknownSource = errors.New("未知的模型库刷新来源")

// modelLibraryAutoDue 判断自动检查是否到期。
func modelLibraryAutoDue(now time.Time) bool {
	auto, hours, _, _ := modelLibraryConfigSnapshot()
	if !auto {
		return false
	}
	cache := modelLibraryCacheSnapshot()
	last := cache.CheckedAt
	if cache.UpdatedAt.After(last) {
		last = cache.UpdatedAt
	}
	if last.IsZero() {
		return true
	}
	return now.Sub(last) >= time.Duration(hours)*time.Hour
}

// modelLibraryWorker 模块 worker：启动自动读取缓存，到期先检查再应用更新。
func modelLibraryWorker(ctx context.Context) {
	modelLibraryInit()
	select {
	case <-time.After(3 * time.Second):
	case <-ctx.Done():
		return
	}
	runOnce := func() {
		if !modelLibraryAutoDue(time.Now()) {
			return
		}
		checkCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		report, err := modelLibraryCheckUpdates(checkCtx, "", 0)
		cancel()
		if err != nil {
			logMsg(fmt.Sprintf("[MODEL-LIBRARY] 自动检查失败: %v", err))
			return
		}
		if report.Added+report.Updated > 0 {
			refreshCtx, cancel2 := context.WithTimeout(ctx, 25*time.Second)
			defer cancel2()
			if _, err := modelLibraryRefresh(refreshCtx, "huggingface", "", 0); err != nil {
				logMsg(fmt.Sprintf("[MODEL-LIBRARY] 自动更新失败: %v", err))
				return
			}
			logMsg(fmt.Sprintf("[MODEL-LIBRARY] 自动更新完成: +%d ~%d", report.Added, report.Updated))
		}
	}
	runOnce()
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			runOnce()
		case <-ctx.Done():
			return
		}
	}
}
