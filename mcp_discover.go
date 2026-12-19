package main

// v5.8.0 目标仓库 MCP 自动发现 → 自检 → 落地固定目录 → 注册网关 → 真实握手验证。

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/mcphub"
)

type mcpScanEntry struct {
	ID         string
	Source     string
	SourceType string
	Root       string
	TempDir    string
	GitHead    string
	Result     mcphub.ScanResult
	CreatedAt  time.Time
}

type mcpInstalledPackage struct {
	ID             string           `json:"id"`
	Name           string           `json:"name"`
	Source         string           `json:"source"`
	SourceType     string           `json:"sourceType"`
	GitHead        string           `json:"gitHead,omitempty"`
	InstalledAt    string           `json:"installedAt"`
	Dir            string           `json:"dir"` // 相对固定目录的路径，不暴露绝对路径
	Digest         string           `json:"digest"`
	License        string           `json:"license,omitempty"`
	SelfCheck      mcphub.SelfCheck `json:"selfCheck"`
	Candidate      mcphub.Candidate `json:"candidate"`
	RegisteredName string           `json:"registeredName"`
	Status         string           `json:"status"` // verified | installed | failed
	Verified       bool             `json:"verified"`
	Error          string           `json:"error,omitempty"`
	Message        string           `json:"message,omitempty"`
	Test           *ProbeResult     `json:"test,omitempty"`
}

type mcpDiscoverIndex struct {
	Packages []mcpInstalledPackage `json:"packages"`
}

var mcpDiscMu sync.Mutex
var mcpDiscScans = map[string]*mcpScanEntry{}

func mcpDiscoverRoot() string {
	return filepath.Join(appDir(), "mcp-discovered")
}

func mcpDiscoverPackagesDir() string {
	return filepath.Join(mcpDiscoverRoot(), "packages")
}

func mcpDiscoverScanCacheDir() string {
	return filepath.Join(os.TempDir(), "tsg-mcp-scans")
}

func mcpDiscoverIndexPath() string {
	return filepath.Join(mcpDiscoverRoot(), "index.json")
}

func shortRandomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func loadMCPDiscoverIndexLocked() mcpDiscoverIndex {
	idx := mcpDiscoverIndex{Packages: []mcpInstalledPackage{}}
	data, err := os.ReadFile(mcpDiscoverIndexPath())
	if err != nil {
		return idx
	}
	if err := json.Unmarshal(data, &idx); err != nil {
		return mcpDiscoverIndex{Packages: []mcpInstalledPackage{}}
	}
	if idx.Packages == nil {
		idx.Packages = []mcpInstalledPackage{}
	}
	return idx
}

func saveMCPDiscoverIndexLocked(idx mcpDiscoverIndex) error {
	root := mcpDiscoverRoot()
	if err := os.MkdirAll(root, 0o755); err != nil {
		return fmt.Errorf("创建固定目录失败: %w", err)
	}
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化索引失败: %w", err)
	}
	tmp := filepath.Join(root, ".index-"+shortRandomHex(4)+".tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("写入索引失败: %w", err)
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, mcpDiscoverIndexPath()); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("替换索引失败: %w", err)
	}
	return nil
}

func decodeMCPDiscoverBody(w http.ResponseWriter, r *http.Request, dst interface{}) bool {
	if !onboardingJSONBody(r) {
		kernel.WriteJSONStatus(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type 需为 application/json"})
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return false
	}
	return true
}

func cleanupOldMCPScansLocked() {
	now := time.Now()
	for id, e := range mcpDiscScans {
		if now.Sub(e.CreatedAt) > 2*time.Hour {
			if e.TempDir != "" && strings.HasPrefix(e.TempDir, mcpDiscoverScanCacheDir()) {
				_ = os.RemoveAll(e.TempDir)
			}
			delete(mcpDiscScans, id)
		}
	}
	if len(mcpDiscScans) <= 16 {
		return
	}
	entries := make([]*mcpScanEntry, 0, len(mcpDiscScans))
	for _, e := range mcpDiscScans {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].CreatedAt.Before(entries[j].CreatedAt) })
	for _, e := range entries[:len(entries)-16] {
		if e.TempDir != "" && strings.HasPrefix(e.TempDir, mcpDiscoverScanCacheDir()) {
			_ = os.RemoveAll(e.TempDir)
		}
		delete(mcpDiscScans, e.ID)
	}
}

func repoShortName(source string, local bool) string {
	s := strings.TrimRight(strings.TrimSpace(source), "/\\")
	if i := strings.LastIndexAny(s, "/\\:"); i >= 0 && i+1 < len(s) {
		s = s[i+1:]
	}
	s = strings.TrimSuffix(s, ".git")
	if local {
		s = filepath.Base(filepath.Clean(source))
	}
	if s == "" || s == "." {
		s = "repo"
	}
	return mcphub.Slug(s)
}

// handleMCPDiscoverScan POST /api/admin/mcp/discover/scan
func handleMCPDiscoverScan(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		RepoPath string `json:"repoPath"`
		RepoUrl  string `json:"repoUrl"`
	}
	if !decodeMCPDiscoverBody(w, r, &req) {
		return
	}
	localPath := strings.TrimSpace(req.RepoPath)
	repoURL := strings.TrimSpace(req.RepoUrl)
	if localPath == "" && repoURL == "" {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "请填写本机仓库路径或 Git 仓库地址"})
		return
	}
	// 误把 https URL 填进 repoPath 时自动识别。
	if localPath != "" && strings.HasPrefix(localPath, "http://") || localPath != "" && strings.HasPrefix(localPath, "https://") || localPath != "" && strings.HasPrefix(localPath, "ssh://") {
		repoURL = localPath
		localPath = ""
	}
	var root, source, sourceType, gitHead, tempDir string
	if repoURL != "" {
		source = sanitizeRepoSource(repoURL)
		sourceType = "git"
		cloned, head, err := cloneRepo(r.Context(), repoURL, mcpDiscoverScanCacheDir())
		if err != nil {
			auditLog("MCP_REPO_SCAN_DENY", "admin", "source="+source+" err="+err.Error())
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		root = cloned
		tempDir = filepath.Dir(cloned)
		gitHead = head
	} else {
		abs, err := filepath.Abs(localPath)
		if err != nil {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "本机路径无效"})
			return
		}
		st, err := os.Stat(abs)
		if err != nil || !st.IsDir() {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "本机仓库目录不存在: " + abs})
			return
		}
		root = abs
		source = abs
		sourceType = "local"
	}
	res, err := mcphub.Scan(root, source)
	if err != nil {
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	scanID := "scan-" + shortRandomHex(6)
	entry := &mcpScanEntry{
		ID: scanID, Source: source, SourceType: sourceType, Root: root, TempDir: tempDir,
		GitHead: gitHead, Result: res, CreatedAt: time.Now(),
	}
	mcpDiscMu.Lock()
	cleanupOldMCPScansLocked()
	mcpDiscScans[scanID] = entry
	mcpDiscMu.Unlock()
	auditLog("MCP_REPO_SCAN", "admin", fmt.Sprintf("scan=%s source=%s candidates=%d selfCheckOK=%v", scanID, source, len(res.Candidates), res.SelfCheck.OK))
	// 返回给前端时不暴露临时克隆绝对路径；候选里保留仓库相对路径。
	outRes := res
	outRes.Root = ""
	kernel.WriteJSON(w, map[string]interface{}{
		"ok":         true,
		"scanId":     scanID,
		"source":     source,
		"sourceType": sourceType,
		"gitHead":    gitHead,
		"selfCheck":  outRes.SelfCheck,
		"candidates": outRes.Candidates,
		"summary": map[string]interface{}{
			"total":      len(outRes.Candidates),
			"executable": countExecutableCandidates(outRes.Candidates),
			"manifests":  len(outRes.SelfCheck.Manifests),
		},
	})
}

func countExecutableCandidates(cs []mcphub.Candidate) int {
	n := 0
	for _, c := range cs {
		if c.Executable {
			n++
		}
	}
	return n
}

func uniqueRegistrationNameLocked(base string, servers []ExtServer) string {
	taken := map[string]bool{}
	for _, s := range servers {
		taken[strings.ToLower(s.Name)] = true
	}
	if !taken[strings.ToLower(base)] {
		return base
	}
	for i := 2; i < 1000; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !taken[strings.ToLower(cand)] {
			return cand
		}
	}
	return base + "-" + shortRandomHex(3)
}

func uniquePackageIDLocked(base string) string {
	idx := loadMCPDiscoverIndexLocked()
	used := map[string]bool{}
	for _, p := range idx.Packages {
		used[p.ID] = true
	}
	if !used[base] {
		return base
	}
	for i := 2; i < 1000; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !used[cand] {
			return cand
		}
	}
	return base + "-" + shortRandomHex(3)
}

// handleMCPDiscoverInstall POST /api/admin/mcp/discover/install
func handleMCPDiscoverInstall(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		ScanID      string `json:"scanId"`
		CandidateID string `json:"candidateId"`
	}
	if !decodeMCPDiscoverBody(w, r, &req) {
		return
	}
	mcpDiscMu.Lock()
	entry := mcpDiscScans[strings.TrimSpace(req.ScanID)]
	if entry == nil {
		mcpDiscMu.Unlock()
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "扫描结果已过期，请重新扫描目标仓库"})
		return
	}
	var cand *mcphub.Candidate
	for i := range entry.Result.Candidates {
		if entry.Result.Candidates[i].ID == req.CandidateID {
			c := entry.Result.Candidates[i]
			cand = &c
			break
		}
	}
	if cand == nil {
		mcpDiscMu.Unlock()
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "候选 MCP 不存在: " + req.CandidateID})
		return
	}
	if !cand.Executable || cand.Blocked != "" {
		reason := cand.Blocked
		if reason == "" {
			reason = "该声明没有可自动验证的 stdio 启动命令（" + cand.Transport + "）"
		}
		mcpDiscMu.Unlock()
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "不能安装：" + reason})
		return
	}
	// 复制与握手探测可能耗时，统一放到锁外执行；先在锁内快照并预留唯一 ID。
	entryCopy := *entry
	candCopy := *cand
	scanRoot := entry.Root
	mcpDiscMu.Unlock()
	repoShort := repoShortName(entryCopy.Source, entryCopy.SourceType == "local")
	baseID := mcphub.Slug(repoShort + "-" + candCopy.Name)
	mcpDiscMu.Lock()
	pkgID := uniquePackageIDLocked(baseID)
	mcpDiscMu.Unlock()
	pkgDir := filepath.Join(mcpDiscoverPackagesDir(), pkgID)
	if err := os.MkdirAll(mcpDiscoverPackagesDir(), 0o755); err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "创建固定落地目录失败"})
		return
	}
	stats, err := mcphub.CopyTree(scanRoot, pkgDir)
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "落地复制失败: " + err.Error()})
		return
	}
	cleanupPkg := func() { _ = os.RemoveAll(pkgDir) }
	resolvedCmd, resolvedArgs, err := resolveLaunch(pkgDir, candCopy)
	if err != nil {
		cleanupPkg()
		auditLog("MCP_REPO_INSTALL_DENY", "admin", fmt.Sprintf("scan=%s candidate=%s err=%v", entryCopy.ID, candCopy.ID, err))
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "启动命令解析失败：" + err.Error()})
		return
	}
	pkg := mcpInstalledPackage{
		ID: pkgID, Name: candCopy.Name, Source: entryCopy.Source, SourceType: entryCopy.SourceType,
		GitHead: entryCopy.GitHead, InstalledAt: time.Now().Format(time.RFC3339),
		Dir: "packages/" + pkgID, Digest: stats.Digest, License: entryCopy.Result.SelfCheck.License,
		SelfCheck: entryCopy.Result.SelfCheck, Candidate: candCopy,
		Status: "failed",
	}
	testRes := probeMCPLaunch(r.Context(), resolvedCmd, resolvedArgs, pkgDir, 15*time.Second)
	pkg.Test = &testRes
	if !testRes.OK {
		pkg.Error = "MCP 握手探测失败：" + testRes.Error
		pkg.Message = "文件已保存到固定目录用于排障，但未注册进网关（未通过 tools/list 验证）"
		mcpDiscMu.Lock()
		idx := loadMCPDiscoverIndexLocked()
		// 极端并发下目录名冲突时兜底加后缀。
		finalID := pkg.ID
		for _, p := range idx.Packages {
			if p.ID == finalID {
				finalID = finalID + "-" + shortRandomHex(2)
				newDir := filepath.Join(mcpDiscoverPackagesDir(), finalID)
				if rerr := os.Rename(pkgDir, newDir); rerr == nil {
					pkgDir = newDir
					pkg.ID = finalID
					pkg.Dir = "packages/" + finalID
				}
			}
		}
		idx.Packages = append(idx.Packages, pkg)
		_ = saveMCPDiscoverIndexLocked(idx)
		mcpDiscMu.Unlock()
		auditLog("MCP_REPO_INSTALL_FAIL", "admin", fmt.Sprintf("pkg=%s name=%s err=%s", pkg.ID, pkg.Name, testRes.Error))
		kernel.WriteJSON(w, map[string]interface{}{"ok": false, "verified": false, "package": pkg, "error": pkg.Error})
		return
	}
	// 原始握手通过 → 注册到网关外部 MCP 列表。
	cfgMu.Lock()
	regName := uniqueRegistrationNameLocked("mcp-"+baseID, cfg.MCP.ExternalServers)
	cfg.MCP.ExternalServers = append(cfg.MCP.ExternalServers, ExtServer{
		Name: regName, Command: resolvedCmd, Args: resolvedArgs, Enabled: true, WorkDir: pkgDir,
	})
	cfgMu.Unlock()
	publishCfg()
	saveConfig()
	modOn := moduleEnabledByID("mcpExternal")
	if modOn {
		// 走网关真实调用路径（钉扎基线 + tools/list），确保“纳入网关”不是只写配置。
		gwOut, gwErr := callExternalMCPOpt(regName, "tools/list", "", nil, false)
		if gwErr != nil {
			cfgMu.Lock()
			kept := cfg.MCP.ExternalServers[:0]
			for _, s := range cfg.MCP.ExternalServers {
				if s.Name != regName {
					kept = append(kept, s)
				}
			}
			cfg.MCP.ExternalServers = kept
			cfgMu.Unlock()
			publishCfg()
			saveConfig()
			pkg.Error = "网关接入测试失败：" + gwErr.Error()
			pkg.Message = "stdio 原始握手成功，但通过网关调用 tools/list 失败，已撤销注册；文件保留用于排障"
			mcpDiscMu.Lock()
			idx := loadMCPDiscoverIndexLocked()
			idx.Packages = append(idx.Packages, pkg)
			_ = saveMCPDiscoverIndexLocked(idx)
			mcpDiscMu.Unlock()
			auditLog("MCP_REPO_INSTALL_FAIL", "admin", fmt.Sprintf("pkg=%s name=%s reg=%s gwErr=%v", pkg.ID, pkg.Name, regName, gwErr))
			kernel.WriteJSON(w, map[string]interface{}{"ok": false, "verified": false, "package": pkg, "error": pkg.Error})
			return
		}
		pkg.Status = "verified"
		pkg.Verified = true
		pkg.Message = fmt.Sprintf("已落地到 mcp-discovered/%s，并纳入网关 %s；工具 %d 个", pkg.Dir, regName, testRes.ToolCount)
		if m, ok := gwOut.(map[string]interface{}); ok {
			if bt, ok := m["blockedTools"].([]interface{}); ok && len(bt) > 0 {
				pkg.Message += fmt.Sprintf("（%d 个工具定义待钉扎审批）", len(bt))
			}
		}
	} else {
		pkg.Status = "installed"
		pkg.Verified = false
		pkg.Message = "文件已落地并写入网关注册表，但 modules.mcpExternal=false；启用该模块后点击“重新测试”才可通过网关调用"
		pkg.Error = ""
	}
	pkg.RegisteredName = regName
	mcpDiscMu.Lock()
	idx := loadMCPDiscoverIndexLocked()
	finalID := pkg.ID
	for _, p := range idx.Packages {
		if p.ID == finalID {
			finalID = finalID + "-" + shortRandomHex(2)
		}
	}
	if finalID != pkg.ID {
		newDir := filepath.Join(mcpDiscoverPackagesDir(), finalID)
		if rerr := os.Rename(pkgDir, newDir); rerr == nil {
			pkgDir = newDir
			pkg.ID = finalID
			pkg.Dir = "packages/" + finalID
			cfgMu.Lock()
			for i := range cfg.MCP.ExternalServers {
				if cfg.MCP.ExternalServers[i].Name == regName {
					cfg.MCP.ExternalServers[i].WorkDir = newDir
				}
			}
			cfgMu.Unlock()
			publishCfg()
			saveConfig()
		}
	}
	idx.Packages = append(idx.Packages, pkg)
	_ = saveMCPDiscoverIndexLocked(idx)
	mcpDiscMu.Unlock()
	auditLog("MCP_REPO_INSTALL", "admin", fmt.Sprintf("pkg=%s name=%s reg=%s verified=%v tools=%d digest=%s", pkg.ID, pkg.Name, regName, pkg.Verified, testRes.ToolCount, pkg.Digest))
	kernel.WriteJSON(w, map[string]interface{}{
		"ok": true, "verified": pkg.Verified, "moduleEnabled": modOn, "package": pkg, "message": pkg.Message,
	})
}

func findServer(name string) (ExtServer, bool) {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	for _, s := range cfg.MCP.ExternalServers {
		if s.Name == name {
			return s, true
		}
	}
	return ExtServer{}, false
}

// handleMCPDiscoverList GET /api/admin/mcp/discover/list
func handleMCPDiscoverList(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	mcpDiscMu.Lock()
	idx := loadMCPDiscoverIndexLocked()
	packages := make([]mcpInstalledPackage, 0, len(idx.Packages))
	packages = append(packages, idx.Packages...)
	mcpDiscMu.Unlock()
	cfgMu.RLock()
	servers := make([]ExtServer, 0, len(cfg.MCP.ExternalServers))
	servers = append(servers, cfg.MCP.ExternalServers...)
	cfgMu.RUnlock()
	kernel.WriteJSON(w, map[string]interface{}{
		"ok":            true,
		"packages":      packages,
		"servers":       servers,
		"moduleEnabled": moduleEnabledByID("mcpExternal"),
		"discoveryOn":   moduleEnabledByID("mcpDiscovery"),
		"fixedDir":      "mcp-discovered/（网关数据目录下）",
		"count":         len(packages),
	})
}

// handleMCPDiscoverTest POST /api/admin/mcp/discover/test —— 经网关真实路径重新探测。
func handleMCPDiscoverTest(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeMCPDiscoverBody(w, r, &req) {
		return
	}
	mcpDiscMu.Lock()
	idx := loadMCPDiscoverIndexLocked()
	pos := -1
	for i := range idx.Packages {
		if idx.Packages[i].ID == req.ID {
			pos = i
			break
		}
	}
	if pos < 0 {
		mcpDiscMu.Unlock()
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "已安装包不存在: " + req.ID})
		return
	}
	pkg := idx.Packages[pos]
	mcpDiscMu.Unlock()
	if pkg.RegisteredName == "" {
		out := map[string]interface{}{"ok": false, "error": "该包尚未成功注册（原始握手失败），请查看失败原因或删除后重新扫描"}
		kernel.WriteJSON(w, out)
		return
	}
	srv, found := findServer(pkg.RegisteredName)
	if !found {
		out := map[string]interface{}{"ok": false, "error": "注册表里找不到 " + pkg.RegisteredName + "（可能被手动删除，请删除此记录后重新安装）"}
		kernel.WriteJSON(w, out)
		return
	}
	start := time.Now()
	pr := ProbeResult{Tools: []ProbeTool{}, TestedAt: start.Format(time.RFC3339)}
	if !moduleEnabledByID("mcpExternal") {
		pr.Error = "外部 MCP 模块已关闭（modules.mcpExternal=false），请先在设置里启用"
	} else {
		gwOut, err := callExternalMCPOpt(srv.Name, "tools/list", "", nil, false)
		if err != nil {
			pr.Error = err.Error()
		} else {
			pr.OK = true
			if m, ok := gwOut.(map[string]interface{}); ok {
				if arr, ok := m["tools"].([]interface{}); ok {
					for _, it := range arr {
						if tm, ok := it.(map[string]interface{}); ok {
							name, _ := tm["name"].(string)
							desc, _ := tm["description"].(string)
							if len([]rune(desc)) > 160 {
								desc = string([]rune(desc)[:160]) + "…"
							}
							pr.Tools = append(pr.Tools, ProbeTool{Name: name, Description: desc})
						}
					}
				}
				if bt, ok := m["blockedTools"].([]interface{}); ok && len(bt) > 0 {
					pr.Error = fmt.Sprintf("有 %d 个工具定义未通过钉扎审批（新增/变更），已按 fail-closed 下线待审", len(bt))
				}
			}
			pr.ToolCount = len(pr.Tools)
		}
	}
	pr.DurationMs = time.Since(start).Milliseconds()
	mcpDiscMu.Lock()
	idx = loadMCPDiscoverIndexLocked()
	for i := range idx.Packages {
		if idx.Packages[i].ID == req.ID {
			idx.Packages[i].Test = &pr
			if pr.OK {
				idx.Packages[i].Status = "verified"
				idx.Packages[i].Verified = true
				idx.Packages[i].Error = ""
				idx.Packages[i].Message = fmt.Sprintf("经网关重新测试通过；工具 %d 个", pr.ToolCount)
			} else {
				idx.Packages[i].Status = "failed"
				idx.Packages[i].Verified = false
				idx.Packages[i].Error = pr.Error
				idx.Packages[i].Message = "经网关重新测试失败，详见错误原因"
			}
			pkg = idx.Packages[i]
			break
		}
	}
	_ = saveMCPDiscoverIndexLocked(idx)
	mcpDiscMu.Unlock()
	auditLog("MCP_REPO_TEST", "admin", fmt.Sprintf("id=%s reg=%s ok=%v tools=%d err=%s", req.ID, pkg.RegisteredName, pr.OK, pr.ToolCount, pr.Error))
	kernel.WriteJSON(w, map[string]interface{}{"ok": pr.OK, "package": pkg, "error": pr.Error})
}

// handleMCPDiscoverRemove POST /api/admin/mcp/discover/remove
func handleMCPDiscoverRemove(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decodeMCPDiscoverBody(w, r, &req) {
		return
	}
	mcpDiscMu.Lock()
	idx := loadMCPDiscoverIndexLocked()
	pos := -1
	for i := range idx.Packages {
		if idx.Packages[i].ID == req.ID {
			pos = i
			break
		}
	}
	if pos < 0 {
		mcpDiscMu.Unlock()
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "包不存在: " + req.ID})
		return
	}
	pkg := idx.Packages[pos]
	// 删除固定目录内的包目录（严格校验前缀，拒绝越界）。
	pkgDir := filepath.Join(mcpDiscoverPackagesDir(), pkg.ID)
	cleanRoot := filepath.Clean(mcpDiscoverPackagesDir()) + string(os.PathSeparator)
	if !strings.HasPrefix(filepath.Clean(pkgDir), cleanRoot) {
		mcpDiscMu.Unlock()
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "拒绝删除固定目录之外的路径"})
		return
	}
	_ = os.RemoveAll(pkgDir)
	if pkg.RegisteredName != "" {
		cfgMu.Lock()
		kept := cfg.MCP.ExternalServers[:0]
		for _, s := range cfg.MCP.ExternalServers {
			if s.Name != pkg.RegisteredName {
				kept = append(kept, s)
			}
		}
		cfg.MCP.ExternalServers = kept
		cfgMu.Unlock()
		publishCfg()
		saveConfig()
	}
	idx.Packages = append(idx.Packages[:pos], idx.Packages[pos+1:]...)
	_ = saveMCPDiscoverIndexLocked(idx)
	mcpDiscMu.Unlock()
	auditLog("MCP_REPO_REMOVE", "admin", fmt.Sprintf("id=%s reg=%s", pkg.ID, pkg.RegisteredName))
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "removed": pkg.ID})
}
