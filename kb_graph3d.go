// kb_graph3d.go — 知识库 3D 语义星图（v5.5.99）
//
// 不是实时 3D 渲染：后端把条目文本做轻量 TF 向量 + 确定性 3-6 维哈希投影，
// 再用 3D 弹簧/斥力布局把语义相近的条目拉近，输出稳定的 (x,y,z) 坐标。
// 前端用 Canvas2D 预烘贴图（glow/orb sprite）画投影，事件驱动重绘，无常驻动画循环。
// 用户拖动后的坐标存 state/kb-graph-3d.json；智能体也可直接 GET /api/kb/graph3d 读取。
package main

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

type kb3dVec [3]float64

type kbGraph3DNode struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Category  string    `json:"category"`
	Tags      []string  `json:"tags"`
	Builtin   bool      `json:"builtin"`
	Level     int       `json:"level"`
	Version   int       `json:"version"`
	Checksum  string    `json:"checksum"`
	UpdatedAt string    `json:"updatedAt"`
	Preview   string    `json:"preview"`
	Size      int       `json:"size"`
	X         float64   `json:"x"`
	Y         float64   `json:"y"`
	Z         float64   `json:"z"`
	Cluster   string    `json:"cluster"`
	Color     string    `json:"color"`
	Weight    float64   `json:"weight"`
	Custom    bool      `json:"custom"`
	Semantic  []float64 `json:"semantic,omitempty"`
}

type kbGraph3DEdge struct {
	From       string  `json:"from"`
	To         string  `json:"to"`
	Similarity float64 `json:"similarity"`
	Kind       string  `json:"kind"`
}

type kbGraph3DResponse struct {
	Nodes       []kbGraph3DNode `json:"nodes"`
	Edges       []kbGraph3DEdge `json:"edges"`
	Axes        []string        `json:"axes"`
	Algorithm   string          `json:"algorithm"`
	GeneratedAt string          `json:"generatedAt"`
	NodeCount   int             `json:"nodeCount"`
	EdgeCount   int             `json:"edgeCount"`
	CustomCount int             `json:"customCount"`
	MaxNodes    int             `json:"maxNodes"`
	LayoutFile  string          `json:"layoutFile"`
	Semantics   string          `json:"semantics"`
	CanvasHint  string          `json:"canvasHint"`
}

type kbGraph3DLayoutRequest struct {
	ID       string  `json:"id"`
	X        float64 `json:"x"`
	Y        float64 `json:"y"`
	Z        float64 `json:"z"`
	Reset    bool    `json:"reset"`
	ResetAll bool    `json:"resetAll"`
}

var kb3dLayoutMu sync.Mutex

func kb3dLayoutPath() string {
	return filepath.Join(appDir(), "state", "kb-graph-3d.json")
}

func kb3dReadOverrides() map[string]kb3dVec {
	out := map[string]kb3dVec{}
	raw, err := os.ReadFile(kb3dLayoutPath())
	if err != nil || len(raw) == 0 {
		return out
	}
	var data struct {
		Nodes map[string]kb3dVec `json:"nodes"`
	}
	if json.Unmarshal(raw, &data) == nil && data.Nodes != nil {
		return data.Nodes
	}
	return out
}

func kb3dWriteOverrides(ov map[string]kb3dVec) error {
	path := kb3dLayoutPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("创建布局目录失败：%w", err)
	}
	raw, err := json.MarshalIndent(map[string]interface{}{"version": 1, "nodes": ov}, "", "  ")
	if err != nil {
		return fmt.Errorf("编码布局失败：%w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("写入布局失败：%w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("替换布局文件失败：%w", err)
	}
	return nil
}

var kb3dStopTerms = map[string]struct{}{
	"的是": {}, "我们": {}, "可以": {}, "一个": {}, "以及": {}, "进行": {}, "支持": {}, "使用": {},
	"这个": {}, "如果": {}, "没有": {}, "不是": {}, "通过": {}, "用于": {}, "所有": {}, "需要": {},
	"the": {}, "and": {}, "for": {}, "with": {}, "that": {}, "this": {}, "from": {}, "into": {},
}

func kb3dTerms(e *KnowledgeEntry) map[string]float64 {
	out := map[string]float64{}
	add := func(text string, weight float64) {
		runes := []rune(strings.ToLower(text))
		var hanBuf []rune
		var word []rune
		flushHan := func() {
			if len(hanBuf) >= 2 {
				for i := 0; i+1 < len(hanBuf); i++ {
					t := string(hanBuf[i : i+2])
					if _, skip := kb3dStopTerms[t]; !skip {
						out[t] += weight
					}
				}
			}
			for _, r := range hanBuf {
				s := string(r)
				if unicode.IsLetter(r) || unicode.IsDigit(r) {
					out[s] += weight * 0.25
				}
			}
			hanBuf = hanBuf[:0]
		}
		flushWord := func() {
			if len(word) >= 2 {
				w := string(word)
				if _, skip := kb3dStopTerms[w]; !skip {
					out[w] += weight
				}
			}
			word = word[:0]
		}
		for _, r := range runes {
			switch {
			case unicode.Is(unicode.Han, r):
				flushWord()
				hanBuf = append(hanBuf, r)
			case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-':
				flushHan()
				word = append(word, r)
			default:
				flushHan()
				flushWord()
			}
		}
		flushHan()
		flushWord()
	}
	add(e.Category, 2.0)
	add(e.Name, 4.0)
	add(strings.Join(e.Tags, " "), 3.0)
	content := []rune(e.Content)
	if len(content) > 3600 {
		content = content[:3600]
	}
	add(string(content), 1.0)
	return out
}

func kb3dHashVec(term string) kb3dVec {
	h := fnv.New64a()
	_, _ = h.Write([]byte(term))
	v := h.Sum64()
	// 每个维度取哈希的不同位段并映射到 [-1,1]，同一词始终投影到同一方向。
	part := func(shift uint, bits uint64) float64 {
		mask := (uint64(1) << bits) - 1
		x := float64((v>>shift)&mask) / float64(mask)
		return x*2 - 1
	}
	return kb3dVec{part(0, 16), part(17, 16), part(34, 16)}
}

func kb3dNormalize(v kb3dVec) kb3dVec {
	n := math.Sqrt(v[0]*v[0] + v[1]*v[1] + v[2]*v[2])
	if n < 1e-9 {
		return kb3dVec{0.17, -0.11, 0.07}
	}
	return kb3dVec{v[0] / n, v[1] / n, v[2] / n}
}

func kb3dVectorize(e *KnowledgeEntry) (vec kb3dVec, unit kb3dVec) {
	terms := kb3dTerms(e)
	total := 0.0
	for _, w := range terms {
		if w > 4 {
			w = 4
		}
		total += w
	}
	var sum kb3dVec
	for term, w := range terms {
		if w > 4 {
			w = 4
		}
		hv := kb3dHashVec(term)
		sum[0] += hv[0] * w
		sum[1] += hv[1] * w
		sum[2] += hv[2] * w
	}
	if total > 0 {
		sum[0] /= total
		sum[1] /= total
		sum[2] /= total
	}
	return sum, kb3dNormalize(sum)
}

func kb3dCosine(a, b kb3dVec) float64 {
	return a[0]*b[0] + a[1]*b[1] + a[2]*b[2]
}

func kb3dDist(a, b kb3dVec) float64 {
	dx, dy, dz := a[0]-b[0], a[1]-b[1], a[2]-b[2]
	return math.Sqrt(dx*dx + dy*dy + dz*dz)
}

func kb3dClamp(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	if v < -1 {
		return -1
	}
	if v > 1 {
		return 1
	}
	return v
}

func kb3dClusterColor(cat string) string {
	palette := []string{"#58a6ff", "#a78bfa", "#34d399", "#fbbf24", "#f472b6", "#22d3ee", "#fb923c", "#a3e635"}
	if cat == "" {
		cat = "general"
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(cat))
	return palette[int(h.Sum32())%len(palette)]
}

func kb3dCategoryAnchor(cat string) kb3dVec {
	h := fnv.New32a()
	_, _ = h.Write([]byte("cat:" + cat))
	v := h.Sum32()
	f := func(shift uint) float64 {
		return float64((v>>shift)&0xff)/127.5 - 1
	}
	return kb3dVec{f(0) * 0.42, f(8) * 0.34, f(16) * 0.30}
}

func kb3dBuildGraph(entries []*KnowledgeEntry, overrides map[string]kb3dVec) *kbGraph3DResponse {
	const maxNodes = 240
	sorted := append([]*KnowledgeEntry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].UpdatedAt.After(sorted[j].UpdatedAt) })
	limited := false
	if len(sorted) > maxNodes {
		sorted = sorted[:maxNodes]
		limited = true
	}
	n := len(sorted)
	resp := &kbGraph3DResponse{
		Axes:        []string{"语义轴 X", "语义轴 Y", "语义轴 Z"},
		Algorithm:   "tf-hash-projection+3d-spring",
		GeneratedAt: time.Now().Format(time.RFC3339),
		MaxNodes:    maxNodes,
		LayoutFile:  "state/kb-graph-3d.json",
		Semantics:   "向量由标题/标签/分类/正文词面哈希投影而来，再经 3D 弹簧布局收敛；距离越近表示词面语义越接近，分类仅提供弱聚类锚点。",
		CanvasHint:  "Canvas2D 预烘贴图 + 静态投影（事件驱动重绘，无 requestAnimationFrame 常驻循环）",
	}
	if n == 0 {
		resp.Nodes = []kbGraph3DNode{}
		resp.Edges = []kbGraph3DEdge{}
		return resp
	}
	units := make([]kb3dVec, n)
	pos := make([]kb3dVec, n)
	anchors := make([]kb3dVec, n)
	nodes := make([]kbGraph3DNode, n)
	for i, e := range sorted {
		proj, unit := kb3dVectorize(e)
		units[i] = unit
		anchor := kb3dCategoryAnchor(e.Category)
		anchors[i] = anchor
		pos[i] = kb3dVec{proj[0]*0.72 + anchor[0]*0.28, proj[1]*0.72 + anchor[1]*0.28, proj[2]*0.72 + anchor[2]*0.28}
		preview := kbPreview(e.Content, 120)
		cat := e.Category
		if cat == "" {
			cat = "general"
		}
		nodes[i] = kbGraph3DNode{
			ID: e.ID, Title: e.Name, Category: cat, Tags: append([]string(nil), e.Tags...),
			Builtin: e.Builtin, Level: int(e.Level), Version: e.Version, Checksum: e.Checksum,
			UpdatedAt: e.UpdatedAt.Format("2006-01-02T15:04:05Z07:00"), Preview: preview, Size: len([]rune(e.Content)),
			Cluster: cat, Color: kb3dClusterColor(cat), Weight: 0.55 + math.Min(0.45, float64(len([]rune(e.Content)))/3000.0),
		}
	}

	// 边：每个节点保留最相近的 2 个邻居（相似度过低不画边）。
	type simPair struct {
		j   int
		sim float64
	}
	adj := make([][]simPair, n)
	edgeKeys := map[string]bool{}
	edges := []kbGraph3DEdge{}
	for i := 0; i < n; i++ {
		cands := make([]simPair, 0, n-1)
		for j := 0; j < n; j++ {
			if i == j {
				continue
			}
			sim := kb3dCosine(units[i], units[j])
			if sim < 0.08 {
				continue
			}
			cands = append(cands, simPair{j: j, sim: sim})
		}
		sort.Slice(cands, func(a, b int) bool { return cands[a].sim > cands[b].sim })
		if len(cands) > 2 {
			cands = cands[:2]
		}
		adj[i] = cands
		for _, c := range cands {
			a, b := i, c.j
			if a > b {
				a, b = b, a
			}
			key := fmt.Sprintf("%d:%d", a, b)
			if edgeKeys[key] {
				continue
			}
			edgeKeys[key] = true
			edges = append(edges, kbGraph3DEdge{From: sorted[a].ID, To: sorted[b].ID, Similarity: math.Round(c.sim*1000) / 1000, Kind: "semantic"})
		}
	}

	// 3D 力导向：斥力分开所有节点，边弹簧拉近语义相近节点，分类锚点只做弱约束。
	for iter := 0; iter < 34; iter++ {
		forces := make([]kb3dVec, n)
		for i := 0; i < n; i++ {
			for j := i + 1; j < n; j++ {
				dx, dy, dz := pos[i][0]-pos[j][0], pos[i][1]-pos[j][1], pos[i][2]-pos[j][2]
				d2 := dx*dx + dy*dy + dz*dz + 0.015
				inv := 0.012 / d2
				forces[i][0] += dx * inv
				forces[i][1] += dy * inv
				forces[i][2] += dz * inv
				forces[j][0] -= dx * inv
				forces[j][1] -= dy * inv
				forces[j][2] -= dz * inv
			}
			// 轻微向分类中心收拢，避免同一分类散到两个极端。
			forces[i][0] += (anchors[i][0] - pos[i][0]) * 0.018
			forces[i][1] += (anchors[i][1] - pos[i][1]) * 0.018
			forces[i][2] += (anchors[i][2] - pos[i][2]) * 0.018
		}
		for i := 0; i < n; i++ {
			for _, c := range adj[i] {
				j := c.j
				if j < i {
					continue
				}
				dx, dy, dz := pos[j][0]-pos[i][0], pos[j][1]-pos[i][1], pos[j][2]-pos[i][2]
				d := math.Sqrt(dx*dx+dy*dy+dz*dz) + 1e-6
				target := 0.18 + (1-c.sim)*0.55
				pull := (d - target) * 0.16 * math.Max(0.25, c.sim)
				forces[i][0] += dx / d * pull
				forces[i][1] += dy / d * pull
				forces[i][2] += dz / d * pull
				forces[j][0] -= dx / d * pull
				forces[j][1] -= dy / d * pull
				forces[j][2] -= dz / d * pull
			}
		}
		for i := 0; i < n; i++ {
			pos[i][0] = kb3dClamp(pos[i][0] + forces[i][0])
			pos[i][1] = kb3dClamp(pos[i][1] + forces[i][1])
			pos[i][2] = kb3dClamp(pos[i][2] + forces[i][2])
		}
	}

	// 用户自定义坐标覆盖（并标记 custom）。
	customCount := 0
	for i := range nodes {
		if ov, ok := overrides[nodes[i].ID]; ok {
			pos[i] = kb3dVec{kb3dClamp(ov[0]), kb3dClamp(ov[1]), kb3dClamp(ov[2])}
			nodes[i].Custom = true
			customCount++
		}
		nodes[i].X = math.Round(pos[i][0]*1000) / 1000
		nodes[i].Y = math.Round(pos[i][1]*1000) / 1000
		nodes[i].Z = math.Round(pos[i][2]*1000) / 1000
	}
	resp.Nodes = nodes
	resp.Edges = edges
	resp.NodeCount = len(nodes)
	resp.EdgeCount = len(edges)
	resp.CustomCount = customCount
	if limited {
		resp.Semantics += " 当前仅展示最近更新的 240 条，避免大图拖慢内存。"
	}
	return resp
}

func kb3dAllEntries() []*KnowledgeEntry {
	if kb == nil {
		return nil
	}
	return kb.List("", LevelPublic)
}

func kb3dBuildCurrent() *kbGraph3DResponse {
	return kb3dBuildGraph(kb3dAllEntries(), kb3dReadOverrides())
}

func handleKBGraph3D(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	kernel.WriteJSON(w, kb3dBuildCurrent())
}

func handleKBGraph3DLayout(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req kbGraph3DLayoutRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	kb3dLayoutMu.Lock()
	defer kb3dLayoutMu.Unlock()
	ov := kb3dReadOverrides()
	if req.ResetAll {
		ov = map[string]kb3dVec{}
	} else if req.Reset {
		if strings.TrimSpace(req.ID) == "" {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "reset 需要 id"})
			return
		}
		delete(ov, strings.TrimSpace(req.ID))
	} else {
		id := strings.TrimSpace(req.ID)
		if id == "" {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "id 不能为空"})
			return
		}
		if kb == nil {
			kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "知识库未初始化"})
			return
		}
		if _, err := kb.Get(id); err != nil {
			kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "知识条目不存在：" + id})
			return
		}
		if math.IsNaN(req.X) || math.IsInf(req.X, 0) || math.IsNaN(req.Y) || math.IsInf(req.Y, 0) || math.IsNaN(req.Z) || math.IsInf(req.Z, 0) {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "坐标必须是有限数字"})
			return
		}
		ov[id] = kb3dVec{kb3dClamp(req.X), kb3dClamp(req.Y), kb3dClamp(req.Z)}
	}
	if err := kb3dWriteOverrides(ov); err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if req.ResetAll {
		auditLog("KB_GRAPH3D_RESET", "admin", "all")
	} else if req.Reset {
		auditLog("KB_GRAPH3D_RESET", "admin", "id="+strings.TrimSpace(req.ID))
	} else {
		auditLog("KB_GRAPH3D_LAYOUT", "admin", "id="+strings.TrimSpace(req.ID))
	}
	kernel.WriteJSON(w, kb3dBuildCurrent())
}
