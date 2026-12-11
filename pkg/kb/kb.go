// pkg/kb — v4.15.0 Knowledge Base 骨架 MVP
// Package kb 是知识库的检索引擎（分块 + 倒排索引）。
//
// v5.5.71：这里曾经还带一套自己的 HTTP 处理器（/api/kb/ingest 等），
// 与 knowledge_base.go 的 v1 实现各说一套，造成"同一件事两套事实"。
// 现在 HTTP 面统一在根包 knowledge_merge.go，本包只做索引这一件事：
// 存储由调用方负责，索引永远可以从存储重建。
package kb

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

// Document 知识库文档
type Document struct {
	ID        string            `json:"id"`
	Title     string            `json:"title"`
	Content   string            `json:"content"`
	Source    string            `json:"source"`
	Tags      []string          `json:"tags"`
	Meta      map[string]string `json:"meta"`
	ChunkedAt time.Time         `json:"chunkedAt"`
}

// Chunk 文本块
type Chunk struct {
	ID       string  `json:"id"`
	DocID    string  `json:"docId"`
	Text     string  `json:"text"`
	Score    float64 `json:"score"`
	Position int     `json:"position"`
}

// QueryResult 检索结果
type QueryResult struct {
	Query   string  `json:"query"`
	Chunks  []Chunk `json:"chunks"`
	Total   int     `json:"total"`
	Latency int64   `json:"latencyMs"`
}

// KB 知识库实例
type KB struct {
	mu     sync.RWMutex
	docs   map[string]*Document
	chunks []Chunk
	index  *InvertedIndex
}

func New() *KB {
	return &KB{
		docs:   make(map[string]*Document),
		chunks: make([]Chunk, 0),
		index:  NewIndex(),
	}
}

// Ingest 摄入文档
func (k *KB) Ingest(doc *Document) error {
	if doc.ID == "" {
		doc.ID = fmt.Sprintf("doc_%d", time.Now().UnixNano())
	}
	doc.ChunkedAt = time.Now()

	chunks := ChunkText(doc.Content, 256, 32)
	k.mu.Lock()
	k.docs[doc.ID] = doc
	for i, c := range chunks {
		c.ID = fmt.Sprintf("%s_c%d", doc.ID, i)
		c.DocID = doc.ID
		c.Position = i
		k.chunks = append(k.chunks, c)
		k.index.Add(c)
	}
	k.mu.Unlock()
	return nil
}

// Query 检索
func (k *KB) Query(q string, topK int) QueryResult {
	start := time.Now()
	if topK <= 0 {
		topK = 5
	}

	// scores 与 chunks 必须在同一读锁内遍历：旧实现释放 k.mu 后再读
	// k.chunks，和并发 Ingest/DeleteDoc 形成数据竞争（可能拿到被替换的切片）。
	k.mu.RLock()
	scores := k.index.Search(q)
	type pair struct {
		chunk Chunk
		score float64
	}
	var pairs []pair
	for id, score := range scores {
		for i := range k.chunks {
			if k.chunks[i].ID == id {
				pairs = append(pairs, pair{chunk: k.chunks[i], score: score})
				break
			}
		}
	}
	k.mu.RUnlock()

	sort.Slice(pairs, func(i, j int) bool {
		return pairs[i].score > pairs[j].score
	})

	var out []Chunk
	for i := 0; i < len(pairs) && i < topK; i++ {
		pairs[i].chunk.Score = pairs[i].score
		out = append(out, pairs[i].chunk)
	}

	return QueryResult{
		Query:   q,
		Chunks:  out,
		Total:   len(out),
		Latency: time.Since(start).Milliseconds(),
	}
}

// ListDocs 列出所有文档
func (k *KB) ListDocs() []*Document {
	k.mu.RLock()
	defer k.mu.RUnlock()
	out := make([]*Document, 0, len(k.docs))
	for _, d := range k.docs {
		out = append(out, d)
	}
	return out
}

// DeleteDoc 删除文档
func (k *KB) DeleteDoc(id string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.docs, id)
	var newChunks []Chunk
	for _, c := range k.chunks {
		if c.DocID != id {
			newChunks = append(newChunks, c)
		} else {
			k.index.Remove(c.ID)
		}
	}
	k.chunks = newChunks
}

// Reset 清空全部文档与索引（供上层"从存储重建索引"使用）。
// 只清索引层，不碰任何落盘数据——索引是投影，永远可以重建。
func (k *KB) Reset() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.docs = make(map[string]*Document)
	k.chunks = make([]Chunk, 0)
	k.index = NewIndex()
}

// Stats 统计
func (k *KB) Stats() map[string]interface{} {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return map[string]interface{}{
		"documents": len(k.docs),
		"chunks":    len(k.chunks),
		"terms":     k.index.TermCount(),
	}
}

// ========== HTTP 处理器（供 main.go 调用） ==========

var DefaultKB = New()
