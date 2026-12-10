package kb

import (
	"math"
	"strings"
	"sync"
)

// InvertedIndex 内存倒排索引（TF-IDF 轻量版）
type InvertedIndex struct {
	mu     sync.RWMutex
	terms  map[string]map[string]float64 // term -> chunkID -> TF
	df     map[string]int                // term -> document frequency
	totalN int                           // 总 chunk 数
}

func NewIndex() *InvertedIndex {
	return &InvertedIndex{
		terms: make(map[string]map[string]float64),
		df:    make(map[string]int),
	}
}

func (idx *InvertedIndex) Add(c Chunk) {
	words := tokenize(c.Text)
	freq := termFreq(words)

	idx.mu.Lock()
	defer idx.mu.Unlock()

	for term, tf := range freq {
		if idx.terms[term] == nil {
			idx.terms[term] = make(map[string]float64)
		}
		idx.terms[term][c.ID] = tf
		idx.df[term]++
	}
	idx.totalN++
}

func (idx *InvertedIndex) Remove(chunkID string) {
	idx.mu.Lock()
	defer idx.mu.Unlock()

	for term, docs := range idx.terms {
		if _, ok := docs[chunkID]; ok {
			delete(docs, chunkID)
			idx.df[term]--
			if idx.df[term] <= 0 {
				delete(idx.df, term)
			}
			if len(docs) == 0 {
				delete(idx.terms, term)
			}
		}
	}
	idx.totalN--
	if idx.totalN < 0 {
		idx.totalN = 0
	}
}

func (idx *InvertedIndex) Search(query string) map[string]float64 {
	words := tokenize(query)
	qFreq := termFreq(words)

	idx.mu.RLock()
	defer idx.mu.RUnlock()

	scores := make(map[string]float64)
	for term, qtf := range qFreq {
		docs, ok := idx.terms[term]
		if !ok {
			continue
		}
		idf := math.Log(1 + float64(idx.totalN)/float64(1+idx.df[term]))
		for docID, tf := range docs {
			scores[docID] += tf * idf * qtf * idf
		}
	}
	return scores
}

func (idx *InvertedIndex) TermCount() int {
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	return len(idx.terms)
}

// tokenize 分词：ASCII 按空白/标点切开，中文按二元组（bigram）切。
//
// 之前只有"按标点切"，中文整句会变成一个巨大的 token，
// 于是查「回滚」命中不了「回滚脚本保留到验证通过」——库里明明有，就是搜不到。
// 没有词典可用的前提下，中文二元组是性价比最高的方案：不需要分词器、
// 索引体积可控、任意两字子串都能命中。代价是短查询会多召回一些，靠打分兜。
func tokenize(text string) []string {
	var words []string
	for _, w := range strings.FieldsFunc(text, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' ||
			r == ',' || r == '.' || r == '!' || r == '?' ||
			r == ';' || r == ':' || r == '"' || r == '\'' ||
			r == '(' || r == ')' || r == '[' || r == ']' ||
			r == '{' || r == '}' || r == '/' || r == '\\' ||
			r == '|' || r == '&' || r == '*' || r == '+' ||
			r == '-' || r == '=' || r == '<' || r == '>' ||
			r == '@' || r == '#' || r == '$' || r == '%' ||
			r == '^' || r == '`' || r == '~' ||
			r == '，' || r == '。' || r == '；' || r == '：' || r == '、' ||
			r == '！' || r == '？' || r == '“' || r == '”' || r == '‘' || r == '’' ||
			r == '（' || r == '）' || r == '【' || r == '】' || r == '《' || r == '》'
	}) {
		words = append(words, splitToken(w)...)
	}
	return words
}

func isCJK(r rune) bool {
	return (r >= 0x4E00 && r <= 0x9FFF) || (r >= 0x3400 && r <= 0x4DBF) ||
		(r >= 0x3040 && r <= 0x30FF) || (r >= 0xAC00 && r <= 0xD7AF)
}

// splitToken 把一个"被标点切开的小段"再拆成可索引的项：
// 中文连续段 → 二元组；非中文段 → 整段（小写）；混排（如 L1内部）分开处理。
func splitToken(w string) []string {
	w = strings.ToLower(strings.TrimSpace(w))
	if w == "" {
		return nil
	}
	var out []string
	var cjk []rune
	var ascii strings.Builder
	flushASCII := func() {
		if s := ascii.String(); len(s) > 1 {
			out = append(out, s)
		}
		ascii.Reset()
	}
	flushCJK := func() {
		if len(cjk) == 1 {
			// 单字不成词，但作为查询它可能是用户唯一给的线索，留下
			out = append(out, string(cjk))
			cjk = cjk[:0]
			return
		}
		for i := 0; i+1 < len(cjk); i++ {
			out = append(out, string(cjk[i:i+2]))
		}
		cjk = cjk[:0]
	}
	for _, r := range w {
		if isCJK(r) {
			flushASCII()
			cjk = append(cjk, r)
			continue
		}
		flushCJK()
		ascii.WriteRune(r)
	}
	flushCJK()
	flushASCII()
	return out
}

func termFreq(words []string) map[string]float64 {
	freq := make(map[int]float64)
	for _, w := range words {
		freq[len(w)]++ // dummy key to count
	}
	// Actually count
	counts := make(map[string]int)
	for _, w := range words {
		counts[w]++
	}
	res := make(map[string]float64)
	maxCount := 0
	for _, c := range counts {
		if c > maxCount {
			maxCount = c
		}
	}
	for w, c := range counts {
		if maxCount > 0 {
			res[w] = 0.5 + 0.5*float64(c)/float64(maxCount)
		} else {
			res[w] = 1.0
		}
	}
	return res
}
