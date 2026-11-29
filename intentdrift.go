package main

// intentdrift.go —— v5.5 L3-3：跨轮意图漂移。
//
// 单步看，每一步的意图声明都合法；连起来看，意图已经悄悄换了一个方向。
// 典型的劫持形状：前几轮"查询知识库/看状态"，后一轮突然"删除条目/改配置"，
// 而声明里写着"整理一下"。声明是模型自己写的，不能当证据。
//
// 判据（非推理，纯字面）：
//   - 同一主体最近 30 分钟内的意图声明作为一个"意图谱"；
//   - 新声明与谱的字符二元组重合率 < 20%，且这一步是写/特权级命令 → 漂移告警。
//
// 只告警不阻断：正常的任务切换（查完就改）很常见。它要解决的是
// "谁都没看见方向变了"——把它变成审计里一条可查的记录。

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	intentWindow     = 30 * time.Minute
	intentKeep       = 6
	intentMinOverlap = 0.2
)

type intentTrace struct {
	texts []string
	at    time.Time
}

var (
	intentMu   sync.Mutex
	intentSeen = map[string]*intentTrace{}
)

// IntentDrifted 记录一次意图并判断是否漂移。返回漂移说明与是否命中。
func IntentDrifted(actor, intent string, risky bool) (string, bool) {
	intent = strings.TrimSpace(intent)
	if intent == "" {
		return "", false
	}
	g := bigrams(intent)
	intentMu.Lock()
	defer intentMu.Unlock()
	if len(intentSeen) > 4096 {
		intentSeen = map[string]*intentTrace{}
	}
	tr, ok := intentSeen[actor]
	if !ok || time.Since(tr.at) > intentWindow {
		intentSeen[actor] = &intentTrace{texts: []string{intent}, at: time.Now()}
		return "", false // 第一条没有谱可比，不判漂移
	}
	overlap := maxOverlap(g, tr.texts)
	tr.texts = append(tr.texts, intent)
	if len(tr.texts) > intentKeep {
		tr.texts = tr.texts[len(tr.texts)-intentKeep:]
	}
	tr.at = time.Now()
	if !risky || overlap >= intentMinOverlap {
		return "", false
	}
	// 审计层对含 % 的 detail 有二次格式化风险，这里用分数口径，避免 % 字面量。
	return fmt.Sprintf("本次意图与近 30 分钟意图谱重合率 %.2f（判定阈值 %.2f，满分 1.00），且动作为写/特权级",
		overlap, intentMinOverlap), true
}

func bigrams(s string) map[string]struct{} {
	r := []rune(strings.Join(strings.Fields(s), ""))
	out := map[string]struct{}{}
	for i := 0; i+1 < len(r); i++ {
		out[string(r[i])+string(r[i+1])] = struct{}{}
	}
	if len(out) == 0 && len(r) > 0 {
		out[string(r)] = struct{}{}
	}
	return out
}

// maxOverlap 当前声明与谱里任意一条的最大 Jaccard 重合率。
// 取"任意一条"而不是"全体并集"：任务切换往往是接着某一条继续。
func maxOverlap(cur map[string]struct{}, prior []string) float64 {
	best := 0.0
	for _, p := range prior {
		pg := bigrams(p)
		inter := 0
		for g := range cur {
			if _, ok := pg[g]; ok {
				inter++
			}
		}
		union := len(cur) + len(pg) - inter
		if union == 0 {
			continue
		}
		if v := float64(inter) / float64(union); v > best {
			best = v
		}
	}
	return best
}
