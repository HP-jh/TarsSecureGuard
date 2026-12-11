package secret

// 锁序回归（v5.5.80）。
//
// 现场：`bash scripts/check.sh --attacks` 全量测试 600 秒超时，堆栈停在
//   saveConfig → Invalidate() 求 valMu
//   auditLog → Values() 持 valMu → source() 求 cfgMu
// 两条路径锁序相反，一次并发就永久挂死——不是测试慢，是网关会卡住不响应。
//
// 这里用一个"假 cfgMu"精确复刻那个交叉：写方持锁再调 Invalidate，读方在
// Values 里求同一把锁。旧实现 3 秒内必挂，新实现必须秒回。

import (
	"sync"
	"testing"
	"time"
)

func TestSecretValuesInvalidateNoDeadlock(t *testing.T) {
	var cfgMu sync.RWMutex // 模拟根包 cfgMu
	SetSource(func() []byte {
		cfgMu.RLock()
		defer cfgMu.RUnlock()
		return []byte(`{"apiKey":"sk-abcdefgh12345678"}`)
	})
	ResetValuesForTest()

	// 先把 writer 顶在 cfgMu 上，逼出"持 cfgMu → 求 valMu"的路径
	cfgMu.Lock()
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)

	go func() { // 读方：Values 内部要回调 source() → cfgMu
		defer wg.Done()
		<-start
		Values()
	}()
	go func() { // 写方：持 cfgMu 时清缓存
		defer wg.Done()
		<-start
		Invalidate()
		cfgMu.Unlock()
	}()

	close(start)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()

	select {
	case <-done:
		SetSource(nil)
		ResetValuesForTest()
	case <-time.After(3 * time.Second):
		// 卡住就炸，不等 go test 的 10 分钟兜底。这里刻意不用 defer 清理：
		// panic 展开会去求被死锁 goroutine 永久持有的 valMu，连崩溃都崩不掉。
		panic("Values 与 Invalidate 交叉持锁死锁（锁序倒置回归）")
	}
}

// 缓存命中时不能被 Invalidate 之后的旧值污染：清缓存后必须重新采集。
func TestSecretInvalidateForcesRebuild(t *testing.T) {
	SetSource(func() []byte { return []byte(`{"apiKey":"sk-first-0000000000"}`) })
	defer SetSource(nil)
	ResetValuesForTest()
	first := Values()
	if len(first) != 1 {
		t.Fatalf("首次采集应有 1 个值，实际 %v", first)
	}
	SetSource(func() []byte { return []byte(`{"apiKey":"sk-second-111111111"}`) })
	ResetValuesForTest()
	second := Values()
	if len(second) != 1 || second[0] == first[0] {
		t.Fatalf("清缓存后应重新采集，实际 %v（旧 %v）", second, first)
	}
}
