package platform

// ===================== v3.2.2 日志管线测试（随实现搬进本包，v5.5.73）=====================
// 常开句柄：写入/轮转/并发三项行为必须与搬走前一致；另有 A/B 基准对照旧 open-per-line。
// 注意：这里的用例名保留 TestV322 前缀——仓库 spec 统计按全仓计 TestV/TestM 命名测试数，
// 改名会让基线无故漂移，与"搬包不改行为"的验收口径冲突。

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- 日志管线 ----

func fileLogTestSetup(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	logFileMu.Lock()
	logFileDir = dir
	logHandles = map[string]*logHandle{}
	logFileMu.Unlock()
	t.Cleanup(func() {
		logFileMu.Lock()
		logFileDir = ""
		for p, h := range logHandles {
			h.f.Close()
			delete(logHandles, p)
		}
		logFileMu.Unlock()
	})
	return dir
}

func TestV322FileLogPersistentHandle(t *testing.T) {
	dir := fileLogTestSetup(t)
	for i := 0; i < 5; i++ {
		FileLog("audit", fmt.Sprintf("line-%d", i))
	}
	// 常开句柄：写入 5 行后句柄应已缓存且只有一个
	logFileMu.Lock()
	h, ok := logHandles["audit"]
	logFileMu.Unlock()
	if !ok || h == nil || h.f == nil {
		t.Fatal("句柄应常开缓存")
	}
	b, err := os.ReadFile(filepath.Join(dir, "audit-"+time.Now().Format("2006-01-02")+".log"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(b), "\n"); got != 5 {
		t.Fatalf("应有 5 行, got %d", got)
	}
}

func TestV322FileLogDayRollover(t *testing.T) {
	dir := fileLogTestSetup(t)
	today := time.Now().Format("2006-01-02")
	prev := logDayFunc
	defer func() { logDayFunc = prev }()
	// 第一天：写入走 tars-2000-01-01.log
	logDayFunc = func() string { return "2000-01-01" }
	FileLog("tars", "day1-line")
	// 第二天（回到今天）：应轮转到 tars-<today>.log，旧句柄关闭
	logDayFunc = func() string { return today }
	FileLog("tars", "day2-line")
	b1, err := os.ReadFile(filepath.Join(dir, "tars-2000-01-01.log"))
	if err != nil || !strings.Contains(string(b1), "day1-line") {
		t.Fatalf("旧文件应含第一行: %v %q", err, b1)
	}
	b2, err := os.ReadFile(filepath.Join(dir, "tars-"+today+".log"))
	if err != nil || !strings.Contains(string(b2), "day2-line") {
		t.Fatalf("新文件应含第二行: %v %q", err, b2)
	}
	// 轮转后句柄应指向新日期
	logFileMu.Lock()
	h := logHandles["tars"]
	logFileMu.Unlock()
	if h == nil || h.day != today {
		t.Fatalf("轮转后句柄应指向新日期: %+v", h)
	}
}

func TestV322FileLogConcurrent(t *testing.T) {
	dir := fileLogTestSetup(t)
	const goroutines, per = 16, 50
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				FileLog("waf", fmt.Sprintf("g%d-i%d", g, i))
			}
		}(g)
	}
	wg.Wait()
	day := time.Now().Format("2006-01-02")
	b, err := os.ReadFile(filepath.Join(dir, "waf-"+day+".log"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(b), "\n"); got != goroutines*per {
		t.Fatalf("并发写应无丢失: want %d got %d", goroutines*per, got)
	}
}

// ---- A/B 基准：旧 open-per-line vs 新常开句柄（同一文件、同机对照）----

// legacyFileLogPerLine v3.2.2 之前的实现：每行 open→write→close
func legacyFileLogPerLine(dir, prefix, line string) {
	name := filepath.Join(dir, fmt.Sprintf("%s-%s.log", prefix, time.Now().Format("2006-01-02")))
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	f.WriteString(line + "\n")
}

func BenchmarkV322AuditLogOldOpenPerLine(b *testing.B) {
	dir := b.TempDir()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		legacyFileLogPerLine(dir, "audit", fmt.Sprintf("ACTION=BENCH USER=u DETAIL=%d", i))
	}
}

func BenchmarkV322AuditLogNewPersistentHandle(b *testing.B) {
	dir := b.TempDir()
	logFileMu.Lock()
	logFileDir = dir
	logHandles = map[string]*logHandle{}
	logFileMu.Unlock()
	b.Cleanup(func() {
		logFileMu.Lock()
		logFileDir = ""
		for p, h := range logHandles {
			h.f.Close()
			delete(logHandles, p)
		}
		logFileMu.Unlock()
	})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		FileLog("audit", fmt.Sprintf("ACTION=BENCH USER=u DETAIL=%d", i))
	}
}
