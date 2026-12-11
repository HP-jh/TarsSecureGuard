package state

import (
	"sync"
	"testing"
)

// TestStoreSaveCopies 快照必须是副本：发布后再改源结构体不能影响快照。
func TestStoreSaveCopies(t *testing.T) {
	var s Store
	c := &Config{SchemaVersion: 7}
	c.Security.Mode = "orig"
	s.Save(c)

	c.Security.Mode = "mutated"
	c.SchemaVersion = 99

	got := s.Load()
	if got.Security.Mode != "orig" {
		t.Fatalf("快照被源结构体污染：Mode=%q，想要 orig", got.Security.Mode)
	}
	if got.SchemaVersion != 7 {
		t.Fatalf("快照被源结构体污染：SchemaVersion=%d，想要 7", got.SchemaVersion)
	}
	if got == c {
		t.Fatal("Load 返回的应是副本指针，不是源指针")
	}
}

// TestStoreNeverPublished 未发布时返回零值配置而不是 nil。
func TestStoreNeverPublished(t *testing.T) {
	var s Store
	if s.Published() {
		t.Fatal("新 Store 不应处于已发布状态")
	}
	if got := s.Load(); got == nil {
		t.Fatal("未发布时应返回非 nil 的零值配置")
	}
}

// TestStoreSaveNilIgnored 空指针不覆盖已有快照。
func TestStoreSaveNilIgnored(t *testing.T) {
	var s Store
	c := &Config{SchemaVersion: 3}
	s.Save(c)
	s.Save(nil)
	if s.Load().SchemaVersion != 3 {
		t.Fatal("Save(nil) 不应清空已发布快照")
	}
}

// TestStoreConcurrentConsistency 并发发布与读取时，读到的每个快照都自洽。
// 两套配置的 (SchemaVersion, Security.Mode, Security.APIKey) 一一对应，
// 只要出现混搭就说明发生了撕裂——这正是值变量 cfg 在热重载时的问题。
func TestStoreConcurrentConsistency(t *testing.T) {
	var s Store
	mk := func(v int, mode, key string) *Config {
		c := &Config{SchemaVersion: v}
		c.Security.Mode = mode
		c.Security.APIKey = key
		return c
	}
	a := mk(1, "mode-a", "key-a")
	b := mk(2, "mode-b", "key-b")
	s.Save(a)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				s.Save(a)
				s.Save(b)
			}
		}
	}()

	torn := 0
	for i := 0; i < 200000; i++ {
		c := s.Load()
		switch c.SchemaVersion {
		case 1:
			if c.Security.Mode != "mode-a" || c.Security.APIKey != "key-a" {
				torn++
			}
		case 2:
			if c.Security.Mode != "mode-b" || c.Security.APIKey != "key-b" {
				torn++
			}
		default:
			torn++
		}
	}
	close(stop)
	wg.Wait()
	if torn > 0 {
		t.Fatalf("并发读取出现 %d 次撕裂快照", torn)
	}
}
