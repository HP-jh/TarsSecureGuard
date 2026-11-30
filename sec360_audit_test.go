package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestSec360ActionSemantics：处置类接口对未知 id 必须回 404（旧实现固定回 ok:true，
// 前端会误以为处置成功），已知 id 要真的改状态。
func TestSec360ActionSemantics(t *testing.T) {
	// 造一条威胁 + 一个隔离项
	th := &ThreatItem{ID: "t-audit-1", Level: "high", Category: "test", Title: "测试威胁", FoundAt: time.Now()}
	sec360Mu.Lock()
	threatDB[th.ID] = th
	quarantineDB["q-audit-1"] = &QuarantineItem{ID: "q-audit-1", ThreatID: th.ID}
	sec360Mu.Unlock()
	t.Cleanup(func() {
		sec360Mu.Lock()
		delete(threatDB, th.ID)
		delete(quarantineDB, "q-audit-1")
		sec360Mu.Unlock()
	})

	post := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		switch path {
		case "/api/admin/security/resolve":
			handleSecurity360ResolveThreat(rec, req)
		case "/api/admin/security/quarantine/restore":
			handleSecurity360QuarantineRestore(rec, req)
		}
		return rec
	}

	// 未知 id → 404
	if rec := post("/api/admin/security/resolve", `{"id":"nope"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("未知威胁 id 未被拒: %d %s", rec.Code, rec.Body.String())
	}
	if rec := post("/api/admin/security/quarantine/restore", `{"id":"nope"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("未知隔离项 id 未被拒: %d", rec.Code)
	}

	// 已知 id → 200 且状态真的变了
	var resp map[string]interface{}
	if rec := post("/api/admin/security/resolve", `{"id":"t-audit-1"}`); rec.Code != http.StatusOK {
		t.Fatalf("已知威胁 id 处置失败: %d", rec.Code)
	} else if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp["ok"] != true {
		t.Fatalf("响应不是 ok:true: %s", rec.Body.String())
	}
	sec360Mu.RLock()
	resolved := threatDB["t-audit-1"].Resolved
	sec360Mu.RUnlock()
	if !resolved {
		t.Fatal("处置后 Resolved 未置位")
	}

	if rec := post("/api/admin/security/quarantine/restore", `{"id":"q-audit-1"}`); rec.Code != http.StatusOK {
		t.Fatalf("已知隔离项恢复失败: %d", rec.Code)
	}
	sec360Mu.RLock()
	_, stillThere := quarantineDB["q-audit-1"]
	sec360Mu.RUnlock()
	if stillThere {
		t.Fatal("恢复后隔离项仍在表里")
	}
}
