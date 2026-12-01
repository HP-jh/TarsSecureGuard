package main

import (
	"os"
	"path/filepath"
	"testing"
)

// v5.5.15：网关侧"整日缺失"判定——锚点记过的那一天，目录里却没有文件。
func TestAuditAnchorDaysOfKeepsMaxSeq(t *testing.T) {
	p := filepath.Join(t.TempDir(), "anchor.jsonl")
	body := `{"day":"2026-11-30","seq":3,"root":"a","at":"x","prev":"","mac":"m1"}
{"day":"2026-11-30","seq":9,"root":"b","at":"x","prev":"m1","mac":"m2"}
{"day":"2026-12-01","seq":5,"root":"c","at":"x","prev":"m2","mac":"m3"}
not-json
`
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	days := auditAnchorDaysOf(p)
	if days["2026-11-30"] != 9 || days["2026-12-01"] != 5 || len(days) != 2 {
		t.Fatalf("按日取最大 seq 失败：%v", days)
	}
	if auditAnchorDaysOf(filepath.Join(t.TempDir(), "nope.jsonl")) != nil {
		t.Fatal("锚点文件不存在应返回 nil（区分「没锚点」与「有锚点但空」）")
	}
}

func TestAuditMissingDaysSorted(t *testing.T) {
	p := filepath.Join(t.TempDir(), "anchor.jsonl")
	body := `{"day":"2026-12-01","seq":2,"root":"a","at":"x","prev":"","mac":"m1"}
{"day":"2026-11-29","seq":7,"root":"b","at":"x","prev":"m1","mac":"m2"}
{"day":"2026-11-30","seq":4,"root":"c","at":"x","prev":"m2","mac":"m3"}
`
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	old := auditAnchorPathVar
	auditAnchorPathVar = p
	t.Cleanup(func() { auditAnchorPathVar = old })

	got := auditV3MissingDays([]string{"2026-11-30"})
	if len(got) != 2 || got[0].Date != "2026-11-29" || got[0].AnchorSeq != 7 ||
		got[1].Date != "2026-12-01" || got[1].AnchorSeq != 2 {
		t.Fatalf("缺失日应为 11-29/12-01 且升序：%+v", got)
	}
	// 目录齐全时不许误报
	if auditV3MissingDays([]string{"2026-11-29", "2026-11-30", "2026-12-01"}) != nil {
		t.Fatal("目录齐全却报了缺失")
	}
	// 无锚点（5.5.6 之前的库）不许报缺失
	auditAnchorPathVar = filepath.Join(t.TempDir(), "absent.jsonl")
	if auditV3MissingDays([]string{"2026-11-30"}) != nil {
		t.Fatal("没有锚点文件时不得判缺失（否则老库全员误报）")
	}
}
