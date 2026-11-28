//go:build linux && !android

package platform

import (
	"context"
	"testing"
)

func TestKernelAtLeast(t *testing.T) {
	cases := []struct {
		v        string
		maj, min int
		want     bool
	}{
		{"5.15.0-52-generic", 4, 13, true},
		{"4.13.0", 4, 13, true},
		{"4.12.9", 4, 13, false},
		{"6.1.0-arch1", 4, 13, true},
		{"v5.10", 4, 13, true},
		{"garbage", 4, 13, false},
	}
	for _, c := range cases {
		if got := kernelAtLeast(c.v, c.maj, c.min); got != c.want {
			t.Errorf("kernelAtLeast(%s,%d,%d)=%v want %v", c.v, c.maj, c.min, got, c.want)
		}
	}
}

func TestEBPFProbe(t *testing.T) {
	r := linuxProvider{}.EBPFProbe(context.Background())
	if r.Kernel == "" {
		t.Fatal("内核版本必须能读到（/proc/sys/kernel/osrelease）")
	}
	// 探针只读文件，Ready 与 Note 的组合逻辑已由 kernelAtLeast 覆盖
	if !r.Ready && r.Note == "" {
		t.Fatal("不 Ready 时必须给出原因")
	}
}
