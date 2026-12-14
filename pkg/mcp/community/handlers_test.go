package community

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
)

// v5.5.89：下载必须有上限；超限时不能留下临时文件。
func TestDownloadRejectsOversize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(maxPackageBytes+1))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cm := &CommunityMarketplace{}
	path, err := cm.download(srv.URL)
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("超限包应拒收，实际 err=%v", err)
	}
	if path != "" {
		t.Fatalf("拒收后不应返回临时路径: %s", path)
	}
}

func TestDownloadWritesPackage(t *testing.T) {
	body := []byte("fake-mcp-package")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(body)
	}))
	defer srv.Close()

	cm := &CommunityMarketplace{}
	path, err := cm.download(srv.URL)
	if err != nil {
		t.Fatalf("正常下载失败: %v", err)
	}
	defer os.Remove(path)
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(body) {
		t.Fatalf("内容不一致: %q", got)
	}
}
