package update

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// v5.5.89：更新资产上限必须在写盘前生效，失败不能留下半截文件。
func TestDownloadRejectsOversizeByContentLength(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(maxDownloadBytes+1))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "asset.bin")
	u := &Updater{HTTPClient: srv.Client()}
	err := u.downloadFile(srv.URL, dst)
	if !errors.Is(err, errAssetTooLarge) {
		t.Fatalf("超限资产应返回 errAssetTooLarge，实际 err=%v", err)
	}
	if _, statErr := os.Stat(dst); !os.IsNotExist(statErr) {
		t.Fatalf("拒收后不应留下目标文件，stat err=%v", statErr)
	}
}

func TestDownloadWritesExactBody(t *testing.T) {
	body := []byte("tsg-update-asset")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(body)
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "asset.bin")
	u := &Updater{HTTPClient: srv.Client()}
	if err := u.downloadFile(srv.URL, dst); err != nil {
		t.Fatalf("正常下载失败: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(body) {
		t.Fatalf("内容不一致: %q", got)
	}
}
