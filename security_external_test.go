package main

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecurityExternalCatalogIncludesAdapters(t *testing.T) {
	list := secExternalCatalog()
	byID := map[string]secExternalScanner{}
	for _, s := range list {
		byID[s.ID] = s
		if s.Name == "" || s.License == "" || s.InstallHint == "" {
			t.Fatalf("目录条目缺少说明：%+v", s)
		}
	}
	for _, id := range []string{"gitleaks", "nuclei", "osv-scanner", "trivy", "yara", "clamav", "defender", "360"} {
		if _, ok := byID[id]; !ok {
			t.Fatalf("外部引擎目录缺少 %s", id)
		}
	}
	if byID["gitleaks"].License != "MIT" || byID["nuclei"].License != "MIT" {
		t.Fatalf("Gitleaks/Nuclei 许可证标注错误：%s / %s", byID["gitleaks"].License, byID["nuclei"].License)
	}
	if !byID["360"].Bundled {
		t.Fatal("360 云查适配器应标为网关内置代码适配（凭据用户自备）")
	}
	if byID["gitleaks"].Bundled {
		t.Fatal("第三方二进制不得标记为随网关打包")
	}
}

func TestSecurityExternalParsers(t *testing.T) {
	items, err := parseGitleaksReport([]byte(`[{"RuleID":"generic-api-key","Description":"API key","File":"a.env","StartLine":3,"Secret":"should-not-leak"}]`))
	if err != nil {
		t.Fatalf("解析 Gitleaks 数组失败：%v", err)
	}
	if len(items) != 1 || items[0].RuleID != "generic-api-key" || items[0].StartLine != 3 {
		t.Fatalf("Gitleaks 解析结果异常：%+v", items)
	}
	one, err := parseGitleaksReport([]byte(`{"RuleID":"single","File":"b.txt","StartLine":1}`))
	if err != nil || len(one) != 1 || one[0].RuleID != "single" {
		t.Fatalf("解析 Gitleaks 单对象失败：%+v / %v", one, err)
	}
	res := &secExternalScanResult{}
	secExtAddFinding(res, secExternalFinding{ID: "gitleaks:generic-api-key:a.env:3", Severity: "high", Title: "密钥泄漏", Detail: "路径 a.env"})
	if strings.Contains(res.Findings[0].Detail, "should-not-leak") {
		t.Fatal("威胁详情不应包含密钥原文")
	}

	lines := parseNucleiJSONL([]byte("not-json\n{\"template-id\":\"cve-test\",\"matched-at\":\"http://127.0.0.1/x\",\"info\":{\"name\":\"Demo\",\"severity\":\"high\"}}\n"))
	if len(lines) != 1 || lines[0].TemplateID != "cve-test" || lines[0].Info.Severity != "high" {
		t.Fatalf("Nuclei JSONL 解析异常：%+v", lines)
	}
	if nucleiSeverity("critical") != "high" || nucleiSeverity("medium") != "medium" || nucleiSeverity("info") != "low" {
		t.Fatal("Nuclei 严重度映射错误")
	}
	if sec360LevelToSeverity(70) != "high" || sec360LevelToSeverity(60) != "medium" || sec360LevelToSeverity(50) != "low" || sec360LevelToSeverity(30) != "" {
		t.Fatal("360 level 映射错误")
	}
}

func TestSecurity360Signature(t *testing.T) {
	body := []byte(`{"data":[{"md5":"0000071cda07e58af7cf61e8819aa53d"}]}`)
	sum := md5.Sum(body)
	raw := hex.EncodeToString(sum[:]) + "app-1" + "00012345" + "1700000000" + "secret-1"
	f := md5.Sum([]byte(raw))
	want := hex.EncodeToString(f[:])[16:]
	got := sec360SignBody(body, "app-1", "00012345", "1700000000", "secret-1")
	if got != want || len(got) != 16 {
		t.Fatalf("360 签名不匹配：got=%s want=%s", got, want)
	}
}

func TestSecurity360CloudScanWithSignedRequest(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "sample.bin")
	if err := os.WriteFile(file, []byte("tars-360-cloud-test"), 0o600); err != nil {
		t.Fatalf("写测试文件失败：%v", err)
	}
	raw, _ := os.ReadFile(file)
	ms := md5.Sum(raw)
	wantMD5 := hex.EncodeToString(ms[:])

	var gotKey, gotNonce, gotTS, gotSig string
	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-360-Key")
		gotNonce = r.Header.Get("X-360-Nonce")
		gotTS = r.Header.Get("X-360-Timestamp")
		gotSig = r.Header.Get("X-360-Signature")
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":"0","msg":"success","data":{"results":[{"md5":"` + wantMD5 + `","info":{"level":70,"malware":"Trojan.Test","type_desc":"木马"}}]}}`))
	}))
	defer server.Close()

	t.Setenv("TSG_SCAN_ROOTS", dir)
	t.Setenv("TARS_360_APPID", "app-test")
	t.Setenv("TARS_360_SECRET", "secret-test")
	t.Setenv("TARS_360_API_BASE", server.URL)

	res, status := runExternalSecurityScan(t.Context(), secExternalRequest{Scanner: "360", Path: file})
	if status != http.StatusOK || !res.OK {
		t.Fatalf("360 云查失败：status=%d err=%s", status, res.Error)
	}
	if gotKey != "app-test" || gotNonce == "" || gotTS == "" || len(gotSig) != 16 {
		t.Fatalf("360 请求头不完整：key=%q nonce=%q ts=%q sig=%q", gotKey, gotNonce, gotTS, gotSig)
	}
	if gotSig != sec360SignBody(gotBody, gotKey, gotNonce, gotTS, "secret-test") {
		t.Fatal("360 请求签名与请求体不一致")
	}
	if !strings.Contains(string(gotBody), wantMD5) {
		t.Fatalf("360 请求体缺少文件 MD5：%s", string(gotBody))
	}
	if len(res.Findings) != 1 || res.Findings[0].Severity != "high" || !strings.Contains(res.Findings[0].Title, "Trojan.Test") {
		t.Fatalf("360 云查未把 level=70 映射为高危威胁：%+v", res.Findings)
	}
	t.Cleanup(func() {
		sec360Mu.Lock()
		for _, f := range res.Findings {
			delete(threatDB, hashThreat("ext:360:"+f.ID))
		}
		sec360Mu.Unlock()
	})
}

func TestSecurity360CloudRequiresConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TSG_SCAN_ROOTS", dir)
	t.Setenv("TARS_360_APPID", "")
	t.Setenv("TARS_360_SECRET", "")
	res, status := runExternalSecurityScan(t.Context(), secExternalRequest{Scanner: "360", Path: dir})
	if status != http.StatusPreconditionFailed || res.OK || !strings.Contains(res.Error, "TARS_360_APPID") {
		t.Fatalf("未配置 360 Key 时应明确报错：status=%d err=%s", status, res.Error)
	}
}

func TestSecurityExternalPathAndTargetGuards(t *testing.T) {
	root := t.TempDir()
	other := t.TempDir()
	t.Setenv("TSG_SCAN_ROOTS", root)
	if _, err := secExtSecurePath(other); err == nil {
		t.Fatal("应拒绝扫描允许范围之外的目录")
	}
	if _, err := secExtTargetAllowed("https://example.com"); err == nil {
		t.Fatal("Nuclei 默认应只允许回环目标")
	}
	if got, err := secExtTargetAllowed("http://127.0.0.1:18889/health"); err != nil || got == "" {
		t.Fatalf("回环目标应被允许：%v", err)
	}
}

func TestSecurityExternalGitleaksAdapterUsesReport(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TSG_SCAN_ROOTS", root)
	oldLook, oldRun := secExtLookPath, secExtRunCommand
	defer func() { secExtLookPath, secExtRunCommand = oldLook, oldRun }()
	secExtLookPath = func(name string) (string, error) {
		if name == "gitleaks" {
			return "fake-gitleaks", nil
		}
		return "", os.ErrNotExist
	}
	secExtRunCommand = func(ctx context.Context, name string, args ...string) ([]byte, int, error) {
		report := ""
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "--report-path" {
				report = args[i+1]
			}
		}
		if report == "" || name != "fake-gitleaks" {
			t.Fatalf("Gitleaks 调用参数异常：name=%s args=%v", name, args)
		}
		_ = os.WriteFile(report, []byte(`[{"RuleID":"generic-api-key","Description":"Hardcoded key","File":"config.txt","StartLine":7,"Secret":"raw-secret"}]`), 0o600)
		return []byte(""), 0, nil
	}
	res, status := runExternalSecurityScan(t.Context(), secExternalRequest{Scanner: "gitleaks", Path: root})
	if status != http.StatusOK || !res.OK || len(res.Findings) != 1 || res.Findings[0].Line != 7 {
		t.Fatalf("Gitleaks 适配结果异常：status=%d %+v", status, res)
	}
	if strings.Contains(res.Findings[0].Detail, "raw-secret") {
		t.Fatal("Gitleaks 发现详情不得泄漏密钥原文")
	}
	t.Cleanup(func() {
		sec360Mu.Lock()
		for _, f := range res.Findings {
			delete(threatDB, hashThreat("ext:gitleaks:"+f.ID))
		}
		sec360Mu.Unlock()
	})
}

func TestSecurityExternalHandlers(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/admin/security/external/status", nil)
	handleSecurityExternalStatus(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status handler code=%d", rec.Code)
	}
	var payload struct {
		Scanners []secExternalScanner `json:"scanners"`
		Note     string               `json:"note"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil || len(payload.Scanners) < 8 || payload.Note == "" {
		t.Fatalf("status 响应异常：err=%v payload=%+v", err, payload)
	}
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/api/admin/security/external/scan", strings.NewReader(`{"scanner":"nope"}`))
	handleSecurityExternalScan(rec2, req2)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("未知扫描器应返回 400，实际 %d", rec2.Code)
	}
}
