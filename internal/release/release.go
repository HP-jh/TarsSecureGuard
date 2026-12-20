package release

// release.go —— v5.8.2 发布信任链：确定性清单、SHA256SUMS、CycloneDX SBOM 与校验器。
//
// 只依赖标准库、不联网、不读环境秘密；同一目录/参数生成逐字节一致的清单，
// 方便与签名链（SHA256SUMS 的 Ed25519 + ML-DSA 分离签名）配合复核。

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	ManifestSchema   = "tsg.release.manifest/v1"
	SBOMSchema       = "CycloneDX/1.5"
	ChecksumFileName = "SHA256SUMS.txt"
)

// Artifact 是一个发布文件的大小与 SHA-256。
type Artifact struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest 是发布物清单（release-manifest.json）。
type Manifest struct {
	Schema         string     `json:"schema"`
	Version        string     `json:"version"`
	Commit         string     `json:"commit"`
	GoVersion      string     `json:"goVersion"`
	GOOS           string     `json:"goos"`
	GOARCH         string     `json:"goarch"`
	BuildFlags     []string   `json:"buildFlags"`
	CGOEnabled     bool       `json:"cgoEnabled"`
	Artifacts      []Artifact `json:"artifacts"`
	ChecksumsFile  string     `json:"checksumsFile"`
	SBOMFile       string     `json:"sbomFile"`
	SmokeChecklist []string   `json:"smokeChecklist"`
}

// Options 生成清单时需要显式给出的构建上下文。
type Options struct {
	Version    string
	Commit     string
	GOOS       string
	GOARCH     string
	BuildFlags []string
	Exclude    []string
}

// SmokeChecklist 返回跨平台 smoke 验收项（发布说明与清单共用）。
func SmokeChecklist() []string {
	return []string{
		"启动二进制后访问 /health，确认 version 与清单一致",
		"首次启动生成 gateway-key.txt（0600），默认公开密钥通道关闭",
		"GET /api/client/bootstrap（回环同源）返回 api_key 与版本",
		"GET /api/admin/security/status 返回 semanticGuard 模式说明",
		"POST /api/admin/config 切换 semanticGuard.degrade 后安全总览回显变化",
		"SHA256SUMS.txt 与每个产物 sha256sum 一致，且 .sig/.sig.pq 通过 tsg-sign verify",
		"release-manifest.json、SBOM.cdx.json 随 Release 资产一同发布",
	}
}

func normalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "dev"
	}
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	return v
}

func shouldInclude(name string, exclude []string) bool {
	if !strings.HasPrefix(name, "tsg-") {
		return false
	}
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".txt") || strings.HasSuffix(lower, ".sig") || strings.HasSuffix(lower, ".pq") {
		return false
	}
	for _, e := range exclude {
		if name == e {
			return false
		}
	}
	return true
}

func hashFile(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// BuildArtifacts 计算目录下所有 tsg-* 发布产物的摘要，按文件名排序。
func BuildArtifacts(dir string, exclude []string) ([]Artifact, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	arts := make([]Artifact, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !shouldInclude(e.Name(), exclude) {
			continue
		}
		size, sum, err := hashFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("hash %s: %w", e.Name(), err)
		}
		arts = append(arts, Artifact{Name: e.Name(), Size: size, SHA256: sum})
	}
	sort.Slice(arts, func(i, j int) bool { return arts[i].Name < arts[j].Name })
	return arts, nil
}

func encodeJSON(v interface{}) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Generate 在 dir 内写出 SHA256SUMS.txt、SHA256SUMS-<version>.txt、SBOM.cdx.json、
// release-manifest.json，并返回清单。重复执行结果确定。
func Generate(dir string, opts Options) (*Manifest, error) {
	if opts.GOOS == "" {
		opts.GOOS = runtime.GOOS
	}
	if opts.GOARCH == "" {
		opts.GOARCH = runtime.GOARCH
	}
	if len(opts.BuildFlags) == 0 {
		opts.BuildFlags = []string{"-trimpath", "-buildvcs=false", "-ldflags=-s -w"}
	}
	ver := normalizeVersion(opts.Version)
	arts, err := BuildArtifacts(dir, opts.Exclude)
	if err != nil {
		return nil, err
	}
	if len(arts) == 0 {
		return nil, errors.New("no tsg-* release artifacts found")
	}
	checksumsName := "SHA256SUMS-" + ver + ".txt"
	var sb strings.Builder
	for _, a := range arts {
		fmt.Fprintf(&sb, "%s  %s\n", a.SHA256, a.Name)
	}
	if err := os.WriteFile(filepath.Join(dir, checksumsName), []byte(sb.String()), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, ChecksumFileName), []byte(sb.String()), 0o644); err != nil {
		return nil, err
	}
	// CycloneDX 1.5 最小清单：本项目零第三方依赖，components 显式为空数组。
	sbom := map[string]interface{}{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"version":     1,
		"metadata": map[string]interface{}{
			"timestamp": "", // 固定为空，保持可复现；发布时间由 Release 页给出
			"tools":     []map[string]string{{"vendor": "HP-jh", "name": "tsg-release", "version": strings.TrimPrefix(ver, "v")}},
			"component": map[string]string{
				"type": "application", "name": "TarsSecureGuard", "version": ver,
				"bom-ref": "pkg:generic/tarssecureguard@" + strings.TrimPrefix(ver, "v"),
			},
		},
		"components": []interface{}{},
		"dependencies": []map[string]interface{}{
			{"ref": "pkg:generic/tarssecureguard@" + strings.TrimPrefix(ver, "v"), "dependsOn": []string{}},
		},
	}
	sbomName := "SBOM.cdx.json"
	sbomBytes, err := encodeJSON(sbom)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, sbomName), sbomBytes, 0o644); err != nil {
		return nil, err
	}
	m := &Manifest{
		Schema: ManifestSchema, Version: ver, Commit: strings.TrimSpace(opts.Commit),
		GoVersion: runtime.Version(), GOOS: opts.GOOS, GOARCH: opts.GOARCH,
		BuildFlags: append([]string{}, opts.BuildFlags...), CGOEnabled: false,
		Artifacts: arts, ChecksumsFile: checksumsName, SBOMFile: sbomName,
		SmokeChecklist: SmokeChecklist(),
	}
	mb, err := encodeJSON(m)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "release-manifest.json"), mb, 0o644); err != nil {
		return nil, err
	}
	return m, nil
}

// VerifyResult 是清单核验结果摘要。
type VerifyResult struct {
	Checked  int       `json:"checked"`
	OK       bool      `json:"ok"`
	Errors   []string  `json:"errors,omitempty"`
	Manifest *Manifest `json:"manifest,omitempty"`
}

// Verify 读取 release-manifest.json，逐项核对大小与 SHA-256，并核对 SHA256SUMS 内容。
func Verify(dir string) VerifyResult {
	res := VerifyResult{OK: true}
	fail := func(msg string) { res.OK = false; res.Errors = append(res.Errors, msg) }
	mb, err := os.ReadFile(filepath.Join(dir, "release-manifest.json"))
	if err != nil {
		fail("read manifest: " + err.Error())
		return res
	}
	var m Manifest
	if err := json.Unmarshal(mb, &m); err != nil {
		fail("decode manifest: " + err.Error())
		return res
	}
	res.Manifest = &m
	if m.Schema != ManifestSchema {
		fail("unexpected schema: " + m.Schema)
	}
	if len(m.Artifacts) == 0 {
		fail("manifest has no artifacts")
	}
	for _, a := range m.Artifacts {
		size, sum, err := hashFile(filepath.Join(dir, a.Name))
		if err != nil {
			fail("artifact " + a.Name + ": " + err.Error())
			continue
		}
		if size != a.Size {
			fail(fmt.Sprintf("artifact %s size=%d want %d", a.Name, size, a.Size))
		}
		if sum != a.SHA256 {
			fail(fmt.Sprintf("artifact %s sha256=%s want %s", a.Name, sum, a.SHA256))
		}
		res.Checked++
	}
	for _, name := range []string{ChecksumFileName, m.ChecksumsFile} {
		if name == "" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			fail("checksums " + name + ": " + err.Error())
			continue
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) != len(m.Artifacts) {
			fail(fmt.Sprintf("checksums %s lines=%d want %d", name, len(lines), len(m.Artifacts)))
			continue
		}
		for i, a := range m.Artifacts {
			if strings.TrimSpace(lines[i]) != a.SHA256+"  "+a.Name {
				fail(fmt.Sprintf("checksums %s line %d mismatch", name, i+1))
			}
		}
	}
	if raw, err := os.ReadFile(filepath.Join(dir, m.SBOMFile)); err != nil {
		fail("sbom: " + err.Error())
	} else if !strings.Contains(string(raw), `"bomFormat": "CycloneDX"`) {
		fail("sbom is not CycloneDX JSON")
	}
	return res
}

// FixedTimestamp 仅用于测试中检查时间字段不参与清单生成。
var _ = time.RFC3339
