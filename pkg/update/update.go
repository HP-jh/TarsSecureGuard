// update.go: core auto-update logic with unified install path.
// v4.15.1: install/data isolation + channel support.
package update

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/pkg/data"
	"github.com/HP-jh/TarsSecureGuard/pkg/install"
)

// Updater handles version checking, downloading, and applying updates.
type Updater struct {
	CurrentVersion string
	Owner          string
	Repo           string
	GitHub         *GitHubClient
	HTTPClient     *http.Client
	ConfigDir      string // legacy ~/.tars
	InstallMgr     *install.Manager
	DataMgr        *data.Manager
	Channel        Channel
	// Sig 发布物签名策略（Ed25519 公钥 + 是否必须签名）
	Sig SigPolicy
}

// NewUpdater creates an updater. If installRoot/dataRoot are empty, defaults are used.
func NewUpdater(currentVersion, owner, repo, installRoot, dataRoot string) *Updater {
	u := &Updater{
		CurrentVersion: currentVersion,
		Owner:          owner,
		Repo:           repo,
		GitHub:         NewGitHubClient(owner, repo),
		HTTPClient:     &http.Client{Timeout: 120 * time.Second},
		ConfigDir:      defaultConfigDir(),
		InstallMgr:     install.New(installRoot),
		DataMgr:        data.New(dataRoot),
		Channel:        ChannelStable,
	}
	// Load channel from data config
	if cc, err := LoadChannelConfig(u.DataMgr.Sub("config")); err == nil && cc.Channel != "" {
		u.Channel = ParseChannel(cc.Channel)
	}
	return u
}

// CheckResult holds the result of a version check.
type CheckResult struct {
	HasUpdate   bool   `json:"hasUpdate"`
	Latest      string `json:"latest"`
	Current     string `json:"current"`
	DownloadURL string `json:"downloadURL"`
	SumsURL     string `json:"sumsURL"`
	SigURL      string `json:"sigURL"`
	PQSigURL    string `json:"pqSigURL"`
	AssetName   string `json:"assetName"`
	ReleaseURL  string `json:"releaseURL"`
	Channel     string `json:"channel"`
	Error       string `json:"error"`
}

// Check queries GitHub for a newer version respecting the channel.
func (u *Updater) Check() CheckResult {
	cur, err := ParseVersion(u.CurrentVersion)
	if err != nil {
		return CheckResult{Error: "parse current: " + err.Error()}
	}
	rel, err := u.GitHub.Latest()
	if err != nil {
		return CheckResult{Error: "fetch latest: " + err.Error()}
	}
	latest, err := ParseVersion(rel.TagName)
	if err != nil {
		return CheckResult{Error: "parse latest: " + err.Error()}
	}
	// Channel filtering
	if u.Channel == ChannelStable && !IsStableRelease(u.CurrentVersion, rel.TagName) {
		return CheckResult{Latest: rel.TagName, Current: u.CurrentVersion, Channel: string(u.Channel), Error: "latest is not a stable release"}
	}
	binary, sums := FindAsset(rel, runtime.GOOS, runtime.GOARCH)
	res := CheckResult{Latest: rel.TagName, Current: u.CurrentVersion, ReleaseURL: rel.HTMLURL, Channel: string(u.Channel)}
	if binary != nil {
		res.DownloadURL = binary.BrowserDownloadURL
		res.AssetName = binary.Name
	}
	if sums != nil {
		res.SumsURL = sums.BrowserDownloadURL
	}
	if sig := FindSigAsset(rel); sig != nil {
		res.SigURL = sig.BrowserDownloadURL
	}
	if pq := FindPQSigAsset(rel); pq != nil {
		res.PQSigURL = pq.BrowserDownloadURL
	}
	if latest.GreaterThan(cur) {
		res.HasUpdate = true
	}
	return res
}

// CheckChannel queries GitHub and returns releases matching the channel.
func (u *Updater) CheckChannel() CheckResult {
	// Reuse Check for single latest; for channel-aware multi-release use ListReleases
	return u.Check()
}

// StableTable maps repo names to their last known stable version.
type StableTable struct {
	TarsSecureGuard     string `json:"TarsSecureGuard"`
	TarsEnterprise      string `json:"TarsEnterprise"`
	TarsWingGuard       string `json:"TarsWingGuard"`
	TarsOpenClawSandbox string `json:"TarsOpenClawSandbox"`
	TarsVoiceCorrection string `json:"TarsVoiceCorrection"`
	TarsUITarsBridge    string `json:"TarsUITarsBridge"`
	LastSync            string `json:"_last_sync"`
}

// LoadStableTable reads ~/.tars/stable_versions.json.
func (u *Updater) LoadStableTable() (StableTable, error) {
	var t StableTable
	path := filepath.Join(u.ConfigDir, "stable_versions.json")
	b, err := os.ReadFile(path)
	if err != nil {
		return t, err
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return t, err
	}
	return t, nil
}

// SaveStableTable writes ~/.tars/stable_versions.json.
func (u *Updater) SaveStableTable(t StableTable) error {
	if err := os.MkdirAll(u.ConfigDir, 0755); err != nil {
		return err
	}
	t.LastSync = time.Now().Format(time.RFC3339)
	b, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(u.ConfigDir, "stable_versions.json"), b, 0644)
}

// Apply downloads, verifies, and installs the new version into the unified path.
// It does NOT modify any existing version directory.
func (u *Updater) Apply(check CheckResult) error {
	if !check.HasUpdate || check.DownloadURL == "" {
		return fmt.Errorf("no update available")
	}
	ver := strings.TrimPrefix(check.Latest, "v")
	verDir := u.InstallMgr.VersionDir(ver)
	if err := os.MkdirAll(verDir, 0755); err != nil {
		return fmt.Errorf("mkdir version dir: %w", err)
	}

	// Determine binary name
	binName := "TarsSecureGuard"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	tmpBin := filepath.Join(verDir, "."+binName+".tmp")

	// Download
	if err := u.downloadFile(check.DownloadURL, tmpBin); err != nil {
		return fmt.Errorf("download binary: %w", err)
	}
	defer os.Remove(tmpBin)

	// Verify：先验清单摘要，再验清单签名（签住清单即锁住整批产物）
	if check.SumsURL != "" {
		if err := u.verifySHA256Named(tmpBin, check.SumsURL, check.Latest, check.AssetName); err != nil {
			return fmt.Errorf("sha256 verify: %w", err)
		}
	} else if u.Sig.RequireSignature {
		return fmt.Errorf("更新清单缺失，按策略拒装")
	}
	if err := u.verifySumsSignature(check); err != nil {
		return fmt.Errorf("signature verify: %w", err)
	}

	// Move into place
	finalBin := filepath.Join(verDir, binName)
	if err := os.Rename(tmpBin, finalBin); err != nil {
		return fmt.Errorf("stage binary: %w", err)
	}
	_ = os.Chmod(finalBin, 0755)

	// Backup current config before switching
	_ = u.DataMgr.BackupConfig()
	_ = u.DataMgr.PruneBackups(7)

	// Switch current pointer
	if err := u.InstallMgr.SetCurrent(ver); err != nil {
		return fmt.Errorf("set current: %w", err)
	}

	// Record history
	ch := string(u.Channel)
	_ = u.DataMgr.AppendInstallHistory(data.InstallHistory{
		Version:   check.Latest,
		Timestamp: time.Now(),
		Action:    "install",
		Channel:   ch,
	})

	// Log
	u.logUpdate(check.Latest, "success", "")

	// Save stable version
	t, _ := u.LoadStableTable()
	t.TarsSecureGuard = check.Latest
	_ = u.SaveStableTable(t)

	return nil
}

// Rollback restores the previous version from install history.
func (u *Updater) Rollback() error {
	hist, err := u.DataMgr.ReadInstallHistory()
	if err != nil || len(hist) < 2 {
		// Fallback to backup binary
		self, err := os.Executable()
		if err != nil {
			return err
		}
		backup := self + ".backup"
		if _, err := os.Stat(backup); err != nil {
			return fmt.Errorf("no backup found")
		}
		return os.Rename(backup, self)
	}
	// Roll back to the version before last
	prev := hist[len(hist)-2].Version
	prev = strings.TrimPrefix(prev, "v")
	if err := u.InstallMgr.SetCurrent(prev); err != nil {
		return fmt.Errorf("rollback to %s: %w", prev, err)
	}
	_ = u.DataMgr.AppendInstallHistory(data.InstallHistory{
		Version:   prev,
		Timestamp: time.Now(),
		Action:    "rollback",
		Channel:   string(u.Channel),
	})
	return nil
}

// FallbackStableVersion returns the locally cached stable version when API fails.
func (u *Updater) FallbackStableVersion() string {
	t, err := u.LoadStableTable()
	if err != nil {
		return ""
	}
	return t.TarsSecureGuard
}

// maxDownloadBytes 单个更新资产上限。发布物最大的是桌面安装包，512MB 足够；
// 不设上限时，坏镜像/恶意服务端可以让更新器把磁盘写满，且 sha256 校验发生在写完之后。
const maxDownloadBytes = 512 << 20

// errAssetTooLarge 供调用方 errors.Is 判断"是体积问题，不是网络/校验问题"。
var errAssetTooLarge = errors.New("更新资产超过体积上限")

func (u *Updater) downloadFile(url, dst string) error {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return err
	}
	resp, err := u.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("http %d", resp.StatusCode)
	}
	if resp.ContentLength > maxDownloadBytes {
		return fmt.Errorf("%w：%d 字节，上限 %d", errAssetTooLarge, resp.ContentLength, maxDownloadBytes)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxDownloadBytes+1))
	if err != nil {
		f.Close()
		os.Remove(dst)
		return err
	}
	if n > maxDownloadBytes {
		f.Close()
		os.Remove(dst)
		return fmt.Errorf("%w：超过 %d 字节", errAssetTooLarge, maxDownloadBytes)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(dst)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(dst)
		return err
	}
	return nil
}

// verifySHA256Named 按"发布侧资产名"查摘要。
// 本地临时文件名是 .TarsSecureGuard.exe.tmp 这类，和 sum 清单里的
// tsg-<tag>-<os>-<arch> 完全对不上——旧实现按 filepath.Base 查，等于永远查不到，
// 更新会在校验环节静默失败。这里改成：优先用资产名，其次用 tag 推导，最后才回退文件名。
func (u *Updater) verifySHA256Named(binPath, sumsURL, tag, assetName string) error {
	tmpSums := filepath.Join(u.ConfigDir, "sums.tmp")
	if err := u.downloadFile(sumsURL, tmpSums); err != nil {
		return err
	}
	defer os.Remove(tmpSums)
	f, err := os.Open(binPath)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	localHash := hex.EncodeToString(h.Sum(nil))
	var expected string
	sf, err := os.Open(tmpSums)
	if err != nil {
		return err
	}
	defer sf.Close()
	candidates := map[string]bool{}
	if assetName != "" {
		candidates[assetName] = true
	}
	if tag != "" {
		ver := strings.TrimPrefix(tag, "v")
		n := fmt.Sprintf("tsg-v%s-%s-%s", ver, runtime.GOOS, runtime.GOARCH)
		if runtime.GOOS == "windows" {
			n += ".exe"
		}
		candidates[n] = true
	}
	candidates[filepath.Base(binPath)] = true
	scanner := bufio.NewScanner(sf)
	for scanner.Scan() {
		parts := strings.Fields(scanner.Text())
		if len(parts) == 2 && candidates[parts[1]] {
			expected = parts[0]
			break
		}
	}
	if expected == "" {
		return fmt.Errorf("hash not found in sums（已查: %v）", keysOf(candidates))
	}
	if !strings.EqualFold(localHash, expected) {
		return fmt.Errorf("hash mismatch: got %s want %s", localHash, expected)
	}
	return nil
}

// verifySumsSignature 下载签名字符串并校验清单。返回 nil 表示可信（含"策略允许的未签名"）。
func (u *Updater) verifySumsSignature(check CheckResult) error {
	if check.SigURL == "" {
		if u.Sig.RequireSignature || u.Sig.RequirePQ {
			u.logUpdate(check.Latest, "signature-missing", "要求签名但 release 无 .sig 资产")
			return fmt.Errorf("要求签名但 release 没有 %s 资产", SigAssetName(check.Latest))
		}
		u.logUpdate(check.Latest, "signature-skip", "无 .sig 资产（策略允许）")
		return nil
	}
	tmpSig := filepath.Join(u.ConfigDir, "sums.sig.tmp")
	if err := u.downloadFile(check.SigURL, tmpSig); err != nil {
		return err
	}
	defer os.Remove(tmpSig)
	sigB64b, err := os.ReadFile(tmpSig)
	if err != nil {
		return err
	}
	sigB64 := strings.TrimSpace(string(sigB64b))

	// 后量子附加签名是可选资产：旧客户端不认识它，新客户端按策略决定是否必须。
	pqB64 := ""
	if check.PQSigURL != "" {
		tmpPQ := filepath.Join(u.ConfigDir, "sums.sig.pq.tmp")
		if err := u.downloadFile(check.PQSigURL, tmpPQ); err != nil {
			return err
		}
		defer os.Remove(tmpPQ)
		pqb, rerr := os.ReadFile(tmpPQ)
		if rerr != nil {
			return rerr
		}
		pqB64 = strings.TrimSpace(string(pqb))
	} else if u.Sig.RequirePQ {
		u.logUpdate(check.Latest, "signature-pq-missing", "要求后量子签名但 release 无 .sig.pq 资产")
		return fmt.Errorf("要求后量子签名但 release 没有 %s 资产", PQSigAssetName(check.Latest))
	}

	// 清单文件也要落一份用于验签（verifySHA256 内部已下载后删掉了，这里重下一次）
	tmpSums := filepath.Join(u.ConfigDir, "sums.verify.tmp")
	if err := u.downloadFile(check.SumsURL, tmpSums); err != nil {
		return err
	}
	defer os.Remove(tmpSums)
	verified, err := VerifyDetachedSumsDual(tmpSums, sigB64, pqB64, u.Sig)
	if err != nil {
		u.logUpdate(check.Latest, "signature-fail", err.Error())
		return err
	}
	if !verified {
		u.logUpdate(check.Latest, "signature-missing", "未配置信任锚或未签名（策略允许）")
		return nil
	}
	if pqB64 != "" {
		u.logUpdate(check.Latest, "signature-pq-ok", "清单 Ed25519 + ML-DSA 双签校验通过")
	} else {
		u.logUpdate(check.Latest, "signature-ok", "清单签名校验通过（未带后量子附加签名）")
	}
	return nil
}

func keysOf(m map[string]bool) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	return ks
}

func (u *Updater) logUpdate(newVer, status, detail string) {
	path := u.DataMgr.LogPath("update.log")
	_ = os.MkdirAll(filepath.Dir(path), 0755)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "[%s] version=%s status=%s detail=%s\n", time.Now().Format(time.RFC3339), newVer, status, detail)
}

func defaultConfigDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".tars")
}

// WriteDefaultStableTable creates the initial stable_versions.json.
func WriteDefaultStableTable(dir string) error {
	t := StableTable{
		TarsSecureGuard:     "v4.15.0",
		TarsEnterprise:      "v0.2.0",
		TarsWingGuard:       "v0.1.0",
		TarsOpenClawSandbox: "v0.1.0",
		TarsVoiceCorrection: "v0.1.0",
		TarsUITarsBridge:    "v0.1.0",
		LastSync:            time.Now().Format(time.RFC3339),
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(t, "", "  ")
	return os.WriteFile(filepath.Join(dir, "stable_versions.json"), b, 0644)
}
