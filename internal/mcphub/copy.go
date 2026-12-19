package mcphub

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	MaxInstallFiles = 2500
	MaxInstallBytes = 24 << 20
)

// CopyStats 落地复制统计。
type CopyStats struct {
	Files     int      `json:"files"`
	Bytes     int64    `json:"bytes"`
	Digest    string   `json:"digest"`
	Skipped   []string `json:"skipped,omitempty"`
	Truncated bool     `json:"truncated,omitempty"`
}

// CopyTree 把刚扫描/克隆的仓库复制到固定目录。只复制普通文件，不跟随符号链接；
// 跳过 .git/依赖/构建产物，拒绝路径逃逸并限制体积与文件数。
func CopyTree(src, dst string) (CopyStats, error) {
	srcAbs, err := filepath.Abs(src)
	if err != nil {
		return CopyStats{}, fmt.Errorf("解析源目录失败: %w", err)
	}
	dstAbs, err := filepath.Abs(dst)
	if err != nil {
		return CopyStats{}, fmt.Errorf("解析目标目录失败: %w", err)
	}
	if _, err := os.Stat(srcAbs); err != nil {
		return CopyStats{}, fmt.Errorf("源仓库不可读: %w", err)
	}
	if _, err := os.Lstat(dstAbs); err == nil {
		return CopyStats{}, errors.New("目标目录已存在，拒绝覆盖: " + dstAbs)
	}
	if err := os.MkdirAll(dstAbs, 0o755); err != nil {
		return CopyStats{}, fmt.Errorf("创建目标目录失败: %w", err)
	}
	stats := CopyStats{}
	h := sha256.New()
	srcPrefix := srcAbs + string(os.PathSeparator)
	err = filepath.WalkDir(srcAbs, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if path == srcAbs {
			return nil
		}
		rel, rerr := filepath.Rel(srcAbs, path)
		if rerr != nil {
			return nil
		}
		if !strings.HasPrefix(path, srcPrefix) {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if len(stats.Skipped) < 20 {
				stats.Skipped = append(stats.Skipped, filepath.ToSlash(rel)+"（符号链接已跳过）")
			}
			return nil
		}
		if d.IsDir() {
			name := strings.ToLower(d.Name())
			if skipDirs[name] {
				return filepath.SkipDir
			}
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil || !info.Mode().IsRegular() {
			return nil
		}
		if info.Size() > MaxInstallBytes || stats.Bytes+info.Size() > MaxInstallBytes {
			stats.Truncated = true
			return errors.New(fmt.Sprintf("仓库超过落地大小上限 %d 字节", MaxInstallBytes))
		}
		if stats.Files >= MaxInstallFiles {
			stats.Truncated = true
			return errors.New(fmt.Sprintf("仓库超过落地文件数上限 %d", MaxInstallFiles))
		}
		target := filepath.Join(dstAbs, rel)
		if !strings.HasPrefix(target, dstAbs+string(os.PathSeparator)) {
			return errors.New("拒绝路径逃逸: " + rel)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return fmt.Errorf("创建子目录失败: %w", err)
		}
		mode := os.FileMode(0o644)
		if info.Mode()&0o111 != 0 {
			mode = 0o755
		}
		in, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("读取 %s 失败: %w", rel, err)
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			in.Close()
			return fmt.Errorf("写入 %s 失败: %w", rel, err)
		}
		n, cerr := io.Copy(out, io.LimitReader(in, MaxInstallBytes+1))
		_ = in.Close()
		if err := out.Close(); err != nil && cerr == nil {
			cerr = err
		}
		if cerr != nil || n > MaxInstallBytes {
			_ = os.Remove(target)
			return fmt.Errorf("复制 %s 失败: %w", rel, cerr)
		}
		stats.Files++
		stats.Bytes += n
		fmt.Fprintf(h, "%s\x00%d\x00", filepath.ToSlash(rel), n)
		_, _ = io.WriteString(h, "")
		f, ferr := os.Open(target)
		if ferr == nil {
			_, _ = io.Copy(h, f)
			_ = f.Close()
		}
		return nil
	})
	if err != nil {
		_ = os.RemoveAll(dstAbs)
		return CopyStats{}, err
	}
	if stats.Files == 0 {
		_ = os.RemoveAll(dstAbs)
		return CopyStats{}, errors.New("源仓库没有可落地的普通文件")
	}
	stats.Digest = hex.EncodeToString(h.Sum(nil))
	return stats, nil
}
