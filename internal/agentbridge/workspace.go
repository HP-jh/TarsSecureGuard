package agentbridge

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

func skipWorkspaceDir(name string) bool {
	switch name {
	case ".git", "node_modules", ".venv", "venv", "dist", "build", "target", ".next", ".idea", ".cache":
		return true
	}
	return false
}

// copyWorkspace 把宿主工作区复制到临时沙箱（拒绝符号链接/设备文件，限量防爆盘）。
func copyWorkspace(src, dst string) (map[string]string, error) {
	st, err := os.Stat(src)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, errors.New("workdir 不是目录")
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return nil, err
	}
	files := 0
	var total int64
	snap := map[string]string{}
	err = filepath.WalkDir(src, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == src {
			return nil
		}
		rel, rerr := filepath.Rel(src, path)
		if rerr != nil {
			return rerr
		}
		if d.IsDir() {
			if skipWorkspaceDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		files++
		total += info.Size()
		if files > workspaceMaxFiles || total > workspaceMaxBytes {
			return fmt.Errorf("%w（%d 文件 / %d MB），请清理依赖目录或缩小范围",
				ErrWorkspaceTooLarge, workspaceMaxFiles, workspaceMaxBytes>>20)
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		target := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if info.Mode()&0o111 != 0 {
			mode = 0o755
		}
		if err := os.WriteFile(target, data, mode); err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		snap[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		return nil, err
	}
	return snap, nil
}

func snapshotWorkspace(dir string) (map[string]string, error) {
	snap := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		snap[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		return nil
	})
	return snap, err
}

func diffSnapshots(before, after map[string]string) []string {
	var changed []string
	for name, sum := range after {
		if before[name] != sum {
			changed = append(changed, name)
		}
	}
	for name := range before {
		if _, ok := after[name]; !ok {
			changed = append(changed, name)
		}
	}
	sort.Strings(changed)
	if len(changed) > 200 {
		changed = changed[:200]
	}
	return changed
}
