package state

// local_store.go —— v5.8.1 状态存储抽象与本地文件适配器。
//
// 边界：只持久化"单键 JSON 文档"（安装索引、外部锚点等），不替代配置快照 Store。
// 默认实现是进程本地目录 + 临时文件 fsync + 原子重命名；未来要接远端/KV 存储时，
// 新模块依赖 JSONStore 接口，不需要改业务代码。

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const defaultStoreMaxBytes int64 = 8 << 20

// ErrStoreKey 非法键（绝对路径、.. 逃逸、空键）。
var ErrStoreKey = errors.New("invalid store key")

// ErrStoreTooLarge 文档序列化后超过 MaxBytes。
var ErrStoreTooLarge = errors.New("state document too large")

// JSONStore 是单键 JSON 文档的最小抽象。
// Load 在键不存在时返回 (false, nil)；dst 必须为非 nil 指针。
type JSONStore interface {
	Load(key string, dst interface{}) (bool, error)
	Save(key string, src interface{}) error
	Delete(key string) error
}

// LocalFileStore 把每个键映射到 Dir 下的一个 JSON 文件。
// 传 nil 接收器时所有操作报错，避免误以为写成功。
type LocalFileStore struct {
	Dir      string
	MaxBytes int64       // 0 使用默认 8MiB
	Mode     fs.FileMode // 0 使用 0600
}

func (s *LocalFileStore) maxBytes() int64 {
	if s != nil && s.MaxBytes > 0 {
		return s.MaxBytes
	}
	return defaultStoreMaxBytes
}

func (s *LocalFileStore) fileMode() fs.FileMode {
	if s != nil && s.Mode != 0 {
		return s.Mode
	}
	return 0o600
}

func (s *LocalFileStore) resolve(key string) (string, error) {
	if s == nil || strings.TrimSpace(s.Dir) == "" {
		return "", errors.New("state store directory is empty")
	}
	if key == "" || strings.ContainsRune(key, 0) || filepath.IsAbs(key) || strings.ContainsAny(key, `/\`) {
		return "", fmt.Errorf("%w: %q", ErrStoreKey, key)
	}
	clean := filepath.Clean(key)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %q", ErrStoreKey, key)
	}
	return filepath.Join(s.Dir, clean), nil
}

// Load 读取并解析文档；文件不存在返回 (false, nil)。
func (s *LocalFileStore) Load(key string, dst interface{}) (bool, error) {
	path, err := s.resolve(key)
	if err != nil {
		return false, err
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("open state %q: %w", key, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, s.maxBytes()+1))
	if err != nil {
		return false, fmt.Errorf("read state %q: %w", key, err)
	}
	if int64(len(data)) > s.maxBytes() {
		return false, fmt.Errorf("%w: %q exceeds %d bytes", ErrStoreTooLarge, key, s.maxBytes())
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return false, fmt.Errorf("decode state %q: %w", key, err)
	}
	return true, nil
}

// Save 原子替换文档：同目录临时文件（0600）→ fsync → rename；失败清理临时文件。
func (s *LocalFileStore) Save(key string, src interface{}) error {
	path, err := s.resolve(key)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(src, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state %q: %w", key, err)
	}
	data = append(data, '\n')
	if int64(len(data)) > s.maxBytes() {
		return fmt.Errorf("%w: %q exceeds %d bytes", ErrStoreTooLarge, key, s.maxBytes())
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	tmp, err := os.CreateTemp(s.Dir, "."+key+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(s.fileMode()); err != nil {
		cleanup()
		return fmt.Errorf("chmod state temp: %w", err)
	}
	if _, err := io.Copy(tmp, bytes.NewReader(data)); err != nil {
		cleanup()
		return fmt.Errorf("write state %q: %w", key, err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync state %q: %w", key, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close state %q: %w", key, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("replace state %q: %w", key, err)
	}
	return nil
}

// Delete 删除文档；不存在视为成功，便于幂等清理。
func (s *LocalFileStore) Delete(key string) error {
	path, err := s.resolve(key)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("delete state %q: %w", key, err)
	}
	return nil
}
