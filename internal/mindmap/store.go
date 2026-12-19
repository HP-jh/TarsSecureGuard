package mindmap

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func nowUTC() time.Time { return time.Now().UTC() }

// 存储层错误（调用方用 errors.Is 映射 HTTP 状态码）。
var (
	ErrNotFound = errors.New("mindmap: 未找到")
	ErrInvalid  = errors.New("mindmap: 文档校验未通过")
	ErrTooLarge = errors.New("mindmap: 文件超过大小上限")
)

// Store 是文件型存储：<dir>/<id>.mindmap.json 与 <dir>/<id>.runtime.json。
type Store struct {
	Dir string
}

// NewStore 构造文件存储（不自动建目录，写入时创建 0700）。
func NewStore(dir string) *Store { return &Store{Dir: dir} }

func (s *Store) docPath(id string) string     { return filepath.Join(s.Dir, id+".mindmap.json") }
func (s *Store) runtimePath(id string) string { return filepath.Join(s.Dir, id+".runtime.json") }

// List 返回全部导图摘要，按更新时间倒序。
func (s *Store) List() ([]Summary, error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []Summary{}, nil
		}
		return nil, fmt.Errorf("mindmap: 读取目录失败: %w", err)
	}
	out := make([]Summary, 0, len(entries))
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".mindmap.json") {
			continue
		}
		id := strings.TrimSuffix(name, ".mindmap.json")
		if !IsSafeID(id) {
			continue
		}
		doc, err := s.Load(id)
		if err != nil {
			continue
		}
		sum := Summary{
			ID: doc.ID, Name: doc.Name, Positioning: doc.Positioning, Version: doc.Version,
			NodeCount: len(doc.Nodes), UpdatedAt: doc.UpdatedAt,
		}
		if rt, err := s.LoadRuntime(id); err == nil && rt != nil {
			sum.Runtime = rt.Status
		}
		out = append(out, sum)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	return out, nil
}

// Load 读取并校验文档。
func (s *Store) Load(id string) (*Document, error) {
	if !IsSafeID(id) {
		return nil, fmt.Errorf("%w: 非法导图 ID", ErrInvalid)
	}
	data, err := os.ReadFile(s.docPath(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		return nil, fmt.Errorf("mindmap: 读取失败: %w", err)
	}
	if len(data) > MaxDocBytes {
		return nil, fmt.Errorf("%w: %d 字节", ErrTooLarge, len(data))
	}
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: JSON 解析失败: %v", ErrInvalid, err)
	}
	if doc.ID != id {
		return nil, fmt.Errorf("%w: 文件内 ID 与路径不一致", ErrInvalid)
	}
	if v := Validate(&doc); !v.OK {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, strings.Join(v.Errors, "；"))
	}
	return &doc, nil
}

// Save 规范化、校验并原子保存文档。
func (s *Store) Save(doc *Document) error {
	if doc == nil {
		return fmt.Errorf("%w: 空文档", ErrInvalid)
	}
	doc.Normalize()
	if v := Validate(doc); !v.OK {
		return fmt.Errorf("%w: %s", ErrInvalid, strings.Join(v.Errors, "；"))
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("mindmap: 创建目录失败: %w", err)
	}
	doc.Version++
	doc.UpdatedAt = nowUTC()
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("mindmap: 编码失败: %w", err)
	}
	if len(data) > MaxDocBytes {
		return fmt.Errorf("%w: %d 字节", ErrTooLarge, len(data))
	}
	return writeAtomic(s.docPath(doc.ID), data)
}

// Delete 删除文档与运行态（不存在时按成功处理）。
func (s *Store) Delete(id string) error {
	if !IsSafeID(id) {
		return fmt.Errorf("%w: 非法导图 ID", ErrInvalid)
	}
	for _, p := range []string{s.docPath(id), s.runtimePath(id)} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("mindmap: 删除失败: %w", err)
		}
	}
	return nil
}

// LoadRuntime 读取运行态；不存在返回 nil, nil。
func (s *Store) LoadRuntime(id string) (*RunState, error) {
	if !IsSafeID(id) {
		return nil, fmt.Errorf("%w: 非法导图 ID", ErrInvalid)
	}
	data, err := os.ReadFile(s.runtimePath(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("mindmap: 读取运行态失败: %w", err)
	}
	var rt RunState
	if err := json.Unmarshal(data, &rt); err != nil {
		return nil, fmt.Errorf("%w: 运行态解析失败: %v", ErrInvalid, err)
	}
	return &rt, nil
}

// SaveRuntime 原子保存运行态并裁剪事件数量。
func (s *Store) SaveRuntime(id string, rt *RunState) error {
	if !IsSafeID(id) || rt == nil {
		return fmt.Errorf("%w: 非法运行态", ErrInvalid)
	}
	if len(rt.Events) > MaxEvents {
		rt.Events = rt.Events[len(rt.Events)-MaxEvents:]
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("mindmap: 创建目录失败: %w", err)
	}
	data, err := json.MarshalIndent(rt, "", "  ")
	if err != nil {
		return fmt.Errorf("mindmap: 运行态编码失败: %w", err)
	}
	return writeAtomic(s.runtimePath(id), data)
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("mindmap: 写临时文件失败: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("mindmap: 原子替换失败: %w", err)
	}
	return nil
}
