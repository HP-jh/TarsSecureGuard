package auditanchor

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// Journal 是只追加的 JSONL 检查点日志（本地外部锚定留档/导出）。
type Journal struct {
	Path string
}

// Append 原子追加一条检查点（O_APPEND + fsync；权限 0600）。
func (j *Journal) Append(cp Checkpoint) error {
	if j == nil || j.Path == "" {
		return errors.New("journal path is empty")
	}
	b, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(j.Path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(j.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_ = f.Chmod(0o600)
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Latest 返回最后一条可解析检查点；文件不存在返回 (nil, nil)。
func (j *Journal) Latest() (*Checkpoint, error) {
	all, err := j.tail(1)
	if err != nil || len(all) == 0 {
		return nil, err
	}
	return &all[0], nil
}

// Count 统计已落盘检查点行数（忽略空行）。
func (j *Journal) Count() (int, error) {
	if j == nil || j.Path == "" {
		return 0, nil
	}
	f, err := os.Open(j.Path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	n := 0
	for sc.Scan() {
		if len(sc.Bytes()) > 0 {
			n++
		}
	}
	return n, sc.Err()
}

// tail 从文件尾部取最多 limit 条检查点；单行上限 1MiB，不整文件载入。
func (j *Journal) tail(limit int) ([]Checkpoint, error) {
	if j == nil || j.Path == "" || limit <= 0 {
		return nil, nil
	}
	f, err := os.Open(j.Path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	// 日志只按间隔增长，一次读入上限 4MiB；超过时从后往前截取行。
	const maxRead = 4 << 20
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() > maxRead {
		if _, err := f.Seek(st.Size()-maxRead, io.SeekStart); err != nil {
			return nil, err
		}
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	lines := splitLines(data)
	out := make([]Checkpoint, 0, limit)
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		var cp Checkpoint
		if json.Unmarshal(lines[i], &cp) == nil {
			out = append(out, cp)
		}
	}
	return out, nil
}

func splitLines(data []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, b := range data {
		if b == '\n' {
			if i > start {
				out = append(out, data[start:i])
			}
			start = i + 1
		}
	}
	if start < len(data) {
		out = append(out, data[start:])
	}
	return out
}

// FormatSummary 返回给状态接口的简要描述。
func FormatSummary(cp *Checkpoint) string {
	if cp == nil {
		return ""
	}
	return fmt.Sprintf("%s seq=%d digest-prefix=%s", cp.Day, cp.Seq, cp.Root)
}
