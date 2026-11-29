package main

import (
	"fmt"
	"path/filepath"
	"strings"
)

func isSensitiveGatewayPath(abs string) bool {
	// 统一处理 Windows 路径分隔符（测试用例含 C:\Tars\gateway-key.txt）
	normalized := strings.ReplaceAll(abs, "\\", "/")
	lower := strings.ToLower(filepath.Clean(normalized))
	base := filepath.Base(lower)
	for _, name := range sensitiveGatewayFiles {
		if base == name {
			return true
		}
	}
	// logs/ 目录整体保护（审计日志完整性：防篡改/伪造审计记录）
	d := filepath.Dir(lower)
	if filepath.Base(d) == "logs" {
		return true
	}
	return false
}
func isPathAllowed(path string, write bool) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	// 先解析符号链接/ junction 再比对根目录：纯 filepath.Abs 是词法路径，
	// 允许根里一个 link -> /etc 就能把 isPathAllowed("/root/link/passwd") 骗过。
	// 对尚不存在的写目标，解析最近的已存在父目录，再把剩余文件名拼回去。
	abs = canonicalPath(abs)
	// v4.6.3：先过 denylist——模型可控文件工具禁止读写网关安全资产
	if isSensitiveGatewayPath(abs) {
		auditLog("POLICY_VIOLATION", "system(path-guard)",
			fmt.Sprintf("拒绝访问敏感路径 %s (write=%v) [FILE_GUARD]", abs, write))
		return false
	}
	lower := strings.ToLower(abs)
	for _, root := range allowedRoots {
		r, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		r = canonicalPath(r)
		rl := strings.ToLower(r)
		// 边界安全：必须是「等于根目录」或「根目录 + 路径分隔符」开头，
		// 避免 D:\TarsSecureGuard 误匹配 D:\TarsSecureGuardEvil
		if abs == r || strings.HasPrefix(lower, rl+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// canonicalPath 解析路径中已存在部分的符号链接，返回真实路径。
// 不存在的尾部（新建文件/目录）保持原样拼回，避免写目标尚未创建时直接失败。
func canonicalPath(abs string) string {
	cur := abs
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			if len(tail) == 0 {
				return resolved
			}
			parts := append([]string{resolved}, tail...)
			return filepath.Join(parts...)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
	}
}

// handleKingdomStatus v4.9.0：返回动物分类学架构状态
