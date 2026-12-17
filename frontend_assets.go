package main

import (
	"io/fs"
	"regexp"
	"strings"
)

// v5.5.83：前端从单文件拆成"入口 + 样式 + 按分节切开的脚本"。
// 这些文件仍然全部 go:embed 进二进制（frontend/*），不依赖外部目录，
// 单文件交付形态不变。
//
// 放行规则刻意写得比"任意 frontend/*"窄：只认 /app.css 与 /app.<序号>.<名字>.js。
// 路径来自请求，但从不直接拼进 fs.ReadFile——先用正则钉死形状，再拼固定前缀，
// 于是既没有目录穿越面，也不会把 loading.html 这类只给桌面壳用的文件暴露到 HTTP。

var frontendAssetRe = regexp.MustCompile(`^/app\.(css|[1-9][0-9]*[a-z]?\.[a-z0-9\-]+\.js)$`)

// frontendAsset 返回 (内容, Content-Type, 是否存在)。
func frontendAsset(p string) ([]byte, string, bool) {
	if !frontendAssetRe.MatchString(p) {
		return nil, "", false
	}
	name := strings.TrimPrefix(p, "/")
	data, err := fs.ReadFile(frontendFS, "frontend/"+name)
	if err != nil {
		return nil, "", false
	}
	ctype := "application/javascript; charset=utf-8"
	if strings.HasSuffix(name, ".css") {
		ctype = "text/css; charset=utf-8"
	}
	return data, ctype, true
}
