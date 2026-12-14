module github.com/HP-jh/TarsSecureGuard

go 1.27.0

// crownext 是独立 module（自带 go.mod，实验线），主模块不再 require / replace 它。
// 原因：远程模块 zip 不会带上本地 replace 目录，任何 `replace ... => ./crownext`
// 都会让 `go install github.com/HP-jh/TarsSecureGuard@latest` 在别人机器上直接失败。
// 主二进制本来就不依赖 crownext（`go list -deps .` 里 crownext 包数 = 0），删掉即可。
