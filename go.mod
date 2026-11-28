module github.com/HP-jh/TarsSecureGuard

go 1.22.8

// v4.3.2：crownext 拆为独立 module（实验线，默认不参与主构建）。
// module path 保持旧名 tarssecureguard-v41/crownext，因此 crownext 内部与
// cmd/ 下四个 demo 的 import 全都不用改，只在这里指一次路。
replace tarssecureguard-v41/crownext => ./crownext

require tarssecureguard-v41/crownext v0.0.0-00010101000000-000000000000
