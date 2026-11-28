//go:build !tsg_full && !tsg_node && !tsg_sensor

package main

// 无构建标签时等同全量档（向后兼容：老命令 go build 行为不变）。
const buildProfile = profileFull
