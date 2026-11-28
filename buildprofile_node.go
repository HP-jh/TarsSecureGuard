//go:build tsg_node && !tsg_sensor

package main

// 网关节点档：负责对外服务，去掉模型下载、自动拉起、扩展器、职业系统。
const buildProfile = profileNode
