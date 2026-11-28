//go:build tsg_sensor

package main

// 传感器节点档：只做安全判定与遥测，聊天/工具/模型栈全部裁掉。
// 优先级最高：同时给 tsg_node 与 tsg_sensor 时按传感器处理（更小更严）。
const buildProfile = profileSensor
