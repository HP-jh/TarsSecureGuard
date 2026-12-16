// stages.go 是请求链的"埋点与断言"接线层。
//
// 权威顺序表在 internal/defense（纯数据，可被文档测试引用）；
// 这里只做两件事：把每个阶段的入口标记出来，以及给测试提供一个观察口。
//
// 为什么值得为"顺序"专门加文件：这条链有 18 个阶段写在同一个函数里，
// 任何一个阶段的插入或换位都是安全语义变更，但此前没有任何机制能发现它。
// 现在 TestStageOrderMatchesPlan 会用真实请求走一遍链，把实际执行顺序和
// 权威表逐项比对——顺序一动，测试必红。
package main

import (
	"sync/atomic"

	"github.com/HP-jh/TarsSecureGuard/internal/defense"
)

type stageSinkHolder struct {
	fn func(id string)
}

var (
	stageSink atomic.Pointer[stageSinkHolder]
)

// stageMark 在阶段入口打一个标记。生产环境 sink 为 nil：原子指针读 + nil 判断，
// 不再每个阶段拿一次全局互斥锁（热路径约 18 次/请求）。
func stageMark(id string) {
	if s := stageSink.Load(); s != nil && s.fn != nil {
		s.fn(id)
	}
}

// setStageSink 安装/卸载观察口（仅测试使用）。传 nil 关闭。
func setStageSink(f func(id string)) {
	if f == nil {
		stageSink.Store(nil)
		return
	}
	stageSink.Store(&stageSinkHolder{fn: f})
}

// stagePlanIDs 暴露权威顺序表，便于 handler 与文档共用同一份事实。
func stagePlanIDs() []string {
	return defense.StageIDs()
}
