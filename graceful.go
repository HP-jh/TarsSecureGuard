package main

// graceful.go —— 优雅退出（SIGINT/SIGTERM）。
//
// 目标：重启不再"掐断在途请求"，也不再丢审计尾巴。四件事按顺序做：
//  1. server.Shutdown 排空在途请求（默认 15 秒上限，可用 TSG_SHUTDOWN_TIMEOUT 覆盖）；
//     先排空再停 worker：sidecarHub 的 worker 在 ctx.Done 时会立刻停全部 sidecar，
//     若先停 worker，在途 /api/ext/ 请求会在排空期间失去后端；
//  2. 停止后台模块 worker；
//  3. 停本地模型子进程（避免退出后遗留 llama-server）；
//  4. 强制落配额 + 刷文件日志 + 落 guard state + 写一条收尾审计。
//
// 与资源守护器的 L3 drain 分工：L3 是"资源告急时自救"（关闭 listener + 30 秒等待 + 退出码 42）；
// 这里是"正常收到信号"（Shutdown 排空 + 退出码 0）。两者共用 flushFileLogs/saveGuardState，
// 但入口不互相调用，避免一次退出被两套流程各走一遍。

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// 默认排空上限。卡住的请求超过这个时间就不再等——宁可少等，不可久挂。
const shutdownDrainDefault = 15 * time.Second

var shutdownOnce sync.Once

// shutdownTimeout 读环境变量覆盖（秒），非法值回默认。
func shutdownTimeout() time.Duration {
	if v := os.Getenv("TSG_SHUTDOWN_TIMEOUT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 120 {
			return time.Duration(n) * time.Second
		}
	}
	return shutdownDrainDefault
}

// installGracefulShutdown 挂信号处理。只装一次。
func installGracefulShutdown(srv *http.Server) {
	shutdownOnce.Do(func() {
		ch := make(chan os.Signal, 2)
		signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
		go func() {
			sig := <-ch
			logMsg(fmt.Sprintf("[shutdown] 收到 %s，开始排空（上限 %s）", sig, shutdownTimeout()))
			runGracefulShutdown(srv, sig.String())
		}()
	})
}

// drainGracefully 停止接受新连接并等待在途请求完成。
// 返回 nil 表示排空干净；返回 context.DeadlineExceeded 表示超时后强制收尾。
func drainGracefully(srv *http.Server, timeout time.Duration) error {
	if srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := srv.Shutdown(ctx)
	if err != nil {
		// 超时后仍未排空的连接强制关闭，避免进程挂死
		_ = srv.Close()
	}
	return err
}

// stopAllModuleWorkers 逐个停后台 worker（依赖 stopModuleWorker 自带 done 等待与超时）。
func stopAllModuleWorkers() {
	for _, m := range moduleRegistry {
		if m.HasWorker {
			stopModuleWorker(m.ID)
		}
	}
}

// runGracefulShutdown 完整退出序列。测试只覆盖前两步，最后一步 os.Exit 不可测。
func runGracefulShutdown(srv *http.Server, reason string) {
	start := time.Now()
	auditLog("SERVER_SHUTDOWN", "system", fmt.Sprintf("reason=%s drain_limit=%s", reason, shutdownTimeout()))

	err := drainGracefully(srv, shutdownTimeout())
	if err != nil {
		logMsg("[shutdown] 排空未完成：" + err.Error())
		auditLog("SERVER_SHUTDOWN_FORCE", "system", "排空超时，已强制关闭剩余连接")
	}

	// 在途请求全部结束后再停后台 worker（sidecar 等请求依赖仍可用到排空完成）。
	stopAllModuleWorkers()
	stopPoolAdaptive()
	stopRateLimitCleanup()
	// 本地模型是网关拉起的子进程，退出前显式回收，避免端口/内存残留到下个实例。
	stopLocalModel()
	// quotaFlushLoop 每秒异步落盘，退出前强制补一次最后快照（quotaPersist 内部
	// 与后台 loop 串行化，即使 dirty 已被 swap 走也不会漏掉最后一次写入）。
	quotaPersist()
	rtSave()

	// 审计刷盘放在最后：前面的日志都要能落下去
	flushFileLogs()
	saveGuardState()
	auditLog("SERVER_SHUTDOWN_DONE", "system", fmt.Sprintf("cost=%dms reason=%s", time.Since(start).Milliseconds(), reason))
	flushFileLogs()
	// v5.0 接线：关闭常开日志句柄（原来定义了却没人调用，句柄只能等进程退出）
	closeLogFileHandles()
	log.Printf("[shutdown] 完成，耗时 %dms", time.Since(start).Milliseconds())
	os.Exit(0)
}
