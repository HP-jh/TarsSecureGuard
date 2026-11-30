package main

import (
	"fmt"
	"log"
	"net/http"
	"time"
)

// buildHTTPServer 组装路由、中间件链与超时参数；不启动监听。
func buildHTTPServer() *http.Server {
	mux := http.NewServeMux()
	initSecurityHeaders(nil)
	registerRoutes(mux)
	return &http.Server{
		Addr: fmt.Sprintf("127.0.0.1:%d", port),
		// v5.5.5：Host 白名单在最外层（不花 WAF 的钱先挡住 DNS 重绑定）
		Handler: obsMiddleware(hostGuardMiddleware(securityHeadersMiddleware(gatewayMiddleware(mux)))),
		// v4.7.2：ReadHeaderTimeout 限制 header 读取时间（防 Slowloris 慢连接
		// 拖死 listener；与 ReadTimeout/WriteTimeout 配合形成三层超时）
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      600 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

// configureServerMTLS 仅在 config.mtls.enabled 显式为 true 且证书齐备时启用 TLS。
func configureServerMTLS(server *http.Server) {
	if !cfg.MTLS.Enabled || !mtlsFilesPresent(cfg.MTLS) {
		return
	}
	mgr, err := NewMTLSManager(cfg.MTLS)
	if err != nil {
		logMsg(fmt.Sprintf("[mtls] 初始化失败，保持 HTTP: %v", err))
		auditLog("MTLS_INIT_FAIL", "system", err.Error())
		return
	}
	server.TLSConfig = mgr.ServerTLS()
	// v5.0 接线：mTLS 只做半边等于没做，出站客户端证书同步接入连接池
	if ct := mgr.ClientTLS(); ct != nil {
		if sharedTransport == nil {
			initPooledClients(0)
		}
		sharedTransport.TLSClientConfig = ct
	}
	logMsg("[mtls] mTLS 已启用（证书材料齐备），监听切换为 TLS")
	auditLog("MTLS_ENABLED", "system", "mTLS 监听已启用")
}

// serveHTTPServer 进入监听循环；TLSConfig 存在时走 TLS。
func serveHTTPServer(server *http.Server) {
	log.Printf("TarsSecureGuard v%s running at http://127.0.0.1:%d", version, port)
	if server.TLSConfig != nil {
		if err := server.ListenAndServeTLS("", ""); err != nil {
			log.Fatalf("Server failed: %v", err)
		}
		return
	}
	if err := server.ListenAndServe(); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}
