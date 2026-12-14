package main

// mesh_discovery.go —— v5.5.89 局域网自动发现的进程侧接线。
//
// 发现器属于 mesh 模块的后台 worker：模块开、config.mesh.enabled=true 时才监听。
// 关闭时 socket 会随 ctx 取消而关闭，不留常驻端口。

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/mesh"
)

var (
	meshDiscMu  sync.Mutex
	meshDisc    *mesh.Discoverer
	meshDiscErr string
)

func setMeshDiscoveryError(msg string) {
	meshDiscMu.Lock()
	meshDiscErr = msg
	meshDiscMu.Unlock()
}

func meshDiscoveryError() string {
	meshDiscMu.Lock()
	defer meshDiscMu.Unlock()
	return meshDiscErr
}

func meshTrustedFingerprints() []string {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	out := append([]string(nil), cfg.Mesh.TrustedFingerprints...)
	return out
}

func meshDiscoverySnapshot() (running bool, addr string) {
	meshDiscMu.Lock()
	defer meshDiscMu.Unlock()
	if meshDisc == nil {
		return false, ""
	}
	return true, meshDisc.Addr()
}

func meshDiscoveryPeerRole(fp string) string {
	for _, p := range meshDiscoveryPeers() {
		if p.Fingerprint == fp {
			return p.Role
		}
	}
	return ""
}

func meshDiscoveryPeers() []mesh.Peer {
	meshDiscMu.Lock()
	d := meshDisc
	meshDiscMu.Unlock()
	if d == nil {
		return nil
	}
	return d.Peers()
}

func meshDiscoverySendTeam(addr string, payload []byte) error {
	meshDiscMu.Lock()
	d := meshDisc
	meshDiscMu.Unlock()
	if d == nil {
		return errors.New("自动发现尚未启动")
	}
	return d.SendTeam(addr, payload)
}

func meshDiscoverySendTask(addr string, payload []byte) error {
	meshDiscMu.Lock()
	d := meshDisc
	meshDiscMu.Unlock()
	if d == nil {
		return errors.New("自动发现尚未启动")
	}
	return d.SendTask(addr, payload)
}

func meshDiscoveryScan() bool {
	meshDiscMu.Lock()
	d := meshDisc
	meshDiscMu.Unlock()
	if d == nil {
		return false
	}
	d.Scan()
	return true
}

func meshDiscoveryWorker(ctx context.Context) {
	setMeshDiscoveryError("")
	if !meshEnabled() {
		return
	}
	card, err := ownMeshCard()
	if err != nil {
		msg := "读取本机能力卡失败: " + err.Error()
		setMeshDiscoveryError(msg)
		logMsg("[MESH] 自动发现启动失败：" + msg)
		return
	}
	onPeer := func(p mesh.Peer) {
		hub := getMeshHub()
		existing := hub.Card(p.Card.NodeID, p.Card.AgentID)
		if err := hub.Register(&p.Card); err != nil {
			logMsg("[MESH] 自动登记已信任设备失败: " + err.Error())
			return
		}
		if existing == nil {
			auditLog("MESH_TRUSTED_JOIN", "-", "自动发现并登记 node="+p.Card.NodeID+" fp="+p.Fingerprint)
		}
	}
	profile, _, perr := currentMeshProfile()
	if perr != nil {
		logMsg("[MESH] 团队身份签名失败（仍会广播设备身份）: " + perr.Error())
	}
	d, err := mesh.NewDiscoverer(mesh.DiscoveryOptions{
		Port:      mesh.DiscoveryPort,
		Self:      card,
		Profile:   profile,
		RequirePQ: meshRequirePQ(),
		Auto:      meshAutoDiscover(),
		OnPeer:    onPeer,
		OnMessage: teamUDPHandler,
		OnTask:    taskUDPHandler,
	})
	if err != nil {
		setMeshDiscoveryError(err.Error())
		logMsg("[MESH] 自动发现启动失败: " + err.Error())
		return
	}
	d.SetTrusted(meshTrustedFingerprints())

	meshDiscMu.Lock()
	meshDisc = d
	meshDiscMu.Unlock()
	defer func() {
		meshDiscMu.Lock()
		if meshDisc == d {
			meshDisc = nil
		}
		meshDiscMu.Unlock()
	}()

	setMeshDiscoveryError("")
	logMsg("[MESH] 自动发现已监听 " + d.Addr())
	d.Run(ctx)
	logMsg("[MESH] 自动发现已停止")
}

func meshAutoDiscover() bool {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return cfg.Mesh.AutoDiscover
}

// meshDiscoveryWait 只用于测试/启动后给 worker 一个很短的落点窗口；
// 生产路径不依赖它，UI 会轮询真实状态。
func meshDiscoveryWait(timeout time.Duration) (bool, string) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if running, addr := meshDiscoverySnapshot(); running {
			return true, addr
		}
		time.Sleep(50 * time.Millisecond)
	}
	return meshDiscoverySnapshot()
}
