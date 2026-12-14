package main

// v5.5.89 派工单回归：签名、状态推进、目标校验与老板钉扎。
// 这一层要挡住两类错误：一是“谁都能往我这儿派活”，二是“发出去的单没有下文”。

import (
	"crypto/ed25519"
	"crypto/rand"
	"sync"
	"testing"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/mesh"
)

func taskTestSetup(t *testing.T) (*mesh.Card, ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TSG_APP_DIR", dir)
	resetConfigForTest(t)
	cfgMu.Lock()
	cfg.Mesh.Enabled = true
	cfg.Mesh.NodeID = "node-task-a"
	cfg.Mesh.AgentID = "gateway"
	cfg.Mesh.Level = 3
	cfg.Mesh.Endpoint = "127.0.0.1:9443"
	cfg.Mesh.Role = "owner"
	cfg.Mesh.Nickname = "王老板"
	cfg.Mesh.OwnerFingerprint = ""
	cfg.Mesh.TrustedFingerprints = nil
	cfgMu.Unlock()
	meshHubOnce = sync.Once{}
	meshHub = nil
	taskStoreMu.Lock()
	taskStoreOnce = sync.Once{}
	taskStore = nil
	taskStoreSeen = nil
	taskStoreMu.Unlock()
	card, err := ownMeshCard()
	if err != nil {
		t.Fatalf("生成本机卡失败: %v", err)
	}
	priv, err := loadMeshKey()
	if err != nil {
		t.Fatalf("读取本机私钥失败: %v", err)
	}
	return card, priv
}

func taskPeerCard(t *testing.T, nodeID string) (*mesh.Card, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c := &mesh.Card{NodeID: nodeID, AgentID: "gateway", Level: mesh.LevelAdmin, PubKey: pub, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := c.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := getMeshHub().Register(c); err != nil {
		t.Fatal(err)
	}
	return c, priv
}

func TestTaskSignAndTamper(t *testing.T) {
	card, priv := taskTestSetup(t)
	tk := Task{ID: "t1", MsgID: "m1", Kind: "dispatch", Title: "跑一轮样本", State: taskAssigned,
		FromNode: card.NodeID, FromFP: card.Fingerprint(), ToFP: "peer", SentAt: time.Now().Unix()}
	if err := signTask(priv, &tk); err != nil {
		t.Fatalf("签工单失败: %v", err)
	}
	if err := verifyTask(card, &tk); err != nil {
		t.Fatalf("合法工单应通过: %v", err)
	}
	tk.Title = "改过的标题"
	if err := verifyTask(card, &tk); err == nil {
		t.Fatal("改标题后验签必须失败")
	}
}

func TestTaskStoreLifecycle(t *testing.T) {
	card, priv := taskTestSetup(t)
	mk := func(title string, to string) Task {
		tk := Task{ID: newTaskID(), MsgID: newTaskID(), Kind: "dispatch", Title: title, State: taskAssigned,
			FromNode: card.NodeID, FromFP: card.Fingerprint(), ToFP: to, SentAt: time.Now().Unix()}
		if err := signTask(priv, &tk); err != nil {
			t.Fatal(err)
		}
		return tk
	}
	a := mk("跑样本", "peer-a")
	b := mk("对数字", "peer-b")
	if seq := taskAppendDispatch(a); seq != 1 {
		t.Fatalf("第一张工单编号应为 1，实际 %d", seq)
	}
	if seq := taskAppendDispatch(b); seq != 2 {
		t.Fatalf("第二张工单编号应为 2，实际 %d", seq)
	}
	tasks, counts := taskList()
	if len(tasks) != 2 || counts[taskAssigned] != 2 {
		t.Fatalf("派工后账本不对: %d %+v", len(tasks), counts)
	}
	if !taskApplyReply(a.ID, "receipt", taskWaiting, "跑完了，结果在收件箱", time.Now().Unix()) {
		t.Fatal("回执应推进工单")
	}
	_, counts = taskList()
	if counts[taskWaiting] != 1 {
		t.Fatalf("回执后应有 1 张待验收，实际 %+v", counts)
	}
	if !taskApplyReply(a.ID, "verdict", taskDone, "通过", time.Now().Unix()) {
		t.Fatal("验收应推进工单")
	}
	_, counts = taskList()
	if counts[taskDone] != 1 || counts[taskAssigned] != 1 {
		t.Fatalf("验收后状态不对: %+v", counts)
	}
}

func TestTaskRejectsForeignTarget(t *testing.T) {
	card, priv := taskTestSetup(t)
	tk := Task{ID: newTaskID(), MsgID: newTaskID(), Kind: "dispatch", Title: "别人的活", State: taskAssigned,
		FromNode: card.NodeID, FromFP: card.Fingerprint(), ToFP: "not-this-machine", SentAt: time.Now().Unix()}
	if err := signTask(priv, &tk); err != nil {
		t.Fatal(err)
	}
	if err := taskAcceptMessage(tk); err == nil {
		t.Fatal("派给别的设备的工单必须拒收")
	}
}

func TestTaskRejectsStaleDispatch(t *testing.T) {
	card, priv := taskTestSetup(t)
	tk := Task{ID: newTaskID(), MsgID: newTaskID(), Kind: "dispatch", Title: "过期活", State: taskAssigned,
		FromNode: card.NodeID, FromFP: card.Fingerprint(), ToFP: card.Fingerprint(), SentAt: time.Now().Add(-time.Hour).Unix()}
	if err := signTask(priv, &tk); err != nil {
		t.Fatal(err)
	}
	if err := taskAcceptMessage(tk); err == nil {
		t.Fatal("超过 10 分钟的工单必须拒收")
	}
}

func TestTaskAcceptsTrustedDispatchOnce(t *testing.T) {
	self, _ := taskTestSetup(t)
	peer, peerPriv := taskPeerCard(t, "peer-worker")
	tk := Task{ID: newTaskID(), MsgID: newTaskID(), Kind: "dispatch", Title: "跑一轮样本", State: taskAssigned,
		FromNode: peer.NodeID, FromFP: peer.Fingerprint(), ToFP: self.Fingerprint(), SentAt: time.Now().Unix()}
	if err := signTask(peerPriv, &tk); err != nil {
		t.Fatal(err)
	}
	if err := taskAcceptMessage(tk); err != nil {
		t.Fatalf("已信任设备的工单应接收: %v", err)
	}
	if err := taskAcceptMessage(tk); err != nil {
		t.Fatalf("重复派工应按成功吞掉: %v", err)
	}
	tasks, _ := taskList()
	if len(tasks) != 1 || tasks[0].Direction != "in" {
		t.Fatalf("重复派工不应重复入账: %d", len(tasks))
	}
}

func TestTaskRejectsUnpinnedOwnerWhenPinned(t *testing.T) {
	taskTestSetup(t)
	peer, peerPriv := taskPeerCard(t, "peer-claiming-boss")
	self, err := ownMeshCard()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := taskPeerCard(t, "real-boss")
	cfgMu.Lock()
	cfg.Mesh.OwnerFingerprint = other.Fingerprint()
	cfgMu.Unlock()
	tk := Task{ID: newTaskID(), MsgID: newTaskID(), Kind: "dispatch", Title: "冒充老板派活", State: taskAssigned,
		FromNode: peer.NodeID, FromFP: peer.Fingerprint(), ToFP: self.Fingerprint(), SentAt: time.Now().Unix()}
	if err := signTask(peerPriv, &tk); err != nil {
		t.Fatal(err)
	}
	if err := taskAcceptMessage(tk); err == nil {
		t.Fatal("钉住老板指纹后，其他设备派工必须拒收")
	}
}
