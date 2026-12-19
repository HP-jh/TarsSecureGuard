package discover

import (
	"encoding/json"
	"net"
	"testing"
	"time"

	"tsg/ohos-core/internal/proto"
)

func TestParsePacket(t *testing.T) {
	remote := &net.UDPAddr{IP: net.ParseIP("192.168.1.50"), Port: 53535}
	valid := []byte(`{"magic":"TSG-DISCOVER/1","card":{"nodeId":"n1","agentId":"a1","endpoint":"http://192.168.1.10:18889","level":"L3"}}`)
	info, err := ParsePacket(valid, remote)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	if info.NodeID != "n1" || info.Endpoint != "http://192.168.1.10:18889" || info.Address != "192.168.1.50:53535" || info.Level != "L3" {
		t.Fatalf("info = %+v", info)
	}
	noEndpoint := []byte(`{"magic":"TSG-DISCOVER/1","card":{"nodeId":"n2","agentId":"a2"}}`)
	info, err = ParsePacket(noEndpoint, remote)
	if err != nil || info.Endpoint != "http://192.168.1.50:18889" || info.Level != "unknown" {
		t.Fatalf("fallback info = %+v err=%v", info, err)
	}
	ipv6Remote := &net.UDPAddr{IP: net.ParseIP("fd00::5"), Port: 53535}
	info, err = ParsePacket(noEndpoint, ipv6Remote)
	if err != nil || info.Endpoint != "http://[fd00::5]:18889" {
		t.Fatalf("ipv6 fallback = %+v err=%v", info, err)
	}
	bad := [][]byte{
		[]byte(`not json`),
		[]byte(`{"magic":"OTHER","card":{"nodeId":"n1"}}`),
		[]byte(`{"magic":"TSG-DISCOVER/1"}`),
		[]byte(`{"magic":"TSG-DISCOVER/1","card":{"nodeId":""}}`),
		make([]byte, maxPacket+1),
	}
	for i, raw := range bad {
		if _, err := ParsePacket(raw, remote); err == nil {
			t.Errorf("case %d should fail", i)
		}
	}
}

func TestScanOnReceivesBeacon(t *testing.T) {
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Skipf("UDP socket unavailable: %v", err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()

	done := make(chan []proto.BeaconInfo, 1)
	go func() {
		items, _ := ScanOn("127.0.0.1", port, 400*time.Millisecond)
		done <- items
	}()
	time.Sleep(80 * time.Millisecond)
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer conn.Close()
	payload, _ := json.Marshal(map[string]any{
		"magic": proto.DiscoveryMagic,
		"card":  map[string]any{"nodeId": "node-local", "agentId": "agent-local", "endpoint": "http://127.0.0.1:18889", "level": "L2"},
	})
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write beacon: %v", err)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write duplicate beacon: %v", err)
	}
	items := <-done
	if len(items) != 1 || items[0].NodeID != "node-local" {
		t.Fatalf("beacons = %+v", items)
	}
}
