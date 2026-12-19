package discover

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"tsg/ohos-core/internal/proto"
)

const maxPacket = 16 * 1024

// ParsePacket validates a single TSG-DISCOVER/1 packet and resolves the beacon endpoint.
func ParsePacket(data []byte, remote net.Addr) (proto.BeaconInfo, error) {
	if len(data) > maxPacket {
		return proto.BeaconInfo{}, errors.New("信标包超过 16KB")
	}
	var packet proto.DiscoveryPacket
	if err := json.Unmarshal(data, &packet); err != nil {
		return proto.BeaconInfo{}, fmt.Errorf("信标不是有效 JSON：%w", err)
	}
	if packet.Magic != proto.DiscoveryMagic {
		return proto.BeaconInfo{}, errors.New("未知信标 magic")
	}
	if packet.Card == nil || strings.TrimSpace(packet.Card.NodeID) == "" {
		return proto.BeaconInfo{}, errors.New("信标缺少签名卡")
	}
	address := ""
	if remote != nil {
		address = remote.String()
	}
	endpoint := strings.TrimSpace(packet.Card.Endpoint)
	if endpoint == "" {
		endpoint = endpointFromRemote(remote)
	}
	if endpoint == "" {
		return proto.BeaconInfo{}, errors.New("信标缺少可达地址")
	}
	level := packet.Card.Level
	if level == "" {
		level = "unknown"
	}
	return proto.BeaconInfo{
		NodeID:   packet.Card.NodeID,
		AgentID:  packet.Card.AgentID,
		Endpoint: endpoint,
		Level:    level,
		Address:  address,
	}, nil
}

func endpointFromRemote(remote net.Addr) string {
	if remote == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return "http://[" + host + "]:18889"
	}
	return "http://" + host + ":18889"
}

// Scan listens on the TSG discovery UDP port for the given duration.
// Listen failures are returned to the caller; callers must surface them instead of pretending success.
func Scan(duration time.Duration) ([]proto.BeaconInfo, error) {
	return ScanOn("0.0.0.0", proto.DiscoveryPort, duration)
}

func ScanOn(host string, port int, duration time.Duration) ([]proto.BeaconInfo, error) {
	addr := &net.UDPAddr{IP: net.ParseIP(host), Port: port}
	if addr.IP == nil {
		return nil, errors.New("无效的监听地址：" + host)
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return nil, fmt.Errorf("无法监听 UDP %s:%d：%w", host, port, err)
	}
	defer conn.Close()
	deadline := time.Now().Add(duration)
	_ = conn.SetReadDeadline(deadline)
	seen := map[string]bool{}
	out := make([]proto.BeaconInfo, 0)
	buf := make([]byte, maxPacket+1)
	for {
		if time.Now().After(deadline) {
			break
		}
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				break
			}
			return out, fmt.Errorf("监听信标失败：%w", err)
		}
		info, err := ParsePacket(buf[:n], remote)
		if err != nil {
			continue
		}
		key := info.NodeID + "|" + info.Endpoint
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, info)
	}
	return out, nil
}

// ListenAddress is exposed for tests to bind an ephemeral port.
func ListenAddress(port int) string {
	return "0.0.0.0:" + strconv.Itoa(port)
}
