//go:build (!linux && !windows) || android

package hostguard

func collectPlatform(r *Report) {
	r.Firewall = FirewallState{Framework: "unknown", DefaultInbound: "unknown", DefaultOutbound: "unknown"}
	r.Listeners = []Listener{}
}
