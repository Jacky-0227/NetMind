package evidence

import "net/netip"

// Only feed normalized local evidence; a proxy IP or a refused DNS query never proves a connection.
type Window struct {
	Stamp       int64  `json:"stamp"`
	Device      string `json:"device"`
	Complete    bool   `json:"complete_5m"`
	NewTargets  int    `json:"new_targets"`
	P95         int    `json:"p95"`
	History     int    `json:"valid_windows"`
	Address     string `json:"address"`
	Origin      bool   `json:"origin_verified"`
	Relay       bool   `json:"relay"`
	Action      string `json:"action"`
	ListedUntil int64  `json:"listed_until"`
	New         bool   `json:"confirmed_new"`
}

func (w Window) Signals(now int64) (burst, hit, linked bool) {
	if now < w.Stamp || now-w.Stamp > 90 {
		return
	}
	burst = w.Complete && w.History >= 7 && w.P95 > 0 && w.NewTargets > 30 && w.NewTargets > 3*w.P95
	ip, e := netip.ParseAddr(w.Address)
	if e != nil || !w.Origin || w.Relay {
		return
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return
	}
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "2001:2::/48"} {
		if netip.MustParsePrefix(s).Contains(ip) {
			return
		}
	}
	hit = w.ListedUntil > now && (w.Action == "blocked_dns" || w.Action == "attempt" || w.Action == "established")
	linked = w.Action == "established" && (w.New || hit)
	return
}
