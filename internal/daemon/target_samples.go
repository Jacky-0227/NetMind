package daemon

import (
	"netmind/internal/identity"
	"netmind/internal/store"
	"sort"
)

type targetSample struct {
	last, starts, tx, rx int64
	prev                 identity.TargetFlow
	times                []int64
	frequent             bool
}

// Snapshots expose totals of active connections, not a connection log.
// Count positive changes only. After a counter reset the missing bytes are unknown.
func (m *targetSample) observe(cur identity.TargetFlow, now int64, baseline bool) identity.TargetFlow {
	d := cur
	if baseline {
		d.TxBytes, d.RxBytes, d.Hits = 0, 0, 0
	} else if now-m.last <= 45 {
		d.TxBytes = max(int64(0), cur.TxBytes-m.prev.TxBytes)
		d.RxBytes = max(int64(0), cur.RxBytes-m.prev.RxBytes)
		d.Hits = max(int64(0), cur.Hits-m.prev.Hits)
	}
	if d.Hits > 0 && (m.last == 0 || now-m.last > 45) {
		m.times = append(m.times, now)
		if len(m.times) > 7 {
			m.times = m.times[1:]
		}
	}
	m.starts += d.Hits
	m.tx += d.TxBytes
	m.rx += d.RxBytes
	m.last = now
	m.prev = cur
	return d
}

func (m *targetSample) measured(t store.DeviceTarget) store.DeviceTarget {
	t.TxBytes, t.RxBytes, t.HitCount = m.tx, m.rx, m.starts
	return t
}

func (m *targetSample) periodic() bool {
	if len(m.times) < 7 || m.times[6]-m.times[0] < 90*60 {
		return false
	}
	var gaps [6]int64
	for i := range gaps {
		gaps[i] = m.times[i+1] - m.times[i]
	}
	sort.Slice(gaps[:], func(i, j int) bool { return gaps[i] < gaps[j] })
	mid := (gaps[2] + gaps[3]) / 2
	return gaps[0]*10 >= mid*8 && gaps[5]*10 <= mid*12
}

type burstAddress struct {
	IP    string `json:"ip"`
	Host  string `json:"host,omitempty"`
	Port  int    `json:"port"`
	Proto string `json:"proto"`
	Stamp int64  `json:"stamp"`
	Route string `json:"route,omitempty"`
}

func trackBurst(old []burstAddress, t store.DeviceTarget, now int64, route string) ([]burstAddress, bool) {
	kept := old[:0]
	duplicate := false
	for _, v := range old {
		if now-v.Stamp <= 900 {
			kept = append(kept, v)
			if v.IP == t.DstIP {
				duplicate = true
			}
		}
	}
	if duplicate {
		return kept, false
	}
	kept = append(kept, burstAddress{t.DstIP, t.Host, t.DstPort, t.Proto, now, route})
	unusual := 0
	newlyUnusual := false
	for _, v := range kept {
		switch v.Port {
		case 0, 53, 80, 123, 443, 500, 853, 4500:
		default:
			unusual++
			newlyUnusual = newlyUnusual || v.IP == t.DstIP
		}
	}
	return kept, (len(kept) == 15 && unusual >= 3) || (len(kept) > 15 && unusual == 3 && newlyUnusual)
}

// The SSID describes the network, not the route taken by an individual flow.
func proxyUncertain(zone, route string) bool {
	return route == "PROXY" || route == "MIXED" || (zone == "Proxy" && route != "DIRECT")
}

func burstNeedsConfirmation(zone string, targets []burstAddress) bool {
	for _, t := range targets {
		if proxyUncertain(zone, t.Route) {
			return true
		}
	}
	return false
}
