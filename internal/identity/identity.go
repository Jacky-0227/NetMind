// Package identity binds counters only across two matching, unambiguous IPv4 snapshots.
package identity

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"netmind/internal/store"
	"netmind/internal/threat"
	"sort"
	"strconv"
	"strings"
)

type ProxyGroup struct {
	Group string `json:"group"`
	Type  string `json:"type"`
	Now   string `json:"now"`
	Delay int    `json:"delay"`
}

type TargetFlow struct {
	Route                 string `json:"route,omitempty"`
	linkTx, linkRx, links int64
	DstIP                 string `json:"dst_ip"`
	DstPort               int    `json:"dst_port"`
	Proto                 string `json:"proto"`
	Host                  string `json:"host,omitempty"`
	TxBytes               int64  `json:"tx_bytes"`
	RxBytes               int64  `json:"rx_bytes"`
	Hits                  int64  `json:"hits"`
}

type Device struct {
	ID             string         `json:"id"`
	IP             string         `json:"ip"`
	Name           string         `json:"name"`
	Zone           string         `json:"zone"`
	State          string         `json:"state"`
	Wifi           string         `json:"wifi"`
	Known          bool           `json:"known"`
	Measured       bool           `json:"measured"`
	Up, Down       int64
	Sec            int64
	Links          int64
	Routes         map[string]int   `json:"routes"`
	Nodes          map[string]int   `json:"nodes,omitempty"`
	NodeUp         map[string]int64 `json:"node_up,omitempty"`
	NodeDown       map[string]int64 `json:"node_down,omitempty"`
	Targets        []TargetFlow     `json:"targets,omitempty"`
	rawUp, rawDown int64
}
type Snapshot struct {
	DNS       int          `json:"dns"`
	FakeDNS   int          `json:"fake_dns"`
	GatewayMS float64      `json:"gateway_ms"`
	Reference int64        `json:"reference"`
	Cooling   int          `json:"cooling"`
	OOM       int          `json:"oom"`
	Stamp     int64        `json:"stamp"`
	Services  bool         `json:"services"`
	AP        bool         `json:"ap"`
	Core      bool         `json:"core"`
	Devices   []Device     `json:"devices"`
	Proxies   []ProxyGroup `json:"proxies,omitempty"`
	Unmatched int          `json:"unmatched"`
}
type binding struct {
	Device
	mac, neigh, nstate string
	conflict           bool
	counter            bool
	targetMap          map[string]*TargetFlow
}

func isPrivateLANIPv4(a netip.Addr) bool {
	if !a.Is4() {
		return false
	}
	b := a.As4()
	if b[3] < 2 || b[3] == 255 {
		return false
	}
	if b[0] == 192 && b[1] == 168 {
		return true
	}
	if b[0] == 10 {
		return true
	}
	if b[0] == 172 && b[1] >= 16 && b[1] <= 31 {
		return true
	}
	return false
}

type zoneSpec struct {
	dev    string
	prefix netip.Prefix
	name   string
}

// Join a domain-only proxy row to an original destination only if the
// client, source port, transport and destination port identify one address.
// NAT/UDP port reuse and fake IPs must not create a speculative association.
func originalDestinations(lines []string) map[string]string {
	out := map[string]string{}
	for _, line := range lines {
		if !strings.HasPrefix(line, "flow\t") {
			continue
		}
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(f) < 9 || !threat.IsPublicIPv4(f[2]) {
			continue
		}
		for _, sport := range strings.Split(f[8], ",") {
			if sport == "" || sport == "0" {
				continue
			}
			key := f[1] + "|" + sport + "|" + strings.ToLower(f[4]) + "|" + f[3]
			if dst, ok := out[key]; ok && dst != f[2] {
				out[key] = ""
			} else {
				out[key] = f[2]
			}
		}
	}
	return out
}

func Parse(data string, salt string) Snapshot {
	s := Snapshot{DNS: -1, FakeDNS: -1, GatewayMS: -1, Cooling: -1, OOM: -1}
	clients := map[string]*binding{}
	wifi := map[string]string{}
	legacyZone := map[byte]string{20: "Direct", 52: "Proxy", 60: "Game"}
	var zones []zoneSpec
	resolveZone := func(a netip.Addr) string {
		for _, zs := range zones {
			if zs.prefix.Contains(a) {
				return zs.name
			}
		}
		b := a.As4()
		if b[0] == 192 && b[1] == 168 {
			if z := legacyZone[b[2]]; z != "" {
				return z
			}
		}
		return "LAN"
	}
	lines := strings.Split(data, "\n")
	origins := originalDestinations(lines)
	for _, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		if line == "" {
			continue
		}
		// Tab-delimited lines preserve spaces & emoji inside OpenClash node names (e.g. "SG Edge 01").
		var f []string
		if strings.HasPrefix(line, "proxy\t") || strings.HasPrefix(line, "link\t") || strings.HasPrefix(line, "flow\t") {
			f = strings.Split(line, "\t")
		} else {
			f = strings.Fields(line)
		}
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "proxy":
			if len(f) >= 5 {
				delay, _ := strconv.Atoi(strings.TrimSpace(f[4]))
				s.Proxies = append(s.Proxies, ProxyGroup{
					Group: strings.TrimSpace(f[1]),
					Type:  strings.TrimSpace(f[2]),
					Now:   strings.TrimSpace(f[3]),
					Delay: delay,
				})
			}
			continue
		case "reference":
			if len(f) == 5 {
				s.Reference, _ = strconv.ParseInt(f[1], 10, 64)
				s.DNS, _ = strconv.Atoi(f[2])
				s.FakeDNS, _ = strconv.Atoi(f[3])
				if v, e := strconv.ParseFloat(f[4], 64); e == nil {
					s.GatewayMS = v
				}
			}
			continue
		case "health":
			if len(f) == 3 {
				s.Cooling, _ = strconv.Atoi(f[1])
				s.OOM, _ = strconv.Atoi(f[2])
			}
			continue
		case "time":
			s.Stamp, _ = strconv.ParseInt(f[1], 10, 64)
			continue
		case "services":
			s.Services = f[1] == "ok"
			continue
		case "ap":
			s.AP = true
			continue
		case "core":
			s.Core = true
			continue
		case "zone":
			if len(f) >= 4 {
				if p, err := netip.ParsePrefix(f[2]); err == nil && p.Addr().Is4() {
					zones = append(zones, zoneSpec{dev: f[1], prefix: p, name: f[3]})
				}
			}
			continue
		case "wifi":
			if len(f) == 3 {
				wifi[f[1]] = f[2]
			}
			continue
		}
		if len(f) < 4 {
			continue
		}
		ip := f[1]
		if f[0] == "byte" {
			ip = f[2]
		}
		a, err := netip.ParseAddr(ip)
		if err != nil || !isPrivateLANIPv4(a) {
			continue
		}
		b := a.As4()
		z := resolveZone(a)
		c := clients[ip]
		if c == nil {
			c = &binding{Device: Device{IP: ip, Zone: z, Routes: map[string]int{}, Nodes: map[string]int{}, NodeUp: map[string]int64{}, NodeDown: map[string]int64{}}, targetMap: map[string]*TargetFlow{}}
			clients[ip] = c
		}
		switch f[0] {
		case "lease":
			if c.mac != "" && c.mac != f[2] {
				c.conflict = true
			}
			c.mac = f[2]
			if f[3] != "*" {
				c.Name = f[3]
			}
		case "neigh":
			c.neigh = f[2]
			c.nstate = f[3]
		case "byte":
			setName := f[1]
			if strings.HasPrefix(setName, "up_") || strings.HasPrefix(setName, "dn_") {
				setZone := setName[3:]
				if setZone != "" && setZone != z && z != "LAN" {
					continue
				}
			} else if leg := map[byte]string{20: "20", 52: "50", 60: "60"}[b[2]]; leg != "" && leg != strings.TrimLeft(setName, "updn") {
				continue
			}
			num, e := strconv.ParseInt(f[3], 10, 64)
			if e != nil || num < 0 {
				continue
			}
			c.counter = true
			if strings.HasPrefix(f[1], "up") {
				c.rawUp = num
			} else {
				c.rawDown = num
			}
		case "link":
			if len(f) >= 6 {
				c.Links++
				group := strings.TrimSpace(f[3])
				action := strings.TrimSpace(f[4])
				node := strings.TrimSpace(f[5])
				if node == "" || node == "UNKNOWN" {
					node = action
				}
				c.Nodes[node]++
				c.Routes[group+" → "+node]++
				if len(f) >= 8 {
					var u, d int64
					if v, err := strconv.ParseInt(strings.TrimSpace(f[6]), 10, 64); err == nil && v > 0 {
						u = v
						c.NodeUp[node] += v
					}
					if v, err := strconv.ParseInt(strings.TrimSpace(f[7]), 10, 64); err == nil && v > 0 {
						d = v
						c.NodeDown[node] += v
					}
					if len(f) >= 12 {
						dstIP := strings.TrimSpace(f[8])
						dstPort, _ := strconv.Atoi(strings.TrimSpace(f[9]))
						host := strings.ToLower(strings.TrimSpace(f[10]))
						proto := strings.ToUpper(strings.TrimSpace(f[11]))
						if proto != "UDP" {
							proto = "TCP"
						}
						if !threat.IsPublicIPv4(dstIP) {
							dstIP = ""
						}
						if dstIP == "" && len(f) > 12 && f[8] == "" {
							dstIP = origins[ip+"|"+f[12]+"|"+strings.ToLower(proto)+"|"+f[9]]
						}
						if dstIP != "" || host != "" {
							key := dstIP + "|" + host + "|" + strconv.Itoa(dstPort) + "|" + proto
							if dstIP != "" {
								key = dstIP + "|" + strconv.Itoa(dstPort) + "|" + proto
							}
							tf := c.targetMap[key]
							if tf == nil {
								tf = &TargetFlow{DstIP: dstIP, DstPort: dstPort, Proto: proto, Host: host}
								c.targetMap[key] = tf
							}
							if tf.Host == "" && host != "" {
								tf.Host = host
							}
							switch action {
							case "PROXY", "DIRECT", "REJECT":
								if tf.Route != "" && tf.Route != action {
									tf.Route = "MIXED"
								} else {
									tf.Route = action
								}
							}
							tf.linkTx += u
							tf.linkRx += d
							tf.links++
							tf.TxBytes = max(tf.TxBytes, tf.linkTx)
							tf.RxBytes = max(tf.RxBytes, tf.linkRx)
							tf.Hits = max(tf.Hits, tf.links)
						}
					}
				}
			} else if len(f) == 5 {
				c.Links++
				c.Nodes[f[4]]++
				c.Routes[f[3]+" · "+f[4]+" / "+f[2]]++
			}
		case "flow":
			if len(f) >= 8 {
				dstIP := strings.TrimSpace(f[2])
				if !threat.IsPublicIPv4(dstIP) {
					continue
				}
				dstPort, _ := strconv.Atoi(strings.TrimSpace(f[3]))
				proto := strings.ToUpper(strings.TrimSpace(f[4]))
				if proto != "UDP" {
					proto = "TCP"
				}
				tx, _ := strconv.ParseInt(strings.TrimSpace(f[5]), 10, 64)
				rx, _ := strconv.ParseInt(strings.TrimSpace(f[6]), 10, 64)
				hits, _ := strconv.ParseInt(strings.TrimSpace(f[7]), 10, 64)
				if hits <= 0 {
					hits = 1
				}
				key := dstIP + "|" + strconv.Itoa(dstPort) + "|" + proto
				tf := c.targetMap[key]
				if tf == nil {
					tf = &TargetFlow{DstIP: dstIP, DstPort: dstPort, Proto: proto}
					c.targetMap[key] = tf
				}
				if tx > tf.TxBytes {
					tf.TxBytes = tx
				}
				if rx > tf.RxBytes {
					tf.RxBytes = rx
				}
				if hits > tf.Hits {
					tf.Hits = hits
				}
			}
		}
	}
	seen := map[string]bool{}
	for _, c := range clients {
		if c.mac == "" && c.neigh != "" {
			expected := map[string]string{"Direct": "wl0.1", "Proxy": "wl1.1", "Game": "wl1.2"}[c.Zone]
			if expected != "" {
				if wifi[c.neigh] == expected {
					c.mac = c.neigh
				}
			} else if wifi[c.neigh] != "" {
				c.mac = c.neigh
			}
		}
		if c.mac == "" || c.conflict || (c.neigh != "" && c.mac != c.neigh) {
			s.Unmatched++
			continue
		}
		id := fmt.Sprintf("%x", sha256.Sum256([]byte(salt+"|"+c.Zone+"|"+c.mac)))[:12]
		if seen[id] {
			for i, d := range s.Devices {
				if d.ID == id {
					s.Devices[i].Known = false
					s.Devices[i].State = "地址冲突"
				}
			}
			s.Unmatched++
			continue
		}
		seen[id] = true
		c.Known = true
		c.ID = id
		if c.Name == "" {
			c.Name = "终端 " + id[:5]
		}
		c.Wifi = wifi[c.mac]
		switch {
		case c.Wifi != "":
			c.State = "无线关联"
		case c.nstate == "REACHABLE":
			c.State = "近期可达"
		case c.Links > 0:
			c.State = "代理活跃"
		default:
			c.State = "仅有租约"
		}
		c.Measured = c.counter
		if len(c.targetMap) > 0 {
			c.Targets = make([]TargetFlow, 0, len(c.targetMap))
			for _, tf := range c.targetMap {
				c.Targets = append(c.Targets, *tf)
			}
			sort.Slice(c.Targets, func(i, j int) bool {
				ti := c.Targets[i].TxBytes + c.Targets[i].RxBytes
				tj := c.Targets[j].TxBytes + c.Targets[j].RxBytes
				if ti != tj {
					return ti > tj
				}
				return c.Targets[i].Hits > c.Targets[j].Hits
			})
			if len(c.Targets) > 64 {
				c.Targets = c.Targets[:64]
			}
		}
		s.Devices = append(s.Devices, c.Device)
	}
	sort.Slice(s.Devices, func(i, j int) bool { return s.Devices[i].IP < s.Devices[j].IP })
	return s
}
func Diff(old Snapshot, cur *Snapshot) []store.Interval {
	dt := cur.Stamp - old.Stamp
	var out []store.Interval
	for i := range cur.Devices {
		d := &cur.Devices[i]
		d.Sec = 0
		if !d.Known || !d.Measured || dt <= 0 || dt > 90 {
			continue
		}
		for _, p := range old.Devices {
			if p.ID != d.ID || !p.Measured || !p.Known || p.IP != d.IP || p.rawUp > d.rawUp || p.rawDown > d.rawDown {
				continue
			}
			d.Sec = dt
			d.Up = d.rawUp - p.rawUp
			d.Down = d.rawDown - p.rawDown
			if d.Up+d.Down > 0 && d.State == "仅有租约" {
				d.State = "有流量"
			}
			out = append(out, store.Interval{Tag: d.ID, Stamp: cur.Stamp, Zone: d.Zone, Sec: dt, Up: d.Up, Down: d.Down, Links: d.Links})
		}
	}
	return out
}
