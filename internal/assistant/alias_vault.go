package assistant

import (
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// aliasVault maintains a request-scoped, memory-only bidirectional mapping between
// real local identifiers (device names, OpenClash proxy groups/nodes, target IP:port/hosts)
// and A03-safe deterministic placeholders ([[DEV_1]], [[NODE_1]], [[GRP_1]], [[DST_1]]).
// Outbound payloads contain ONLY placeholders; cloud answers are restored locally before display.
type aliasVault struct {
	devByTag    map[string]string // tag -> [[DEV_k]]
	devByLower  map[string]string // lower(name) -> [[DEV_k]]
	grpByLower  map[string]string // lower(group) -> [[GRP_k]]
	nodeByLower map[string]string // lower(node) -> [[NODE_k]]
	dstByKey    map[string]string // ip|port|host -> [[DST_k]]

	maskEntries []maskEntry       // sorted longest-first during MaskText
	restoreMap  map[string]string // "DEV_1" -> "MyPhone"

	devSeq  int
	grpSeq  int
	nodeSeq int
	dstSeq  int
}

type maskEntry struct {
	raw   string
	token string
}

var (
	rePlaceholderWrap = regexp.MustCompile(`\[\[((?:DEV|NODE|GRP|DST)_[0-9]+)\]\]`)
	reRestoreAny      = regexp.MustCompile(`\[\[((?:DEV|NODE|GRP|DST)_[0-9]+)\]\]|\[((?:DEV|NODE|GRP|DST)_[0-9]+)\]|\b((?:DEV|NODE|GRP|DST)_[0-9]+)\b`)
)

func newAliasVault() *aliasVault {
	return &aliasVault{
		devByTag:    map[string]string{},
		devByLower:  map[string]string{},
		grpByLower:  map[string]string{},
		nodeByLower: map[string]string{},
		dstByKey:    map[string]string{},
		restoreMap:  map[string]string{},
	}
}

func (v *aliasVault) addMask(raw, token string) {
	r := strings.TrimSpace(raw)
	if len(r) < 2 {
		return
	}
	v.maskEntries = append(v.maskEntries, maskEntry{raw: r, token: token})
}

func cleanDeviceShortName(full string) string {
	s := strings.TrimSpace(strings.Split(full, " · ")[0])
	if s == "" {
		return strings.TrimSpace(full)
	}
	return s
}

func (v *aliasVault) RegisterDevice(tag, fullLabel string) string {
	tag = strings.TrimSpace(tag)
	short := cleanDeviceShortName(fullLabel)
	if tag != "" {
		if tok, ok := v.devByTag[tag]; ok {
			if short != "" {
				v.addMask(short, tok)
				v.addMask(fullLabel, tok)
			}
			return tok
		}
	}
	low := strings.ToLower(short)
	if low != "" {
		if tok, ok := v.devByLower[low]; ok {
			if tag != "" {
				v.devByTag[tag] = tok
				v.addMask(tag, tok)
			}
			return tok
		}
	}
	v.devSeq++
	id := fmt.Sprintf("DEV_%d", v.devSeq)
	tok := "[[" + id + "]]"
	display := short
	if display == "" {
		if len(tag) >= 5 {
			display = "设备 " + tag[:5]
		} else if tag != "" {
			display = tag
		} else {
			display = "未知设备"
		}
	}
	v.restoreMap[id] = display
	if tag != "" {
		v.devByTag[tag] = tok
		v.addMask(tag, tok)
	}
	if low != "" {
		v.devByLower[low] = tok
		v.addMask(short, tok)
		if fullLabel != "" && fullLabel != short {
			v.addMask(fullLabel, tok)
		}
	}
	return tok
}

func isPublicRouteWord(s string) bool {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "", "DIRECT", "REJECT", "PROXY", "MIXED", "UNKNOWN", "GLOBAL", "OTHER", "AUTO", "FALLBACK", "LAN", "WAN", "GAME":
		return true
	}
	return false
}

func (v *aliasVault) RegisterGroup(group string) string {
	g := strings.TrimSpace(group)
	if isPublicRouteWord(g) {
		return g
	}
	low := strings.ToLower(g)
	if tok, ok := v.grpByLower[low]; ok {
		return tok
	}
	v.grpSeq++
	id := fmt.Sprintf("GRP_%d", v.grpSeq)
	tok := "[[" + id + "]]"
	v.grpByLower[low] = tok
	v.restoreMap[id] = g
	v.addMask(g, tok)
	return tok
}

func (v *aliasVault) RegisterNode(node string) string {
	n := strings.TrimSpace(node)
	if isPublicRouteWord(n) {
		return n
	}
	low := strings.ToLower(n)
	if tok, ok := v.nodeByLower[low]; ok {
		return tok
	}
	v.nodeSeq++
	id := fmt.Sprintf("NODE_%d", v.nodeSeq)
	tok := "[[" + id + "]]"
	v.nodeByLower[low] = tok
	v.restoreMap[id] = n
	v.addMask(n, tok)
	return tok
}

func (v *aliasVault) RegisterTarget(ip string, port int, host string) string {
	ip = strings.TrimSpace(ip)
	host = strings.TrimSpace(host)
	if ip == "" && host == "" {
		return ""
	}
	if ip != "" {
		if _, err := netip.ParseAddr(ip); err != nil {
			ip = ""
		}
	}
	if ip == "" && host == "" {
		return ""
	}
	key := fmt.Sprintf("%s|%d|%s", ip, port, strings.ToLower(host))
	if tok, ok := v.dstByKey[key]; ok {
		return tok
	}
	v.dstSeq++
	id := fmt.Sprintf("DST_%d", v.dstSeq)
	tok := "[[" + id + "]]"
	v.dstByKey[key] = tok

	display := ip
	if display != "" && port > 0 && port <= 65535 {
		display = fmt.Sprintf("%s:%d", display, port)
	}
	if host != "" {
		if display != "" {
			display += " (" + host + ")"
		} else {
			display = host
		}
	}
	v.restoreMap[id] = display
	if ip != "" && port > 0 && port <= 65535 {
		v.addMask(fmt.Sprintf("%s:%d", ip, port), tok)
	}
	if ip != "" {
		v.addMask(ip, tok)
	}
	if host != "" {
		v.addMask(host, tok)
	}
	return tok
}

// MaskText replaces all registered local entities with their reversible placeholders,
// then runs privacy scrubbing while protecting placeholders via printable ASCII sentinels.
func (v *aliasVault) MaskText(q string) string {
	if strings.TrimSpace(q) == "" {
		return ""
	}
	entries := append([]maskEntry(nil), v.maskEntries...)
	sort.Slice(entries, func(i, j int) bool {
		return len(entries[i].raw) > len(entries[j].raw)
	})
	seen := map[string]bool{}
	for _, e := range entries {
		low := strings.ToLower(e.raw)
		if seen[low] {
			continue
		}
		seen[low] = true
		if strings.Contains(strings.ToLower(q), low) {
			q = regexp.MustCompile("(?i)"+regexp.QuoteMeta(e.raw)).ReplaceAllString(q, e.token)
		}
	}

	var shields []string
	q = rePlaceholderWrap.ReplaceAllStringFunc(q, func(m string) string {
		idx := len(shields)
		shields = append(shields, m)
		return fmt.Sprintf("NMTOKX%dX", idx)
	})

	q = strings.NewReplacer("密码怎么改", "如何更换凭据", "修改密码", "更换凭据", "如何改密码", "如何更换凭据", "忘记密码", "忘记凭据").Replace(q)
	q = privateField.ReplaceAllString(q, "[隐去]")
	q = privateText.ReplaceAllString(ScrubLogText(q), "[隐去]")
	q = strings.NewReplacer("链接了", "连接了", "啥", "什么", "咋", "怎么", "有没有", "是否有", "我家", "家庭网络", "是不是", "是否", "有没有可能", "是否可能").Replace(q)
	q = asciiWord.ReplaceAllStringFunc(q, func(w string) string {
		if strings.HasPrefix(w, "NMTOKX") && strings.HasSuffix(w, "X") {
			return w
		}
		lw := strings.ToLower(w)
		switch lw {
		case "ipv4", "ipv6", "dhcpv6", "nat64", "wifi6", "wifi6e", "wifi7", "wi-fi6", "wi-fi7", "hysteria2", "ed25519", "sha256", "aarch64", "x86_64", "arm64", "base64", "http2", "http3", "h264", "h265", "r4s", "ps5", "s01", "s02", "d02", "d04", "d05", "p02":
			return w
		}
		hasDigit := false
		for i := 0; i < len(w); i++ {
			if w[i] >= '0' && w[i] <= '9' {
				hasDigit = true
				break
			}
		}
		if (hasDigit && len(w) >= 8) || len(w) >= 20 {
			return "[隐去]"
		}
		return w
	})

	for i, orig := range shields {
		q = strings.ReplaceAll(q, fmt.Sprintf("NMTOKX%dX", i), orig)
	}
	return strings.TrimSpace(q)
}

func (v *aliasVault) RestoreText(s string) string {
	if v == nil || len(v.restoreMap) == 0 || s == "" {
		return s
	}
	return reRestoreAny.ReplaceAllStringFunc(s, func(m string) string {
		sub := reRestoreAny.FindStringSubmatch(m)
		id := ""
		for i := 1; i < len(sub); i++ {
			if sub[i] != "" {
				id = sub[i]
				break
			}
		}
		if real, ok := v.restoreMap[id]; ok && real != "" {
			return real
		}
		return m
	})
}

func (v *aliasVault) RestoreAnswer(a StructuredAnswer) StructuredAnswer {
	if v == nil || len(v.restoreMap) == 0 {
		return a
	}
	out := a
	out.Summary = v.RestoreText(a.Summary)
	out.NextCheck = v.RestoreText(a.NextCheck)
	out.Limitations = v.RestoreText(a.Limitations)
	if len(a.Alternatives) > 0 {
		out.Alternatives = make([]string, len(a.Alternatives))
		for i, alt := range a.Alternatives {
			out.Alternatives[i] = v.RestoreText(alt)
		}
	}
	return out
}

func (v *aliasVault) PopulateFromLive(lc LiveContext, labels map[string]string) {
	// Register live snapshot devices first (sorted by activity/24h traffic so DEV_1 is most active)
	for _, d := range lc.Devices {
		name := d.Name
		if lbl := labels[d.Tag]; lbl != "" {
			name = lbl
		}
		v.RegisterDevice(d.Tag, name)
		if d.TopNode != "" {
			v.RegisterNode(d.TopNode)
		}
		nodeNames := make([]string, 0, len(d.Nodes))
		for nk := range d.Nodes {
			nodeNames = append(nodeNames, nk)
		}
		sort.Strings(nodeNames)
		for _, nk := range nodeNames {
			v.RegisterNode(nk)
		}
		for _, t := range d.TopTargets {
			v.RegisterTarget(t.IP, t.Port, t.Host)
		}
	}
	// Register any additional known devices from DeviceLabels deterministically
	if len(labels) > 0 {
		tags := make([]string, 0, len(labels))
		for tag := range labels {
			tags = append(tags, tag)
		}
		sort.Strings(tags)
		for _, tag := range tags {
			v.RegisterDevice(tag, labels[tag])
		}
	}
	// Register OpenClash proxy groups and active nodes
	for _, p := range lc.Proxies {
		v.RegisterGroup(p.Group)
		v.RegisterNode(p.Now)
	}
	// Register recent incident devices & targets
	for _, inc := range lc.RecentIncidents {
		if inc.DeviceTag != "" && isDeviceTag(inc.DeviceTag) {
			lbl := inc.DeviceName
			if l := labels[inc.DeviceTag]; l != "" {
				lbl = l
			}
			v.RegisterDevice(inc.DeviceTag, lbl)
		}
		if inc.TargetIP != "" || inc.TargetHost != "" {
			v.RegisterTarget(inc.TargetIP, inc.TargetPort, inc.TargetHost)
		}
	}
}

// BuildNetworkSnapshot builds a rich, strictly A03-clean JSON-ready telemetry object
// using reversible placeholders ([[DEV_k]], [[GRP_k]], [[NODE_k]], [[DST_k]]).
func (v *aliasVault) BuildNetworkSnapshot(lc LiveContext) map[string]any {
	m := map[string]any{
		"snapshot_fresh": lc.SnapshotFresh,
		"online_devices": lc.OnlineDevices,
		"zones":          lc.ZoneCounts,
		"openclash_ok":   lc.CoreOK,
		"services_ok":    lc.ServicesOK,
	}

	router := map[string]any{}
	if lc.HasCPU {
		router["cpu_pct"] = round2(lc.CPUCurPct)
	}
	if lc.HasTemp {
		router["temp_c"] = round2(lc.TempCurC)
	}
	if lc.HasMem {
		router["mem_used_pct"] = round2(lc.MemUsedPct)
		router["mem_used_gb"] = round2(lc.MemUsedGiB)
		router["mem_total_gb"] = round2(lc.MemTotalGiB)
	}
	if lc.HasStorage {
		router["storage_ok"] = lc.StorageOK
		router["storage_free_gb"] = round2(lc.StorageFreeGiB)
	}
	if lc.RouterUptimeS > 0 {
		router["uptime_hours"] = round2(float64(lc.RouterUptimeS) / 3600.0)
	}
	if lc.ThreatReady {
		router["threat_intel_feeds"] = lc.ThreatSources
		router["threat_intel_iocs"] = lc.ThreatTotalIOCs
	}
	if len(router) > 0 {
		m["router"] = router
	}

	if lc.HasWAN || lc.HasQueue {
		wan := map[string]any{}
		if lc.HasWAN {
			wan["down_kbps"] = round2(lc.DownNowKbps)
			wan["up_kbps"] = round2(lc.UpNowKbps)
			wan["up_peak_1h_kbps"] = round2(lc.UpPeakKbps)
			wan["upload_util_pct"] = round2(lc.UploadUtilPct)
		}
		if lc.HasQueue {
			wan["cake_drops"] = lc.QueueDrops
			wan["cake_overlimits"] = lc.QueueOverlimits
			wan["cake_max_backlog"] = lc.QueueMaxBacklog
			wan["connections"] = lc.CTCurrent
			wan["connections_limit"] = lc.CTLimit
		}
		m["wan"] = wan
	}

	if lc.HasProbes {
		probes := map[string]any{
			"domestic_ms":        lc.CNLatestMS,
			"domestic_1h_med_ms": math.Round(lc.CNMedianMS),
			"domestic_fails":     lc.CNFailures,
			"overseas_ms":        lc.GlobalLatestMS,
			"overseas_1h_med_ms": math.Round(lc.GlobalMedianMS),
			"overseas_fails":     lc.GlobalFailures,
		}
		m["probes"] = probes
	}

	if len(lc.Proxies) > 0 {
		groups := make([]map[string]any, 0, len(lc.Proxies))
		for i, p := range lc.Proxies {
			if i >= 16 {
				break
			}
			item := map[string]any{
				"group": v.RegisterGroup(p.Group),
				"node":  v.RegisterNode(p.Now),
			}
			if p.Delay > 0 {
				item["delay_ms"] = p.Delay
			}
			groups = append(groups, item)
		}
		m["proxy_groups"] = groups
	}

	if len(lc.Devices) > 0 {
		devs := make([]map[string]any, 0, len(lc.Devices))
		for i, d := range lc.Devices {
			if i >= 12 {
				break
			}
			dm := map[string]any{
				"id":        v.RegisterDevice(d.Tag, d.Name),
				"zone":      d.Zone,
				"state":     d.State,
				"up_24h_mb": round2(float64(d.Up24hBytes) / 1e6),
				"dn_24h_mb": round2(float64(d.Down24hBytes) / 1e6),
			}
			if d.UpBytesNow > 0 || d.DownBytesNow > 0 {
				dm["up_recent_kb"] = round2(float64(d.UpBytesNow) / 1e3)
				dm["dn_recent_kb"] = round2(float64(d.DownBytesNow) / 1e3)
			}
			if d.Links > 0 {
				dm["active_links"] = d.Links
			}
			if len(d.Nodes) > 0 {
				nodes := map[string]int{}
				for nk, cnt := range d.Nodes {
					nodes[v.RegisterNode(nk)] += cnt
				}
				dm["nodes"] = nodes
			}
			if len(d.TopServices) > 0 {
				dm["services"] = d.TopServices
			}
			if len(d.TopTargets) > 0 {
				tgts := make([]map[string]any, 0, len(d.TopTargets))
				for j, t := range d.TopTargets {
					if j >= 4 {
						break
					}
					tok := v.RegisterTarget(t.IP, t.Port, t.Host)
					if tok == "" {
						continue
					}
					tm := map[string]any{
						"id":    tok,
						"port":  t.Port,
						"proto": t.Proto,
					}
					if t.Vendor != "" {
						tm["service"] = t.Vendor
					}
					if t.Route != "" {
						tm["route"] = t.Route
					}
					if t.TxBytes > 0 {
						tm["up_mb"] = round2(float64(t.TxBytes) / 1e6)
					}
					if t.RxBytes > 0 {
						tm["dn_mb"] = round2(float64(t.RxBytes) / 1e6)
					}
					if t.Hits > 0 {
						tm["hits"] = t.Hits
					}
					if t.Threat > 0 {
						tm["threat_hits"] = t.Threat
					}
					tgts = append(tgts, tm)
				}
				if len(tgts) > 0 {
					dm["top_targets"] = tgts
				}
			}
			devs = append(devs, dm)
		}
		m["devices"] = devs
	}

	if len(lc.RecentIncidents) > 0 {
		alerts := make([]map[string]any, 0, len(lc.RecentIncidents))
		for i, inc := range lc.RecentIncidents {
			if i >= 8 {
				break
			}
			am := map[string]any{
				"time":     inc.TimeHM,
				"rule":     inc.RuleID,
				"severity": inc.Severity,
				"status":   inc.Status,
			}
			if inc.UserLabel != "" {
				am["reviewed"] = inc.UserLabel
			}
			if inc.DeviceTag != "" && isDeviceTag(inc.DeviceTag) {
				am["device"] = v.RegisterDevice(inc.DeviceTag, inc.DeviceName)
			} else if inc.DeviceTag != "" {
				am["subject"] = inc.DeviceTag
			}
			if inc.TargetIP != "" || inc.TargetHost != "" {
				am["target"] = v.RegisterTarget(inc.TargetIP, inc.TargetPort, inc.TargetHost)
				if inc.TargetPort > 0 {
					am["port"] = inc.TargetPort
				}
				if inc.Route != "" {
					am["route"] = inc.Route
				}
			}
			if inc.Summary != "" {
				am["summary"] = v.MaskText(inc.Summary)
			}
			alerts = append(alerts, am)
		}
		m["recent_alerts_24h"] = alerts
	}
	if len(lc.AlertsByRule24h) > 0 {
		m["alerts_by_rule_24h"] = lc.AlertsByRule24h
	}
	return m
}
