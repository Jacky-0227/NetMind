package daemon

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"netmind/internal/assistant"
	"netmind/internal/threat"
)

func (d *Daemon) uploadCapacityMbps() float64 {
	var ref struct {
		Up float64 `json:"capacity_mbps"`
	}
	if b, err := os.ReadFile("/etc/netmind/capacity.json"); err == nil && json.Unmarshal(b, &ref) == nil && ref.Up > 0 {
		return ref.Up
	}
	return 58.0 // R4S CAKE eth0 default shaping bandwidth
}

// LiveAssistantContext builds a strictly desensitized real-time snapshot from RAM
// plus lightweight SQLite summary counts (zero SD writes).
func (d *Daemon) LiveAssistantContext(ctx context.Context) assistant.LiveContext {
	now := time.Now().UTC().Unix()
	lc := assistant.LiveContext{
		ServiceUptimeS:  int64(time.Since(d.startedAt).Seconds()),
		UploadCapMbps:   d.uploadCapacityMbps(),
		CNLatestMS:      -1,
		GlobalLatestMS:  -1,
		ZoneCounts:      map[string]int{},
		AlertsByRule24h: map[string]int{},
	}

	if up, err := d.collector.ReadUptime(); err == nil && up > 0 {
		lc.RouterUptimeS = int64(up)
		lc.HasLive = true
	}
	if rss := readSelfRSSMiB(); rss != nil {
		lc.ProcessRSSMiB = *rss
		lc.HasProcessRSS = true
	}

	// Live RAM ring report (0 SD I/O)
	if d.ring != nil && d.ring.HasData() {
		lc.HasLive = true
		rep := d.ring.BuildLiveReport(d.cfg.Location)
		h := rep.Health
		if h.CurrentMemAvailGiB != nil {
			lc.HasMem = true
			lc.MemAvailGiB = *h.CurrentMemAvailGiB
			if h.MinMemAvailGiB != nil {
				lc.MinMemAvailGiB = *h.MinMemAvailGiB
			} else {
				lc.MinMemAvailGiB = lc.MemAvailGiB
			}
			if h.MemTotalGiB != nil && *h.MemTotalGiB > 0 {
				lc.MemTotalGiB = *h.MemTotalGiB
				if h.CurrentMemUsedGiB != nil {
					lc.MemUsedGiB = *h.CurrentMemUsedGiB
				}
				if h.CurrentMemUsedPct != nil {
					lc.MemUsedPct = *h.CurrentMemUsedPct
				}
			}
		} else if h.MinMemAvailGiB != nil {
			lc.HasMem = true
			lc.MemAvailGiB = *h.MinMemAvailGiB
			lc.MinMemAvailGiB = *h.MinMemAvailGiB
		}
		if h.CurrentCPUPct != nil || h.CPUMeanPct != nil {
			lc.HasCPU = true
			if h.CurrentCPUPct != nil {
				lc.CPUCurPct = *h.CurrentCPUPct
			} else if h.CPUMeanPct != nil {
				lc.CPUCurPct = *h.CPUMeanPct
			}
			if h.CPUMeanPct != nil {
				lc.CPUMeanPct = *h.CPUMeanPct
			}
			if h.CPUP95Pct != nil {
				lc.CPUP95Pct = *h.CPUP95Pct
			}
		}
		if h.CurrentTempC != nil || h.MaxTempC != nil {
			lc.HasTemp = true
			if h.CurrentTempC != nil {
				lc.TempCurC = *h.CurrentTempC
			} else if h.MaxTempC != nil {
				lc.TempCurC = *h.MaxTempC
			}
			if h.MaxTempC != nil {
				lc.TempMaxC = *h.MaxTempC
			}
		}

		// WAN real-time & 1h average speed
		for i := range rep.Interfaces {
			is := &rep.Interfaces[i]
			if is.Meta.Ifname != "eth0" {
				continue
			}
			lc.HasWAN = true
			lc.DownAvgKbps = is.DownAvgKbps
			lc.UpAvgKbps = is.UpAvgKbps
			lc.UpPeakKbps = is.UpPeakKbps
			for j := len(is.Series) - 1; j >= 0; j-- {
				pt := is.Series[j]
				if pt.Valid && pt.DownKbps != nil && pt.UpKbps != nil {
					lc.DownNowKbps = *pt.DownKbps
					lc.UpNowKbps = *pt.UpKbps
					break
				}
			}
			if lc.UploadCapMbps > 0 {
				lc.UploadUtilPct = math.Min(100.0, (lc.UpNowKbps/(lc.UploadCapMbps*1000.0))*100.0)
			}
			break
		}

		// Queues & conntrack
		if len(rep.Queues.Interfaces) > 0 || rep.Queues.CTMax != nil {
			lc.HasQueue = true
			lc.CTLimit = rep.Queues.CTLimit
			for _, qi := range rep.Queues.Interfaces {
				lc.QueueDrops += qi.DropsDelta
				lc.QueueOverlimits += qi.OverlimitsDelta
				if qi.MaxBacklogPkts > lc.QueueMaxBacklog {
					lc.QueueMaxBacklog = qi.MaxBacklogPkts
				}
			}
			if rep.Queues.CTMin != nil {
				lc.CTMin = *rep.Queues.CTMin
			}
			if rep.Queues.CTMax != nil {
				lc.CTMax = *rep.Queues.CTMax
			}
			if ctNow, ctMax := d.collector.ReadConntrack(); ctNow != nil {
				lc.CTCurrent = *ctNow
				if ctMax > 0 {
					lc.CTLimit = ctMax
				}
			} else {
				lc.CTCurrent = lc.CTMax
			}
		}
	}

	// If ring didn't have a fresh MemTotal yet (e.g. immediately after boot), read directly once.
	if !lc.HasMem {
		if hr, err := d.collector.SampleHealth(); err == nil && hr.MemAvailableKiB != nil {
			lc.HasLive = true
			lc.HasMem = true
			lc.MemAvailGiB = float64(*hr.MemAvailableKiB) / 1048576.0
			lc.MinMemAvailGiB = lc.MemAvailGiB
			if hr.MemTotalKiB != nil && *hr.MemTotalKiB > 0 {
				lc.MemTotalGiB = float64(*hr.MemTotalKiB) / 1048576.0
				used := *hr.MemTotalKiB - *hr.MemAvailableKiB
				if used < 0 {
					used = 0
				}
				lc.MemUsedGiB = float64(used) / 1048576.0
				lc.MemUsedPct = float64(used) * 100.0 / float64(*hr.MemTotalKiB)
			}
		}
	}

	// Storage health
	ok, _ := d.IsStorageHealthy()
	d.mu.RLock()
	dh := d.storageStatus
	st := d.st
	snap := d.obs.snapshot
	rawProbes := make([]struct {
		Path  string
		Stamp int64
		MS    int64
	}, 0, len(d.obs.probes))
	for _, p := range d.obs.probes {
		rawProbes = append(rawProbes, struct {
			Path  string
			Stamp int64
			MS    int64
		}{p.Path, p.Stamp, p.MS})
	}
	d.mu.RUnlock()

	if dh.TotalBytes > 0 {
		lc.HasLive = true
		lc.HasStorage = true
		lc.StorageOK = ok
		lc.StorageFreeGiB = float64(dh.FreeBytes) / 1073741824.0
		lc.StorageUsedPct = math.Max(0, 100.0-dh.FreePct)
		lc.DataDirMiB = float64(dh.DataDirBytes) / 1048576.0
		lc.StorageBudgetMiB = dh.MaxDataBudgetBytes / 1048576
		if lc.StorageBudgetMiB <= 0 {
			lc.StorageBudgetMiB = d.cfg.Storage.MaxDataBudgetMiB
		}
		if st != nil {
			lc.DBMiB = float64(st.FileSizeBytes()) / 1048576.0
		}
	}

	// Online devices & top uploader
	lc.SnapshotFresh = snap.Stamp > 0 && now-snap.Stamp <= 90
	lc.CoreOK = snap.Core
	lc.APOK = snap.AP
	lc.ServicesOK = snap.Services
	var totalUp int64
	var topUp int64
	for _, dev := range snap.Devices {
		if !dev.Known {
			continue
		}
		lc.OnlineDevices++
		if dev.Zone == "Proxy" {
			if lc.ProxyRoutes == nil {
				lc.ProxyRoutes = map[string]int{}
			}
			for _, t := range dev.Targets {
				switch t.Route {
				case "DIRECT", "PROXY", "REJECT", "MIXED":
					lc.ProxyRoutes[t.Route]++
				default:
					lc.ProxyRoutes["unknown"]++
				}
			}
		}
		if dev.Zone != "" {
			lc.ZoneCounts[dev.Zone]++
		}
		if dev.Up+dev.Down > 0 || dev.Links > 0 {
			lc.ActiveDevices++
		}
		if dev.Sec > 0 && dev.Up > 0 {
			totalUp += dev.Up
			if dev.Up > topUp {
				topUp = dev.Up
				lc.TopDeviceTag = dev.ID
				lc.TopDeviceZone = dev.Zone
				lc.TopDeviceUpBytes = dev.Up
				lc.TopDeviceSec = dev.Sec
				lc.TopDeviceLinks = dev.Links
			}
		}
	}
	if totalUp > 0 && topUp > 0 {
		lc.TopDeviceSharePct = float64(topUp) * 100.0 / float64(totalUp)
	}
	if lc.OnlineDevices > 0 {
		lc.HasLive = true
	}

	// Probes (latest + 1h median)
	var cnMS, glMS []int64
	for _, p := range rawProbes {
		if p.Stamp < now-3600 {
			continue
		}
		lc.HasProbes = true
		if p.Path == "国内 HTTPS" {
			if p.MS >= 0 {
				lc.CNLatestMS = p.MS
				cnMS = append(cnMS, p.MS)
			} else {
				lc.CNFailures++
			}
		} else if p.Path == "境外 HTTPS" {
			if p.MS >= 0 {
				lc.GlobalLatestMS = p.MS
				glMS = append(glMS, p.MS)
			} else {
				lc.GlobalFailures++
			}
		}
	}
	// Fallback to the very last probe regardless of 1h cutoff so UI/Q&A shows latest known measurement.
	if lc.CNLatestMS < 0 || lc.GlobalLatestMS < 0 {
		for i := len(rawProbes) - 1; i >= 0; i-- {
			p := rawProbes[i]
			if p.Path == "国内 HTTPS" && lc.CNLatestMS < 0 && p.MS >= 0 {
				lc.CNLatestMS = p.MS
				lc.HasProbes = true
			}
			if p.Path == "境外 HTTPS" && lc.GlobalLatestMS < 0 && p.MS >= 0 {
				lc.GlobalLatestMS = p.MS
				lc.HasProbes = true
			}
		}
	}
	if len(cnMS) > 0 {
		sort.Slice(cnMS, func(i, j int) bool { return cnMS[i] < cnMS[j] })
		lc.CNMedianMS = float64(cnMS[(len(cnMS)-1)/2]+cnMS[len(cnMS)/2]) / 2.0
	}
	if len(glMS) > 0 {
		sort.Slice(glMS, func(i, j int) bool { return glMS[i] < glMS[j] })
		lc.GlobalMedianMS = float64(glMS[(len(glMS)-1)/2]+glMS[len(glMS)/2]) / 2.0
	}

	// Populate rich local-only device, OpenClash proxy, threat intel, and recent incident snapshots
	// for reversible aliasing in the AI assistant (zero flash/SD writes).
	if d.intel != nil {
		ts := d.intel.Status()
		lc.ThreatReady = ts.Ready
		lc.ThreatSources = ts.SourceCount
		lc.ThreatTotalIOCs = ts.TotalCount
	}
	for _, p := range snap.Proxies {
		lc.Proxies = append(lc.Proxies, assistant.LiveProxySnapshot{
			Group: p.Group,
			Type:  p.Type,
			Now:   p.Now,
			Delay: p.Delay,
		})
	}
	usage24h := map[string][2]int64{}
	if st != nil {
		if rows, uerr := st.DeviceUsageBetween(ctx, now-86400, now); uerr == nil {
			for _, r := range rows {
				usage24h[r.Tag] = [2]int64{r.Up, r.Down}
			}
		}
	}
	labels := d.DeviceLabels(ctx)
	for _, dev := range snap.Devices {
		if !dev.Known {
			continue
		}
		name := dev.Name
		if l := labels[dev.ID]; l != "" {
			name = l
		}
		topNode := ""
		topNodeCnt := 0
		nodesCopy := map[string]int{}
		for nk, cnt := range dev.Nodes {
			nodesCopy[nk] = cnt
			if cnt > topNodeCnt {
				topNodeCnt = cnt
				topNode = nk
			}
		}
		svcSet := map[string]bool{}
		tgts := make([]assistant.LiveTargetBrief, 0, len(dev.Targets))
		for _, t := range dev.Targets {
			vendor := threat.ClassifyHost(t.Host)
			if vendor == "" && (t.DstPort == 500 || t.DstPort == 4500) && t.Proto == "UDP" {
				vendor = "IPsec/VoWiFi"
			}
			if vendor != "" {
				svcSet[vendor] = true
			}
			hits := 0
			if d.intel != nil && t.DstIP != "" {
				hits = len(d.intel.Lookup(t.DstIP))
			}
			tgts = append(tgts, assistant.LiveTargetBrief{
				IP:      t.DstIP,
				Port:    t.DstPort,
				Proto:   t.Proto,
				Host:    t.Host,
				Vendor:  vendor,
				Route:   t.Route,
				TxBytes: t.TxBytes,
				RxBytes: t.RxBytes,
				Hits:    t.Hits,
				Threat:  hits,
			})
		}
		sort.Slice(tgts, func(i, j int) bool {
			bi := tgts[i].TxBytes + tgts[i].RxBytes + tgts[i].Hits*1024
			bj := tgts[j].TxBytes + tgts[j].RxBytes + tgts[j].Hits*1024
			return bi > bj
		})
		if len(tgts) > 5 {
			tgts = tgts[:5]
		}
		svcs := make([]string, 0, len(svcSet))
		for s := range svcSet {
			svcs = append(svcs, s)
		}
		sort.Strings(svcs)
		if len(svcs) > 5 {
			svcs = svcs[:5]
		}
		u24 := usage24h[dev.ID]
		lc.Devices = append(lc.Devices, assistant.LiveDeviceSnapshot{
			Tag:          dev.ID,
			Name:         name,
			Zone:         dev.Zone,
			State:        dev.State,
			UpBytesNow:   dev.Up,
			DownBytesNow: dev.Down,
			SecNow:       dev.Sec,
			Up24hBytes:   u24[0],
			Down24hBytes: u24[1],
			Links:        dev.Links,
			TopNode:      topNode,
			Nodes:        nodesCopy,
			TopServices:  svcs,
			TopTargets:   tgts,
		})
	}
	sort.Slice(lc.Devices, func(i, j int) bool {
		ai := lc.Devices[i].UpBytesNow + lc.Devices[i].DownBytesNow + (lc.Devices[i].Up24hBytes+lc.Devices[i].Down24hBytes)/100 + lc.Devices[i].Links*4096
		aj := lc.Devices[j].UpBytesNow + lc.Devices[j].DownBytesNow + (lc.Devices[j].Up24hBytes+lc.Devices[j].Down24hBytes)/100 + lc.Devices[j].Links*4096
		return ai > aj
	})

	// Live incidents & 24h security alerts (distinguish real security/anomaly alerts from D01/H01 info notices)
	liveIncs, _, err := d.ListIncidents(ctx)
	if err == nil {
		topRules := map[string]bool{}
		loc := d.cfg.Location
		if loc == nil {
			loc = time.UTC
		}
		for _, inc := range liveIncs {
			if inc.UserLabel != "正常" {
				lc.UnreviewedAlerts++
			}
			if inc.EndUTCS >= now-86400 {
				lc.OpenAlerts24h++
				lc.AlertsByRule24h[inc.RuleID]++
				switch inc.RuleID {
				case "D01":
					lc.NewDeviceNotices24h++
				case "D02", "D03", "D04", "D05", "S01", "S02", "D02+S02", "P01", "P02", "Q01", "H02", "H03":
					lc.SecurityAlerts24h++
					if lc.TopDeviceTag != "" && inc.SubjectAlias == lc.TopDeviceTag {
						topRules[inc.RuleID] = true
					}
				}
				if len(lc.RecentIncidents) < 10 {
					var targetIP, targetHost, proto, route string
					var targetPort int
					var evList []struct {
						Fields map[string]any `json:"fields"`
					}
					if json.Unmarshal([]byte(inc.EvidenceJSON), &evList) == nil {
						for _, ev := range evList {
							if ip, _ := ev.Fields["dst_ip"].(string); ip != "" && targetIP == "" {
								targetIP = ip
								if p, ok := ev.Fields["dst_port"].(float64); ok {
									targetPort = int(p)
								}
								targetHost, _ = ev.Fields["host"].(string)
								proto, _ = ev.Fields["proto"].(string)
								route, _ = ev.Fields["route"].(string)
							}
						}
					}
					devName := labels[inc.SubjectAlias]
					if devName == "" && strings.Contains(inc.SubjectAlias, "HTTPS") {
						devName = inc.SubjectAlias
					}
					lc.RecentIncidents = append(lc.RecentIncidents, assistant.LiveIncidentBrief{
						ID:         inc.ID,
						RuleID:     inc.RuleID,
						Title:      inc.Title,
						Severity:   inc.Severity,
						Status:     inc.Status,
						UserLabel:  inc.UserLabel,
						DeviceTag:  inc.SubjectAlias,
						DeviceName: devName,
						TimeHM:     time.Unix(inc.EndUTCS, 0).In(loc).Format("01-02 15:04"),
						Summary:    inc.SummaryLocal,
						TargetIP:   targetIP,
						TargetPort: targetPort,
						TargetHost: targetHost,
						Proto:      proto,
						Route:      route,
					})
				}
			}
		}
		for ruleID := range topRules {
			lc.TopDeviceAlertRules = append(lc.TopDeviceAlertRules, ruleID)
		}
		sort.Strings(lc.TopDeviceAlertRules)
	}
	return lc
}

// OverviewSummary returns compact dashboard cards data for the iOS/LuCI Overview tab
// in a single zero-SD-write call.
func (d *Daemon) OverviewSummary(ctx context.Context) map[string]any {
	lc := d.LiveAssistantContext(ctx)
	topName := ""
	if lc.TopDeviceTag != "" {
		labels := d.DeviceLabels(ctx)
		topName = labels[lc.TopDeviceTag]
		if topName == "" && len(lc.TopDeviceTag) >= 5 {
			topName = "设备 " + lc.TopDeviceTag[:5]
		}
	}
	healthLevel := "normal"
	healthText := "运行正常"
	switch {
	case !lc.StorageOK && lc.HasStorage:
		healthLevel = "warn"
		healthText = "存储写保护"
	case lc.QueueDrops > 0 || lc.QueueMaxBacklog > 10:
		healthLevel = "warn"
		healthText = "队列有拥堵"
	case (lc.HasCPU && lc.CPUCurPct >= 80) || (lc.HasTemp && lc.TempCurC >= 75) || (lc.HasMem && lc.MemUsedPct >= 85):
		healthLevel = "warn"
		healthText = "负载偏高"
	}

	secLevel := "safe"
	secText := "暂无待处理"
	if lc.UnreviewedAlerts > 0 {
		secLevel = "attention"
		secText = "有待核实事件"
	}

	return map[string]any{
		"health_level":      healthLevel,
		"health_text":       healthText,
		"security_level":    secLevel,
		"security_text":     secText,
		"online_devices":    lc.OnlineDevices,
		"active_devices":    lc.ActiveDevices,
		"open_alerts_24h":   lc.OpenAlerts24h,
		"unreviewed_alerts": lc.UnreviewedAlerts,
		"upload_cap_mbps":   lc.UploadCapMbps,
		"upload_util_pct":   math.Round(lc.UploadUtilPct*10) / 10,
		"cn_probe_ms":       lc.CNLatestMS,
		"global_probe_ms":   lc.GlobalLatestMS,
		"core_ok":           lc.CoreOK,
		"top_device_name":   topName,
		"top_device_up":     lc.TopDeviceUpBytes,
	}
}

// PathLabel returns a human-readable local route label for P02 probe paths,
// enriched with the active OpenClash node when available (LOCAL ONLY, never sent to cloud AI).
func (d *Daemon) PathLabel(subject string) string {
	d.mu.RLock()
	proxies := append([]struct{ Group, Now string }{}, func() []struct{ Group, Now string } {
		out := make([]struct{ Group, Now string }, 0, len(d.obs.snapshot.Proxies))
		for _, p := range d.obs.snapshot.Proxies {
			out = append(out, struct{ Group, Now string }{p.Group, p.Now})
		}
		return out
	}()...)
	d.mu.RUnlock()

	findAny := func(hints ...string) string {
		for _, h := range hints {
			for _, p := range proxies {
				if p.Now != "" && strings.Contains(strings.ToUpper(p.Group), h) {
					return p.Now
				}
			}
		}
		return ""
	}
	if subject == "国内 HTTPS" {
		cnNow := findAny("DIRECT", "CN", "DOMESTIC")
		if cnNow != "" && cnNow != "DIRECT" {
			return "国内线路（小米 204）· 策略 " + cnNow
		}
		return "国内线路（小米 204 · 宽带直连）"
	}
	if subject == "境外 HTTPS" {
		finNow := findAny("PROXY", "FINAL", "SELECT", "AUTO")
		if finNow != "" {
			return "境外线路（Google 204）· 节点 " + finNow
		}
		return "境外线路（Google 204 · 代理出口）"
	}
	return subject
}

// OpenClashOverview builds a local-only view of active OpenClash proxy groups
// and per-device exit nodes for the Overview -> Proxy tab and LuCI UI.
func (d *Daemon) OpenClashOverview(ctx context.Context) map[string]any {
	now := time.Now().Unix()
	d.mu.RLock()
	snap := d.obs.snapshot
	d.mu.RUnlock()

	fresh := snap.Stamp > 0 && now-snap.Stamp <= 90
	var names map[string]string
	if st := d.Store(); st != nil {
		names = st.DeviceNames(ctx)
	}

	type nodeEntry struct {
		Node   string   `json:"node"`
		Links  int      `json:"links"`
		Up     int64    `json:"up"`
		Down   int64    `json:"down"`
		Groups []string `json:"groups,omitempty"`
	}
	type devEntry struct {
		ID    string      `json:"id"`
		Name  string      `json:"name"`
		IP    string      `json:"ip"`
		Zone  string      `json:"zone"`
		State string      `json:"state"`
		Links int64       `json:"links"`
		Up    int64       `json:"up"`
		Down  int64       `json:"down"`
		Nodes []nodeEntry `json:"nodes"`
	}
	type aggNode struct {
		Node    string   `json:"node"`
		Devices int      `json:"devices"`
		Links   int      `json:"links"`
		Up      int64    `json:"up"`
		Down    int64    `json:"down"`
		Groups  []string `json:"groups,omitempty"`
	}

	nodeAggMap := map[string]*aggNode{}
	nodeAggGroups := map[string]map[string]bool{}

	var devices []devEntry
	for _, dev := range snap.Devices {
		if !dev.Known {
			continue
		}
		// Include all Proxy-zone devices plus any other device currently carrying Mihomo links
		if dev.Zone != "Proxy" && dev.Links == 0 {
			continue
		}
		name := dev.Name
		if names[dev.ID] != "" {
			name = names[dev.ID]
		}
		// Group strategy names per exit node
		nodeGroups := map[string]map[string]bool{}
		for routeKey := range dev.Routes {
			if idx := len(routeKey); idx > 0 {
				parts := splitRouteArrow(routeKey)
				if len(parts) == 2 {
					g, n := parts[0], parts[1]
					if nodeGroups[n] == nil {
						nodeGroups[n] = map[string]bool{}
					}
					nodeGroups[n][g] = true
				}
			}
		}
		var nodes []nodeEntry
		for n, cnt := range dev.Nodes {
			var gs []string
			for g := range nodeGroups[n] {
				gs = append(gs, g)
				if nodeAggGroups[n] == nil {
					nodeAggGroups[n] = map[string]bool{}
				}
				nodeAggGroups[n][g] = true
			}
			sort.Strings(gs)
			upB := dev.NodeUp[n]
			dnB := dev.NodeDown[n]
			nodes = append(nodes, nodeEntry{Node: n, Links: cnt, Up: upB, Down: dnB, Groups: gs})

			ag := nodeAggMap[n]
			if ag == nil {
				ag = &aggNode{Node: n}
				nodeAggMap[n] = ag
			}
			ag.Devices++
			ag.Links += cnt
			ag.Up += upB
			ag.Down += dnB
		}
		sort.Slice(nodes, func(i, j int) bool {
			if nodes[i].Links != nodes[j].Links {
				return nodes[i].Links > nodes[j].Links
			}
			return nodes[i].Node < nodes[j].Node
		})
		devices = append(devices, devEntry{
			ID:    dev.ID,
			Name:  name,
			IP:    dev.IP,
			Zone:  dev.Zone,
			State: dev.State,
			Links: dev.Links,
			Up:    dev.Up,
			Down:  dev.Down,
			Nodes: nodes,
		})
	}
	sort.Slice(devices, func(i, j int) bool {
		if devices[i].Links != devices[j].Links {
			return devices[i].Links > devices[j].Links
		}
		return devices[i].IP < devices[j].IP
	})

	var aggNodes []aggNode
	for n, ag := range nodeAggMap {
		for g := range nodeAggGroups[n] {
			ag.Groups = append(ag.Groups, g)
		}
		sort.Strings(ag.Groups)
		aggNodes = append(aggNodes, *ag)
	}
	sort.Slice(aggNodes, func(i, j int) bool {
		if aggNodes[i].Links != aggNodes[j].Links {
			return aggNodes[i].Links > aggNodes[j].Links
		}
		return aggNodes[i].Node < aggNodes[j].Node
	})

	proxies := make([]map[string]any, 0, len(snap.Proxies))
	var advice []string
	for _, p := range snap.Proxies {
		proxies = append(proxies, map[string]any{
			"group": p.Group,
			"type":  p.Type,
			"now":   p.Now,
			"delay": p.Delay,
		})
		if (strings.EqualFold(p.Group, "CN") || strings.EqualFold(p.Group, "Domestic") || strings.HasSuffix(strings.ToUpper(p.Group), "-CN")) && p.Now != "" && p.Now != "DIRECT" {
			advice = append(advice, "检测到国内策略组 "+p.Group+" 当前指向代理节点「"+p.Now+"」而非直连，若国内网站或游戏延迟升高，可在 OpenClash 中核对是否需要切回 DIRECT。")
		}
		if p.Delay > 300 {
			advice = append(advice, "策略组 "+p.Group+" 当前节点「"+p.Now+"」延迟较高（"+itoa(p.Delay)+" ms），建议在 OpenClash 中切换备用低延迟节点。")
		}
	}
	if !fresh || !snap.Core {
		advice = append(advice, "OpenClash 控制接口暂不可达，建议确认 Mihomo 核心是否正常运行。")
	} else if len(advice) == 0 {
		advice = append(advice, "当前 OpenClash 策略组与出口分流状态稳定，无需调整。")
	}

	return map[string]any{
		"available": fresh && snap.Core,
		"stamp":     snap.Stamp,
		"groups":    proxies,
		"nodes":     aggNodes,
		"devices":   devices,
		"advice":    advice,
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func splitRouteArrow(s string) []string {
	const sep = " → "
	for i := 0; i+len(sep) <= len(s); i++ {
		if s[i:i+len(sep)] == sep {
			return []string{s[:i], s[i+len(sep):]}
		}
	}
	return nil
}
