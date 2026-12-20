package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"netmind/internal/identity"
	"netmind/internal/rules"
	"netmind/internal/store"
	"netmind/internal/threat"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

type observation struct {
	staleReported   bool
	normal          int
	linked          map[string]int64
	snapshot        identity.Snapshot
	pending         []store.Interval
	recent          []store.Interval
	probes          []store.Probe
	pendingProbes   []store.Probe
	pendingTargets  map[string]*store.DeviceTarget
	knownTargets    map[string]store.DeviceTarget
	newTargetBurst  map[string][]burstAddress
	samplesByTarget map[string]*targetSample
	lastTargetScan  int64
	seen            map[string]bool
	probeBusy       bool
	lastProbe       int64
}

func (d *Daemon) readDevices(ctx context.Context, now int64) {
	b, err := os.ReadFile("/var/run/netmind-observe/state")
	if err != nil {
		return
	}
	salt, err := os.ReadFile("/etc/netmind/secrets/identity.salt")
	if err != nil {
		return
	}
	snap := identity.Parse(string(b), string(salt))
	if snap.Stamp < now-90 || snap.Stamp > now+1 {
		return
	}
	d.mu.Lock()
	o := &d.obs
	prev := o.snapshot
	if prev.Stamp == snap.Stamp {
		d.mu.Unlock()
		return
	}
	samples := identity.Diff(prev, &snap)
	first := o.seen == nil
	if first {
		o.seen = make(map[string]bool)
	}
	o.snapshot = snap
	o.staleReported = false
	o.pending = append(o.pending, samples...)
	if len(o.pending) > 4096 {
		o.pending = o.pending[len(o.pending)-4096:]
	}
	o.recent = append(o.recent, samples...)
	for len(o.recent) > 0 && (o.recent[0].Stamp < now-900 || len(o.recent) > 8192) {
		o.recent = o.recent[1:]
	}
	recent := o.recent
	d.mu.Unlock()
	st := d.Store()
	if first {
		if st != nil {
			hist, _ := st.DeviceUsage(ctx, now-7*86400)
			for _, h := range hist {
				o.seen[h.Tag] = true
			}
			kt := st.LoadKnownTargets(ctx)
			d.mu.Lock()
			o.knownTargets = kt
			d.mu.Unlock()
		}
		for _, v := range snap.Devices {
			o.seen[v.ID] = true
		}
		d.processDeviceTargets(ctx, snap, now)
		return
	}
	d.inspectEvidence(ctx, snap, now)
	d.processDeviceTargets(ctx, snap, now)
	for _, v := range samples {
		if !o.seen[v.Tag] && v.Up+v.Down > 0 {
			o.seen[v.Tag] = true
			d.alert(ctx, "D01", v.Tag, "观察到新设备", "终端地址与业务网计数匹配。换网和私有地址也可能产生新代号。", now, map[string]any{"binding_match": true, "traffic_observed": true})
		}
		// Live connection-burst check (D03) from Mihomo per-device active link count
		if v.Links >= 100 && st != nil {
			lHist := st.LinkBaseline(ctx, v.Tag, v.Zone, now-900)
			if len(lHist) >= 7 {
				sort.Slice(lHist, func(i, j int) bool { return lHist[i] < lHist[j] })
				p95 := lHist[(95*len(lHist)-1)/100]
				if p95 < 10 {
					p95 = 10
				}
				if v.Links >= p95*3 && st.Routines(ctx, now)[v.Tag] == "" {
					recentEvs, _ := st.EventsBetween(ctx, v.Tag, now-7200, now+1)
					if recentEvs["D02"] > 0 || recentEvs["S01"] > 0 {
						d.alert(ctx, "S02", v.Tag, "多维异常关联（高并发连接 + 上传线索）", fmt.Sprintf("当前活跃代理连接突增至 %d 条（超过近期常值 P95 %d 条的 3 倍），且两小时内存在异常上传或风险线索，建议优先核查该设备。", v.Links, p95), now, map[string]any{"new_targets": v.Links, "historical_p95": p95, "correlated": true})
					} else {
						d.alert(ctx, "D03", v.Tag, "短时间大量建立连接", fmt.Sprintf("当前活跃代理连接数达 %d 条，显著高于该设备近期 P95（%d 条）。浏览器多标签、应用更新或 P2P 也可能造成突增。", v.Links, p95), now, map[string]any{"new_targets": v.Links, "historical_p95": p95})
					}
				}
			}
		}
		if st == nil || now/60 == prev.Stamp/60 {
			continue
		}
		var seconds, up int64
		for _, p := range recent {
			if p.Tag == v.Tag && p.Stamp > now-900 {
				seconds += p.Sec
				up += p.Up
			}
		}
		if seconds < 810 || up <= 200*1024*1024 {
			continue
		}
		hist := st.Baseline(ctx, v.Tag, v.Zone, now-900)
		upMiB := float64(up) / 1048576
		loc := d.cfg.Location
		if loc == nil {
			loc = time.FixedZone("UTC+8", 8*3600)
		}
		hourLocal := time.Unix(now, 0).In(loc).Hour()
		lateNight := hourLocal >= 0 && hourLocal < 6
		isAnom := anomaly(upMiB, hist) || (lateNight && lateNightAnomaly(upMiB, hist))
		if isAnom {
			// Cross-event correlation: check if this device already had recent alerts (D01/D03/D04/D05/S01/S02) within 2 hours
			recentEvs, _ := st.EventsBetween(ctx, v.Tag, now-7200, now+1)
			hasCorrelated := now-o.linked[v.Tag] < 900 || recentEvs["D03"] > 0 || recentEvs["D04"] > 0 || recentEvs["D05"] > 0 || recentEvs["S01"] > 0 || recentEvs["D01"] > 0
			if st.Routines(ctx, now)[v.Tag] != "" && !hasCorrelated {
				continue
			}
			sort.Float64s(hist)
			med := (hist[len(hist)/2] + hist[(len(hist)-1)/2]) / 2
			mult := 0.0
			if med > 0 {
				mult = float64(int((upMiB/med)*10+0.5)) / 10
			}
			code := "D02"
			title := "设备上传偏高"
			desc := fmt.Sprintf("近 15 分钟已观察上传 %.1f MB（约为历史常见水平的 %.1f 倍）。请检查备份、同步或游戏更新。", upMiB, mult)
			if lateNight && !anomaly(upMiB, hist) {
				title = "深夜持续上传"
				desc = fmt.Sprintf("深夜时段近 15 分钟持续上传 %.1f MB（约为历史常见水平的 %.1f 倍）。请核对是否计划内备份或同步。", upMiB, mult)
			}
			if hasCorrelated {
				code = "S02"
				title = "多维异常关联（上传 + 外部连接线索）"
				desc = fmt.Sprintf("近 15 分钟上传 %.1f MB（%.1f 倍于平时），且两小时内同期伴随陌生外部连接、周期心跳或风险命中，建议优先核查该设备。", upMiB, mult)
			}
			fields := map[string]any{"upload_mib": upMiB, "baseline_median_mib": med, "upload_multiple": mult, "valid_seconds": seconds, "history_windows": len(hist), "late_night": lateNight, "correlated": hasCorrelated}
			if top := d.topSuspiciousTarget(v.Tag); top != nil {
				attachTargetFields(fields, *top)
			}
			d.alert(ctx, code, v.Tag, title, desc, now, fields)
		}
	}
}
func anomaly(up float64, hist []float64) bool {
	if len(hist) < 7 || up <= 200 {
		return false
	}
	sort.Float64s(hist)
	median := (hist[len(hist)/2] + hist[(len(hist)-1)/2]) / 2
	return median > 0 && up > median*5
}
func lateNightAnomaly(up float64, hist []float64) bool {
	if len(hist) < 7 || up <= 100 {
		return false
	}
	sort.Float64s(hist)
	median := (hist[len(hist)/2] + hist[(len(hist)-1)/2]) / 2
	return median > 0 && up > median*4
}
func (d *Daemon) alert(ctx context.Context, code, tag, title, text string, now int64, fields map[string]any) {

	subj := tag
	if code == "P02" {
		if tag == "国内 HTTPS" {
			subj = "cn"
		} else {
			subj = "global"
		}
	}
	key := fmt.Sprintf("%s-%s-%d", code, subj, now)
	severity := "info"
	if code == "S02" || code == "S01" {
		severity = "warning"
		if h, ok := fields["threat_hit_count"].(int); ok && h >= 2 {
			severity = "high"
		}
		if code == "S02" {
			severity = "high"
			text += " 同期存在多维连接证据，建议立即通过事件调查页复核。"
		}
	} else if code == "D02" || code == "D04" || code == "D05" {
		severity = "warning"
	}
	if st := d.Store(); st != nil {
		if old, reviewed := st.RecentIncident(ctx, code, tag, now); old != "" {
			// A notification must keep the exact target set that triggered it.
			if code == "D04" || code == "D05" {
				return
			}
			if reviewed && code != "S02" {
				return
			}
			key = old
		}
	}
	ev, _ := json.Marshal([]rules.EvidenceItem{{ID: "E1", Kind: code, Summary: text, Fields: fields}})
	var coverage *float64
	if sec, ok := fields["valid_seconds"].(int64); ok {
		v := min(100, float64(sec)/9)
		coverage = &v
	}
	d.recordIncident(ctx, store.IncidentRow{ID: key, RuleID: code, RuleVersion: "r4s-4", Title: title, Severity: severity, CoveragePct: coverage, Status: "open", StartUTCS: now, EndUTCS: now, SubjectAlias: tag, Confidence: "observed", SummaryLocal: text, EvidenceJSON: string(ev), AlternativesJSON: "[]", NextCheckLocal: "对照同一时段的设备、链路与网关负载。", LimitationsLocal: "仅为观测线索，不能确认具体应用、感染或数据去向。", DedupKey: key, NotificationCount: 0})
}
func (d *Daemon) flushDevices(ctx context.Context, st *store.Store) error {
	d.mu.Lock()
	a, b := d.obs.pending, d.obs.pendingProbes
	var targets []store.DeviceTarget
	if len(d.obs.pendingTargets) > 0 {
		targets = make([]store.DeviceTarget, 0, len(d.obs.pendingTargets))
		for _, t := range d.obs.pendingTargets {
			targets = append(targets, *t)
		}
	}
	d.mu.Unlock()
	if err := st.SaveObservations(ctx, a, b); err != nil {
		return err
	}
	if len(a) > 0 {
		_ = st.UpdateDeviceMeta(ctx, a, d.cfg.Location)
	}
	if len(targets) > 0 {
		_ = st.UpsertDeviceTargets(ctx, targets, time.Now().Unix())
	}
	d.mu.Lock()
	d.obs.pending = nil
	if len(targets) > 0 {
		d.obs.pendingTargets = nil
	}
	if len(b) > 0 {
		stamp := b[len(b)-1]
		// The probe worker may have appended a result while the transaction ran.
		for i, item := range d.obs.pendingProbes {
			if item.Stamp == stamp.Stamp && item.Path == stamp.Path {
				d.obs.pendingProbes = d.obs.pendingProbes[i+1:]
				break
			}
		}
	}
	d.mu.Unlock()
	return nil
}
func (d *Daemon) IdentityStatus() map[string]any {
	d.mu.RLock()
	defer d.mu.RUnlock()
	v := d.obs.snapshot
	return map[string]any{"enabled": v.Stamp > 0 && time.Now().Unix()-v.Stamp < 90, "stamp": v.Stamp, "phase": "R4S", "reason": "按连续租约或无线关联与邻居交叉核验后，以独立 IPv4 计数归属，跨网不合并，代理快照可能遗漏短连接。"}
}
func (d *Daemon) Devices(ctx context.Context, hours int) map[string]any {
	if hours < 1 || hours > 168 {
		hours = 24
	}
	now := time.Now().Unix()
	d.mu.RLock()
	snap := d.obs.snapshot
	pending := append([]store.Interval{}, d.obs.pending...)
	probes := append([]store.Probe{}, d.obs.probes...)
	busy := d.obs.probeBusy
	d.mu.RUnlock()
	snap.Devices = append([]identity.Device{}, snap.Devices...)
	var totals []store.Interval
	var names map[string]string
	var audit []map[string]any
	var routines map[string]string
	baselines := map[string]map[string]any{}
	profiles := map[string]store.DeviceProfile{}
	var guards []store.DeviceGuard
	if st := d.Store(); st != nil {
		totals, _ = st.DeviceUsage(ctx, now-int64(hours)*3600)
		names = st.DeviceNames(ctx)
		audit = []map[string]any{st.Audit(ctx, 24), st.Audit(ctx, 72)}
		routines = st.Routines(ctx, now)
		profiles = st.QueryDeviceProfiles(ctx, now, d.cfg.Location)
		guards = st.ListActiveGuards(ctx, now)
		// Merge in-memory pending targets so newly observed targets show up immediately before 5m flush.
		d.mu.RLock()
		for _, pt := range d.obs.pendingTargets {
			p, ok := profiles[pt.Tag]
			if !ok {
				loc := d.cfg.Location
				if loc == nil {
					loc = time.FixedZone("UTC+8", 8*3600)
				}
				p = store.DeviceProfile{
					Tag:           pt.Tag,
					FirstSeenUTCS: pt.FirstSeen,
					FirstSeenDate: time.Unix(pt.FirstSeen, 0).In(loc).Format("2006-01-02"),
					UsualHours:    "样本积累中",
					RiskLevel:     "低",
					TopServices:   []string{},
					RecentTargets: []store.DeviceTarget{},
				}
			}
			if pt.Service != "" {
				hasSvc := false
				for _, sv := range p.TopServices {
					if sv == pt.Service {
						hasSvc = true
						break
					}
				}
				if !hasSvc && len(p.TopServices) < 5 {
					p.TopServices = append(p.TopServices, pt.Service)
				}
			}
			foundT := false
			for i := range p.RecentTargets {
				if p.RecentTargets[i].DstKey == pt.DstKey && p.RecentTargets[i].DstPort == pt.DstPort && p.RecentTargets[i].Proto == pt.Proto {
					foundT = true
					p.RecentTargets[i].HitCount += pt.HitCount
					p.RecentTargets[i].TxBytes += pt.TxBytes
					p.RecentTargets[i].RxBytes += pt.RxBytes
					p.RecentTargets[i].LastSeen = max(p.RecentTargets[i].LastSeen, pt.LastSeen)
					break
				}
			}
			if !foundT {
				p.NewTargets30d++
				p.TotalTargets30d++
				if len(p.RecentTargets) < 12 {
					p.RecentTargets = append(p.RecentTargets, *pt)
				}
			}
			profiles[pt.Tag] = p
		}
		d.mu.RUnlock()
		for _, dev := range snap.Devices {
			if !dev.Known {
				continue
			}
			hist := st.Baseline(ctx, dev.ID, dev.Zone, now)
			var med float64
			if len(hist) > 0 {
				sort.Float64s(hist)
				med = (hist[len(hist)/2] + hist[(len(hist)-1)/2]) / 2
			}
			lHist := st.LinkBaseline(ctx, dev.ID, dev.Zone, now)
			var linkP95 int64
			if len(lHist) > 0 {
				sort.Slice(lHist, func(i, j int) bool { return lHist[i] < lHist[j] })
				linkP95 = lHist[(95*len(lHist)-1)/100]
			}
			evCounts, _ := st.EventsBetween(ctx, dev.ID, now-86400, now+1)
			evTotal := 0
			for _, cnt := range evCounts {
				evTotal += cnt
			}
			baselines[dev.ID] = map[string]any{
				"windows":        len(hist),
				"ready":          len(hist) >= 7,
				"median_up_mb":   float64(int(med*100+0.5)) / 100,
				"link_p95":       linkP95,
				"events_24h":     evTotal,
				"events_by_rule": evCounts,
			}
		}
	}
	for i, v := range snap.Devices {
		if names[v.ID] != "" {
			snap.Devices[i].Name = names[v.ID]
		}
	}
	for _, v := range pending {
		if v.Stamp < now-int64(hours)*3600 {
			continue
		}
		found := false
		for i := range totals {
			t := &totals[i]
			if t.Tag != v.Tag {
				continue
			}
			found = true
			if t.Stamp < v.Stamp {
				t.Stamp = v.Stamp
				t.Up += v.Up
				t.Down += v.Down
				t.Sec += v.Sec
				t.Links = max(t.Links, v.Links)
			}
			break
		}
		if !found {
			totals = append(totals, v)
		}
	}
	sort.Slice(totals, func(i, j int) bool { return totals[i].Up > totals[j].Up })
	return map[string]any{"snapshot": snap, "fresh": snap.Stamp > 0 && now-snap.Stamp <= 90, "totals": totals, "hours": hours, "probes": probes, "busy": busy, "push": d.PushStatus(), "audit": audit, "backup": d.backupStatus(), "routines": routines, "baselines": baselines, "profiles": profiles, "guards": guards, "threat": d.ThreatStatus(), "openclash": d.OpenClashOverview(ctx), "scheduled": scheduled(), "names": names}
}

// Local display labels are joined by the same per-network device tag as the event.
func (d *Daemon) DeviceLabels(ctx context.Context) map[string]string {
	labels := make(map[string]string)
	if st := d.Store(); st != nil {
		for id, name := range st.DeviceNames(ctx) {
			labels[id] = name
		}
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	for _, v := range d.obs.snapshot.Devices {
		if !v.Known || v.ID == "" {
			continue
		}
		name := labels[v.ID]
		if name == "" {
			name = v.Name
		}
		if strings.HasPrefix(name, "终端 ") && v.IP != "" {
			name = "设备 " + v.IP
		}
		if name != "" && v.Zone != "" {
			name += " · " + v.Zone
		}
		labels[v.ID] = name
	}
	return labels
}

func (d *Daemon) DeviceLeader() (int64, int64, int, string) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	s := d.obs.snapshot
	if time.Now().Unix()-s.Stamp > 90 {
		return 0, 0, 0, ""
	}
	var top identity.Device
	n := 0
	for _, v := range s.Devices {
		if v.Sec > 0 {
			n++
			if v.Up > top.Up {
				top = v
			}
		}
	}
	return top.Up, top.Sec, n, top.ID
}
func (d *Daemon) Probe(ctx context.Context) bool {
	d.mu.Lock()
	now := time.Now().Unix()
	if d.obs.probeBusy || now-d.obs.lastProbe < 30 {
		d.mu.Unlock()
		return false
	}
	d.obs.probeBusy = true
	d.obs.lastProbe = now
	d.mu.Unlock()
	go func() {
		defer func() { d.mu.Lock(); d.obs.probeBusy = false; d.mu.Unlock() }()
		domURL := d.cfg.Collector.ProbeDomesticURL
		if domURL == "" {
			domURL = "https://cp.cloudflare.com/generate_204"
		}
		ovsURL := d.cfg.Collector.ProbeOverseasURL
		if ovsURL == "" {
			ovsURL = "https://www.gstatic.com/generate_204"
		}
		for _, target := range []struct{ name, url string }{{"国内 HTTPS", domURL}, {"境外 HTTPS", ovsURL}} {
			start := time.Now()
			req, _ := http.NewRequestWithContext(ctx, "GET", target.url, nil)
			cl := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			var first atomic.Int64
			first.Store(-1)
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotFirstResponseByte: func() { first.Store(time.Since(start).Milliseconds()) }}))
			resp, e := cl.Do(req)
			ms := int64(-1)
			if e == nil {
				resp.Body.Close()
				if resp.StatusCode == 204 {
					ms = time.Since(start).Milliseconds()
				}
			}
			result := "error"
			if e == nil {
				result = fmt.Sprint(resp.StatusCode)
			} else if os.IsTimeout(e) {
				result = "timeout"
			}
			p := store.Probe{Path: target.name, Stamp: now, MS: ms, FirstMS: first.Load(), Result: result}
			d.mu.Lock()
			o := &d.obs
			o.probes = append(o.probes, p)
			o.pendingProbes = append(o.pendingProbes, p)
			if len(o.pendingProbes) > 512 {
				o.pendingProbes = o.pendingProbes[len(o.pendingProbes)-512:]
			}
			if len(o.probes) > 512 {
				o.probes = o.probes[len(o.probes)-512:]
			}
			fail := 0
			for i := len(o.probes) - 1; i >= 0; i-- {
				q := o.probes[i]
				if q.Path != target.name {
					continue
				}
				if q.Result != "timeout" || q.Stamp < now-300 {
					break
				}
				fail++
			}
			slow, normal, curMS, good := evaluatePathWithCurrent(o.probes, p)
			d.mu.Unlock()
			d.checkCongestion(ctx, p)
			if slow {
				routeDesc := d.PathLabel(target.name)
				d.alert(ctx, "P02", target.name, target.name+"响应变慢", fmt.Sprintf("%s 近 5 分钟中位耗时约 %d ms，超过历史中位数 %d ms 的两倍。建议核对另一条线路与当前节点。", routeDesc, curMS, normal), now, map[string]any{"baseline_ms": normal, "current_ms": curMS})
			} else if good {
				if st := d.Store(); st != nil {
					st.ClosePerformance(ctx, "P02", target.name, now)
				}
			}
			if fail == 3 {
				routeDesc := d.PathLabel(target.name)
				d.alert(ctx, "P02", target.name, target.name+"连续超时", routeDesc+" 连续三次探测超时。请核对上游宽带或当前代理节点状态。", now, map[string]any{"failures": 3})
			}
		}
	}()
	return true
}
func (d *Daemon) Registry() []rules.RuleMeta {
	list := rules.Registry()
	for i, r := range list {
		switch r.ID {
		case "D01", "D02":
			list[i].EnabledLive = d.IdentityStatus()["enabled"] == true
			list[i].StatusLabel = "观察模式"
			list[i].Reason = "连续 IPv4 映射且计数有效时才判断，上传异常另需 7 个有效基线窗口。"
		case "P01":
			if _, err := os.Stat("/etc/netmind/capacity.json"); err == nil {
				list[i].StatusLabel = "按标定值评估"
				list[i].EnabledLive = true
				list[i].Reason = "需持续带载 2 分钟及有效延迟对照。"
			}
		case "D03":
			list[i].EnabledLive = d.IdentityStatus()["enabled"] == true
			list[i].StatusLabel = "已启用"
			list[i].Reason = "基于每设备活跃连接数与 7 天历史 P95 实时比对，突增 3 倍以上立即告警。"
		case "S01":
			ist := d.ThreatStatus()
			if ist.Ready {
				list[i].EnabledLive = true
				list[i].StatusLabel = fmt.Sprintf("本地情报库在线（%d 源 / %d 条）", ist.SourceCount, ist.TotalCount)
				list[i].Reason = "R4S 本地毫秒级比对公开威胁 IP/CIDR 黑名单与自定义名单，绝不向第三方外发家庭访问记录。"
			} else {
				list[i].EnabledLive = false
				list[i].StatusLabel = "等待更新情报库"
				list[i].Reason = "本地威胁情报库尚未拉取，可在安全中心一键更新。"
			}
		case "S02":
			list[i].EnabledLive = d.IdentityStatus()["enabled"] == true
			list[i].StatusLabel = "已启用"
			list[i].Reason = "同一设备 2 小时内出现多种异常行为（上传/新目标/周期连接/情报命中）自动关联升级为高风险。"
		case "P02":
			list[i].EnabledLive = true
			list[i].StatusLabel = "按需 / 可定时"
			list[i].Reason = "同一参考站连续三次超时，或五分钟中位数超过历史中位数两倍。"
		default:
			if !r.EnabledLive {
				list[i].StatusLabel = "证据不足"
				list[i].Reason = strings.ReplaceAll(r.Reason, "首版", "当前")
			}
		}
	}
	idOn := d.IdentityStatus()["enabled"] == true
	list = append(list,
		rules.RuleMeta{
			ID:          "D04",
			Name:        "频繁连接陌生外部服务器",
			Category:    "行为",
			EnabledLive: idOn,
			StatusLabel: "已启用",
			Reason:      "陌生地址短时激增且涉及多个非常用端口目标，或新地址同时出现频繁连接和较多上传。",
		},
		rules.RuleMeta{
			ID:          "D05",
			Name:        "规律性周期连接（信标检测）",
			Category:    "行为",
			EnabledLive: idOn,
			StatusLabel: "已启用",
			Reason:      "检查同一陌生地址的多次重连间隔，持续在线不计为重连。",
		},
	)
	return list
}

func attachTargetFields(fields map[string]any, t store.DeviceTarget) {
	if t.DstIP != "" {
		fields["dst_ip"] = t.DstIP
	}
	if t.DstPort > 0 {
		fields["dst_port"] = t.DstPort
	}
	if t.Proto != "" {
		fields["proto"] = t.Proto
	}
	if t.Host != "" {
		fields["host"] = t.Host
	}
	if t.Service != "" {
		fields["service"] = t.Service
	}
	if t.FirstSeen > 0 {
		fields["first_seen_utc_s"] = t.FirstSeen
	}
	if t.HitCount > 0 {
		fields["hit_count"] = t.HitCount
	}
	if t.TxBytes > 0 {
		fields["tx_bytes"] = t.TxBytes
	}
	if t.RxBytes > 0 {
		fields["rx_bytes"] = t.RxBytes
	}
	if t.ThreatHits != "" {
		fields["threat_hits"] = t.ThreatHits
	}
}

func (d *Daemon) topSuspiciousTarget(tag string) *store.DeviceTarget {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var best *store.DeviceTarget
	for _, t := range d.obs.knownTargets {
		if t.Tag != tag {
			continue
		}
		cand := t
		if best == nil ||
			(cand.ThreatHits != "" && best.ThreatHits == "") ||
			(cand.Service == "" && cand.DstIP != "" && best.Service != "") ||
			cand.TxBytes > best.TxBytes {
			best = &cand
		}
	}
	return best
}

func (d *Daemon) processDeviceTargets(ctx context.Context, snap identity.Snapshot, now int64) {
	loc := d.cfg.Location
	if loc == nil {
		loc = time.FixedZone("UTC+8", 8*3600)
	}
	hourBit := int64(1) << uint(time.Unix(now, 0).In(loc).Hour())
	bucket := now / 600 // 10-minute periodic bucket
	st := d.Store()
	var routines map[string]string
	if st != nil {
		routines = st.Routines(ctx, now)
	}

	type pendingAlert struct {
		code, tag, title, desc string
		fields                 map[string]any
	}
	var alerts []pendingAlert

	d.mu.Lock()
	o := &d.obs
	if o.pendingTargets == nil {
		o.pendingTargets = map[string]*store.DeviceTarget{}
	}
	if o.knownTargets == nil {
		o.knownTargets = map[string]store.DeviceTarget{}
	}
	if o.newTargetBurst == nil {
		o.newTargetBurst = map[string][]burstAddress{}
	}

	if o.samplesByTarget == nil || now-o.lastTargetScan > 90 || now <= o.lastTargetScan {
		o.samplesByTarget = map[string]*targetSample{}
		o.newTargetBurst = map[string][]burstAddress{}
		o.lastTargetScan = 0
	}
	cold := o.lastTargetScan == 0
	o.lastTargetScan = now
	for k, v := range o.samplesByTarget {
		if now-v.last > 86400 {
			delete(o.samplesByTarget, k)
		}
	}
	for _, dev := range snap.Devices {
		if !dev.Known || dev.ID == "" || len(dev.Targets) == 0 {
			continue
		}
		for _, tf := range dev.Targets {
			dstKey := tf.DstIP
			if dstKey == "" {
				dstKey = tf.Host
			}
			if dstKey == "" {
				continue
			}
			svc := threat.ClassifyHost(tf.Host)
			var threatSources []string
			if d.intel != nil && tf.DstIP != "" {
				threatSources = d.intel.Lookup(tf.DstIP)
			}
			threatStr := strings.Join(threatSources, ",")
			k := fmt.Sprintf("%s|%s|%d|%s", dev.ID, dstKey, tf.DstPort, tf.Proto)

			kt, existed := o.knownTargets[k]
			isBrandNew := !existed
			m := o.samplesByTarget[k]
			if m == nil {
				m = &targetSample{}
				o.samplesByTarget[k] = m
			}
			delta := m.observe(tf, now, cold || (m.last == 0 && existed))
			tf = delta
			if svc == "" && kt.Host != "" {
				svc = threat.ClassifyHost(kt.Host)
			}
			if !existed {
				kt = store.DeviceTarget{
					Tag:             dev.ID,
					DstKey:          dstKey,
					DstIP:           tf.DstIP,
					DstPort:         tf.DstPort,
					Proto:           tf.Proto,
					Host:            tf.Host,
					Service:         svc,
					FirstSeen:       now,
					LastSeen:        now,
					HitCount:        tf.Hits,
					TxBytes:         tf.TxBytes,
					RxBytes:         tf.RxBytes,
					HoursMask:       hourBit,
					PeriodicBuckets: 1,
					LastBucket:      bucket,
					ThreatHits:      threatStr,
				}
			} else {
				kt.LastSeen = now
				kt.HitCount += tf.Hits
				// Snapshot counters are cumulative for active connections; add delta safely when growing
				if tf.TxBytes > 0 {
					kt.TxBytes += tf.TxBytes
				}
				if tf.RxBytes > 0 {
					kt.RxBytes += tf.RxBytes
				}
				if kt.Host == "" && tf.Host != "" {
					kt.Host = tf.Host
				}
				if kt.Service == "" && svc != "" {
					kt.Service = svc
				}
				kt.HoursMask |= hourBit
				if bucket > kt.LastBucket {
					kt.PeriodicBuckets++
					kt.LastBucket = bucket
				}
				if threatStr != "" {
					kt.ThreatHits = threatStr
				}
			}
			o.knownTargets[k] = kt

			pt := o.pendingTargets[k]
			if pt == nil {
				cp := kt
				cp.HitCount = tf.Hits
				cp.TxBytes = tf.TxBytes
				cp.RxBytes = tf.RxBytes
				o.pendingTargets[k] = &cp
			} else {
				pt.LastSeen = now
				pt.Host, pt.Service = kt.Host, kt.Service
				pt.HitCount += tf.Hits
				pt.TxBytes += tf.TxBytes
				pt.RxBytes += tf.RxBytes
				pt.HoursMask |= hourBit
				if bucket > pt.LastBucket {
					pt.PeriodicBuckets++
					pt.LastBucket = bucket
				}
				if threatStr != "" {
					pt.ThreatHits = threatStr
				}
			}

			// Rule S01: Local multi-source threat intelligence match!
			if len(threatSources) > 0 {
				if o.linked == nil {
					o.linked = map[string]int64{}
				}
				o.linked[dev.ID] = now
				title := "命中本地威胁情报库"
				if len(threatSources) >= 2 {
					title = fmt.Sprintf("多个威胁情报源同时命中（%d 源）", len(threatSources))
				}
				desc := fmt.Sprintf("检测到与本地威胁情报名单标记地址建立连接（命中源：%s），已保存连接统计与端口记录，请进入事件调查页复核。", strings.Join(threatSources, "、"))
				f := map[string]any{"threat_hit_count": len(threatSources), "listed": true, "action": "established"}
				f["route"] = tf.Route
				if tf.Route == "REJECT" {
					f["action"] = "attempt"
					desc = "已拦截目标命中威胁名单，未确认连接成功。"
				}
				attachTargetFields(f, m.measured(kt))
				alerts = append(alerts, pendingAlert{"S01", dev.ID, title, desc, f})
				continue
			}

			if tf.Route == "REJECT" || svc != "" || kt.Service != "" || tf.DstIP == "" || cold || routines[dev.ID] != "" {
				continue
			}
			if isBrandNew {
				list, fire := trackBurst(o.newTargetBurst[dev.ID], kt, now, tf.Route)
				o.newTargetBurst[dev.ID] = list
				if fire {
					f := map[string]any{"needs_corroboration": burstNeedsConfirmation(dev.Zone, list), "new_unknown_targets_15m": len(list), "burst_targets": append([]burstAddress(nil), list...)}
					attachTargetFields(f, kt)
					alerts = append(alerts, pendingAlert{"D04", dev.ID, "短时间连接多个陌生地址", fmt.Sprintf("15 分钟内首次看到 %d 个不同地址，其中多个使用非常用端口。仅凭这些连接无法确认有害。", len(list)), f})
				}
			}
			// Old lifetime counters include repeated snapshots. Only use fresh
			// deltas from this monitoring run to trigger new behavior alerts.
			if now-kt.FirstSeen <= 86400 && !m.frequent && m.starts >= 25 && m.tx >= 5*1024*1024 {
				m.frequent = true
				f := map[string]any{"unfamiliar_high_freq": true}
				f["route"] = tf.Route
				attachTargetFields(f, m.measured(kt))
				alerts = append(alerts, pendingAlert{"D04", dev.ID, "反复连接新地址并上传数据", fmt.Sprintf("观察到约 %d 次新增连接，上传约 %.1f MB。同步文件也可能出现这种情况。", m.starts, float64(m.tx)/1e6), f})
			}
			if tf.Hits > 0 && m.periodic() {
				f := map[string]any{"needs_corroboration": proxyUncertain(dev.Zone, tf.Route), "distinct_hours": kt.DistinctHours(), "regular_intervals": len(m.times) - 1}
				f["route"] = tf.Route
				attachTargetFields(f, m.measured(kt))
				alerts = append(alerts, pendingAlert{"D05", dev.ID, "反复定时连接同一地址", fmt.Sprintf("观察到连续 %d 个相近的重连间隔，端口 %d/%s。后台服务也可能定时联网。", len(m.times)-1, kt.DstPort, kt.Proto), f})
				m.times = nil
			}
		}
	}
	d.mu.Unlock()

	for _, al := range alerts {
		// Proxy fan-out and periodic keepalives alone are not evidence of risk.
		// Keep the observations; require independent corroboration for a warning.
		gated := al.fields["needs_corroboration"] == true
		if gated && st == nil {
			continue
		}
		// Correlate into S02 if device already had another anomaly within 2 hours
		if st != nil && (al.code == "D04" || al.code == "D05" || al.code == "S01") {
			recentEvs, _ := st.EventsBetween(ctx, al.tag, now-7200, now+1)
			if gated && recentEvs["D02"] == 0 && recentEvs["S01"] == 0 {
				continue
			}
			if recentEvs["D02"] > 0 || (al.code == "S01" && (recentEvs["D03"] > 0 || recentEvs["D04"] > 0 || recentEvs["D05"] > 0)) {
				al.code = "S02"
				al.title = "多维异常关联（可疑外连 + 异常上传）"
				al.fields["correlated"] = true
			}
		}
		d.alert(ctx, al.code, al.tag, al.title, al.desc, now, al.fields)
	}
}

// This file is optional and produced by a trusted host-side filter, never by a web request.
func (d *Daemon) inspectEvidence(ctx context.Context, snap identity.Snapshot, now int64) {
	var frames []rules.EvidenceWindow
	b, err := os.ReadFile("/var/run/netmind-observe/evidence.json")
	if err != nil || len(b) > 128*1024 || json.Unmarshal(b, &frames) != nil {
		return
	}
	for _, f := range frames {
		found := false
		for _, v := range snap.Devices {
			if v.Known && v.ID == f.Device {
				found = true
				break
			}
		}
		if !found {
			continue
		}
		burst, hit, linked := f.Signals(now)
		if burst {
			d.alert(ctx, "D03", f.Device, "新目标显著增加", "新目标数超过同类时段阈值。浏览器、更新与 CDN 也会带来突增。", now, map[string]any{"new_targets": f.NewTargets, "historical_p95": f.P95})
		}
		if hit {
			label := map[string]string{"blocked_dns": "DNS 已拦截", "attempt": "连接尝试", "established": "已建立连接"}[f.Action]
			d.alert(ctx, "S01", f.Device, "本地信誉证据 · "+label, "有效名单匹配。仅记录已确认的动作，不能由名单命中推断设备已感染。", now, map[string]any{"action": f.Action, "listed": true})
		}
		if linked {
			if d.obs.linked == nil {
				d.obs.linked = map[string]int64{}
			}
			d.obs.linked[f.Device] = f.Stamp
		}
	}
}
func (d *Daemon) checkCongestion(ctx context.Context, p store.Probe) {
	if p.Path != "国内 HTTPS" || p.MS <= 0 {
		return
	}
	var ref struct {
		Up   float64 `json:"capacity_mbps"`
		Idle float64 `json:"idle_ms"`
	}
	b, err := os.ReadFile("/etc/netmind/capacity.json")
	if err != nil || json.Unmarshal(b, &ref) != nil {
		return
	}
	report := d.ring.ReportWindow(d.cfg.Location, p.Stamp-125, p.Stamp)
	for _, v := range report.Interfaces {
		if v.Meta.Ifname != "eth0" || v.TotalValidSec < 119 || v.SpanSec > 130 {
			continue
		}
		var up []float64
		for _, s := range v.Series {
			if s.Valid && s.UpKbps != nil {
				up = append(up, *s.UpKbps)
			}
		}
		if len(up) < 12 {
			return
		}
		if rules.Congested(ref.Up, ref.Idle, float64(p.MS), up) {
			d.obs.normal = 0
			d.alert(ctx, "P01", "gateway", "上行负载与响应耗时同时上升", "上行连续约两分钟高于实测容量 85%，国内 HTTPS 耗时增加至少 30 ms。需对照队列与站点状态。", p.Stamp, map[string]any{"elapsed_ms": p.MS, "idle_ms": ref.Idle, "capacity_mbps": ref.Up})
		} else {
			d.obs.normal++
			if d.obs.normal == 3 {
				if st := d.Store(); st != nil {
					st.ClosePerformance(ctx, "P01", "gateway", p.Stamp)
				}
			}
		}
	}
}

func scheduled() bool {
	_, e := os.Stat("/etc/netmind/secrets/probe.enabled")
	_, legacy := os.Stat("/etc/netmind/probe.enabled")
	return e == nil || legacy == nil
}
func SetScheduled(on bool) error {
	p := "/etc/netmind/secrets/probe.enabled"
	if on {
		return os.WriteFile(p, []byte("1\n"), 0600)
	}
	if e := os.Remove(p); e != nil && !os.IsNotExist(e) {
		return e
	}
	if scheduled() {
		return fmt.Errorf("管理员已设置强制定时探测")
	}
	return nil
}

func evaluatePath(rows []store.Probe, p store.Probe) (slow bool, baseline int64, recovered bool) {
	slow, baseline, _, recovered = evaluatePathWithCurrent(rows, p)
	return
}

func evaluatePathWithCurrent(rows []store.Probe, p store.Probe) (slow bool, baseline int64, current int64, recovered bool) {
	var history, recent, last []int64
	var lastStamp int64
	for i := len(rows) - 1; i >= 0; i-- {
		v := rows[i]
		if v.Path != p.Path || v.Stamp > p.Stamp || v.Stamp <= p.Stamp-86400 {
			continue
		}
		if v.Stamp > p.Stamp-300 {
			if len(last) < 3 {
				last = append(last, v.MS)
			}
			if v.MS >= 0 {
				recent = append(recent, v.MS)
			}
			lastStamp = v.Stamp
		} else if v.MS > 0 {
			history = append(history, v.MS)
		}
	}
	if len(history) >= 30 {
		sort.Slice(history, func(i, j int) bool { return history[i] < history[j] })
		baseline = (history[len(history)/2] + history[(len(history)-1)/2]) / 2
		if len(recent) >= 4 && p.Stamp-lastStamp >= 175 {
			sort.Slice(recent, func(i, j int) bool { return recent[i] < recent[j] })
			current = (recent[len(recent)/2] + recent[(len(recent)-1)/2]) / 2
			slow = recent[len(recent)/2]+recent[(len(recent)-1)/2] > 4*baseline
		}
	}
	recovered = len(last) == 3
	for _, v := range last {
		recovered = recovered && v >= 0 && (baseline == 0 || v <= 2*baseline)
	}
	return
}
