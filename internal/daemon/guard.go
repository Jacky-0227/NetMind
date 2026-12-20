package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"netmind/internal/rules"
	"netmind/internal/store"
	"netmind/internal/threat"
)

const guardStateFile = "/var/run/netmind/guard.json"

type IncidentInvestigation struct {
	IncidentID       string               `json:"incident_id"`
	IncidentNo       string               `json:"incident_no"`
	RuleID           string               `json:"rule_id"`
	DeviceTag        string               `json:"device_tag"`
	DeviceLabel      string               `json:"device_label"`
	DeviceIP         string               `json:"device_ip,omitempty"`
	DeviceZone       string               `json:"device_zone,omitempty"`
	HasTarget        bool                 `json:"has_target"`
	DstIP            string               `json:"dst_ip"`
	DstPort          int                  `json:"dst_port"`
	Proto            string               `json:"proto"`
	Host             string               `json:"host,omitempty"`
	Service          string               `json:"service"`
	FirstSeenUTCS    int64                `json:"first_seen_utc_s"`
	FirstSeenText    string               `json:"first_seen_text"`
	HitCount         int64                `json:"hit_count"`
	TxBytes          int64                `json:"tx_bytes"`
	RxBytes          int64                `json:"rx_bytes"`
	HistoryBehavior  string               `json:"history_behavior"`
	ThreatIntel      string               `json:"threat_intel"`
	ThreatSources    []string             `json:"threat_sources"`
	RiskLevel        string               `json:"risk_level"`
	RiskJudgment     string               `json:"risk_judgment"`
	DeviceRestricted bool                 `json:"device_restricted"`
	RestrictUntilS   int64                `json:"restrict_until_s,omitempty"`
	CanRestrict      bool                 `json:"can_restrict"`
	TopTargets       []store.DeviceTarget `json:"top_targets,omitempty"`
}

func (d *Daemon) ThreatStatus() threat.Status {
	if d.intel == nil {
		return threat.Status{}
	}
	return d.intel.Status()
}

func (d *Daemon) RefreshThreatIntel(ctx context.Context) threat.Status {
	if d.intel == nil {
		return threat.Status{}
	}
	return d.intel.Refresh(ctx)
}

func isRestrictableLANIP(ip string) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !a.Is4() {
		return false
	}
	b := a.As4()
	// Never block gateway (.1), network (.0), or broadcast (.255).
	if b[3] < 2 || b[3] > 254 {
		return false
	}
	if b[0] == 192 && b[1] == 168 {
		return true
	}
	if b[0] == 10 {
		return true
	}
	return b[0] == 172 && b[1] >= 16 && b[1] <= 31
}

func (d *Daemon) RestrictDevice(ctx context.Context, tag string, minutes int, reason, incidentID string) (store.DeviceGuard, error) {
	st := d.Store()
	if st == nil {
		return store.DeviceGuard{}, errors.New("数据库不可用，无法写入受控限网状态")
	}
	if minutes <= 0 {
		minutes = 30
	}
	if minutes < 5 {
		minutes = 5
	}
	if minutes > 120 {
		minutes = 120
	}
	var devIP, devZone string
	d.mu.RLock()
	for _, dev := range d.obs.snapshot.Devices {
		if dev.Known && dev.ID == tag {
			devIP = dev.IP
			devZone = dev.Zone
			break
		}
	}
	d.mu.RUnlock()
	if !isRestrictableLANIP(devIP) {
		return store.DeviceGuard{}, errors.New("未找到可安全限制的在线局域网设备 IP（网关与管理口受保护不可限制）")
	}
	now := time.Now().Unix()
	if strings.TrimSpace(reason) == "" {
		reason = "用户手动触发受控临时限网"
	}
	g := store.DeviceGuard{
		Tag:        tag,
		IP:         devIP,
		Zone:       devZone,
		Reason:     reason,
		IncidentID: incidentID,
		CreatedAt:  now,
		UntilS:     now + int64(minutes)*60,
	}
	if err := st.SetDeviceGuard(ctx, g); err != nil {
		return store.DeviceGuard{}, err
	}
	d.SyncGuardFile(ctx)
	return g, nil
}

func (d *Daemon) UnrestrictDevice(ctx context.Context, tag string) error {
	st := d.Store()
	if st == nil {
		return errors.New("数据库不可用")
	}
	if err := st.DeleteDeviceGuard(ctx, tag); err != nil {
		return err
	}
	d.SyncGuardFile(ctx)
	return nil
}

func (d *Daemon) SyncGuardFile(ctx context.Context) {
	st := d.Store()
	if st == nil {
		return
	}
	now := time.Now().Unix()
	active := st.ListActiveGuards(ctx, now)
	dir := filepath.Dir(guardStateFile)
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return // non-R4S test environment
	}
	payload := struct {
		Updated int64               `json:"updated"`
		Entries []store.DeviceGuard `json:"entries"`
	}{
		Updated: now,
		Entries: active,
	}
	if payload.Entries == nil {
		payload.Entries = []store.DeviceGuard{}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	tmp := guardStateFile + ".tmp"
	if os.WriteFile(tmp, b, 0644) == nil {
		_ = os.Rename(tmp, guardStateFile)
	}
}

func formatFirstSeenText(ts, now int64, loc *time.Location) string {
	if ts <= 0 {
		return "—"
	}
	if loc == nil {
		loc = time.FixedZone("UTC+8", 8*3600)
	}
	t := time.Unix(ts, 0).In(loc)
	nt := time.Unix(now, 0).In(loc)
	if t.Format("2006-01-02") == nt.Format("2006-01-02") {
		return "今天 " + t.Format("15:04")
	}
	if t.Format("2006-01-02") == nt.AddDate(0, 0, -1).Format("2006-01-02") {
		return "昨天 " + t.Format("15:04")
	}
	return t.Format("01-02 15:04")
}

func incidentRiskLevel(ruleID, severity string, threatCount int) string {
	if threatCount >= 2 || severity == "high" || ruleID == "S02" {
		return "高"
	}
	if threatCount == 1 || ruleID == "S01" || ruleID == "D02" {
		return "中高"
	}
	if ruleID == "D03" || ruleID == "D04" || ruleID == "D05" || ruleID == "P01" || ruleID == "P02" {
		return "中"
	}
	return "低"
}

func isDeviceTagHex(s string) bool {
	if len(s) != 12 {
		return false
	}
	for i := 0; i < 12; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func readFieldStr(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func readFieldInt64(m map[string]any, key string) int64 {
	switch v := m[key].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case int:
		return int64(v)
	}
	return 0
}

func (d *Daemon) BuildIncidentInvestigation(ctx context.Context, inc store.IncidentRow, seq int) IncidentInvestigation {
	now := time.Now().Unix()
	loc := d.cfg.Location
	if loc == nil {
		loc = time.FixedZone("UTC+8", 8*3600)
	}
	inv := IncidentInvestigation{
		IncidentID:      inc.ID,
		IncidentNo:      fmt.Sprintf("#%04d", max(1, seq)),
		RuleID:          inc.RuleID,
		DeviceTag:       inc.SubjectAlias,
		DeviceLabel:     inc.SubjectAlias,
		DstIP:           "—",
		Proto:           "—",
		Service:         "—",
		FirstSeenText:   formatFirstSeenText(inc.StartUTCS, now, loc),
		HistoryBehavior: "暂无连接明细",
		ThreatIntel:     "暂无记录",
		ThreatSources:   []string{},
	}

	isDev := isDeviceTagHex(inc.SubjectAlias)
	if isDev {
		labels := d.DeviceLabels(ctx)
		if lb := labels[inc.SubjectAlias]; lb != "" {
			inv.DeviceLabel = lb
		} else {
			inv.DeviceLabel = "终端 " + inc.SubjectAlias[:5]
		}
		d.mu.RLock()
		for _, dev := range d.obs.snapshot.Devices {
			if dev.Known && dev.ID == inc.SubjectAlias {
				inv.DeviceIP = dev.IP
				inv.DeviceZone = dev.Zone
				inv.CanRestrict = isRestrictableLANIP(dev.IP)
				break
			}
		}
		d.mu.RUnlock()
	} else if inc.RuleID == "P02" {
		inv.DeviceLabel = d.PathLabel(inc.SubjectAlias)
	} else if inc.SubjectAlias == "gateway" {
		inv.DeviceLabel = "R4S 网关"
	}

	if isDev {
		merged := map[string]store.DeviceTarget{}
		if st := d.Store(); st != nil {
			for _, g := range st.ListActiveGuards(ctx, now) {
				if g.Tag == inc.SubjectAlias && g.UntilS > now {
					inv.DeviceRestricted = true
					inv.RestrictUntilS = g.UntilS
					break
				}
			}
			for _, t := range st.GetDeviceTopTargets(ctx, inc.SubjectAlias, 12) {
				k := fmt.Sprintf("%s|%d|%s", t.DstKey, t.DstPort, t.Proto)
				merged[k] = t
			}
		}
		// Merge in-memory live targets so investigation works instantaneously before 5-min flush.
		d.mu.RLock()
		for _, t := range d.obs.knownTargets {
			if t.Tag != inc.SubjectAlias {
				continue
			}
			k := fmt.Sprintf("%s|%d|%s", t.DstKey, t.DstPort, t.Proto)
			if cur, ok := merged[k]; !ok || t.TxBytes+t.RxBytes > cur.TxBytes+cur.RxBytes || t.HitCount > cur.HitCount {
				merged[k] = t
			}
		}
		d.mu.RUnlock()
		if len(merged) > 0 {
			list := make([]store.DeviceTarget, 0, len(merged))
			for _, t := range merged {
				list = append(list, t)
			}
			sort.Slice(list, func(i, j int) bool {
				ti, tj := list[i].ThreatHits != "", list[j].ThreatHits != ""
				if ti != tj {
					return ti
				}
				ui, uj := list[i].Service == "" && list[i].DstIP != "", list[j].Service == "" && list[j].DstIP != ""
				if ui != uj && (list[i].TxBytes > 64*1024 || list[j].TxBytes > 64*1024) {
					return ui
				}
				bi, bj := list[i].TxBytes+list[i].RxBytes, list[j].TxBytes+list[j].RxBytes
				if bi != bj {
					return bi > bj
				}
				return list[i].HitCount > list[j].HitCount
			})
			if len(list) > 6 {
				list = list[:6]
			}
			inv.TopTargets = list
		}
	}

	// Parse stored evidence target fields first
	var evs []rules.EvidenceItem
	_ = json.Unmarshal([]byte(inc.EvidenceJSON), &evs)
	var dstIP, host, proto, service, threatHitsStr string
	var dstPort int
	var firstSeen, hitCount, txBytes, rxBytes int64
	for _, ev := range evs {
		if ev.Fields == nil {
			continue
		}
		if s := readFieldStr(ev.Fields, "dst_ip"); s != "" {
			dstIP = s
		}
		if p := readFieldInt64(ev.Fields, "dst_port"); p > 0 {
			dstPort = int(p)
		}
		if s := readFieldStr(ev.Fields, "proto"); s != "" {
			proto = s
		}
		if s := readFieldStr(ev.Fields, "host"); s != "" {
			host = s
		}
		if s := readFieldStr(ev.Fields, "service"); s != "" {
			service = s
		}
		if s := readFieldStr(ev.Fields, "threat_hits"); s != "" {
			threatHitsStr = s
		}
		if v := readFieldInt64(ev.Fields, "first_seen_utc_s"); v > 0 {
			firstSeen = v
		}
		if v := readFieldInt64(ev.Fields, "hit_count"); v > 0 {
			hitCount = v
		}
		if v := readFieldInt64(ev.Fields, "tx_bytes"); v > 0 {
			txBytes = v
		}
		if v := readFieldInt64(ev.Fields, "rx_bytes"); v > 0 {
			rxBytes = v
		}
	}

	// Top destinations belong to the profile, not necessarily to this event.
	if dstIP != "" || host != "" {
		inv.HasTarget = true
		if dstIP != "" {
			inv.DstIP = dstIP
		} else {
			inv.DstIP = host
		}
		inv.DstPort = dstPort
		if proto != "" {
			inv.Proto = strings.ToUpper(proto)
		} else {
			inv.Proto = "TCP"
		}
		inv.Host = host
		if service == "" && host != "" {
			service = threat.ClassifyHost(host)
		}
		if service != "" {
			inv.Service = service
		} else {
			inv.Service = "未知外部服务器"
		}
		if firstSeen > 0 {
			inv.FirstSeenUTCS = firstSeen
			inv.FirstSeenText = formatFirstSeenText(firstSeen, now, loc)
			age := now - firstSeen
			switch {
			case age <= 24*3600:
				inv.HistoryBehavior = "未出现（近 24 小时首次连接）"
			case age <= 3*86400:
				inv.HistoryBehavior = "近期新出现目标"
			default:
				inv.HistoryBehavior = fmt.Sprintf("常规目标（已持续 %d 天）", age/86400)
			}
		} else {
			inv.HistoryBehavior = "未出现"
		}
		inv.HitCount = max(int64(1), hitCount)
		inv.TxBytes = txBytes
		inv.RxBytes = rxBytes

		var sources []string
		if threatHitsStr != "" {
			for _, part := range strings.Split(threatHitsStr, ",") {
				if p := strings.TrimSpace(part); p != "" {
					sources = append(sources, p)
				}
			}
		}
		if d.intel != nil && dstIP != "" {
			for _, s := range d.intel.Lookup(dstIP) {
				exists := false
				for _, cur := range sources {
					if cur == s {
						exists = true
						break
					}
				}
				if !exists {
					sources = append(sources, s)
				}
			}
		}
		if len(sources) > 0 {
			sort.Strings(sources)
			inv.ThreatSources = sources
			inv.ThreatIntel = fmt.Sprintf("命中 %d 个情报源（%s）", len(sources), strings.Join(sources, "、"))
		} else {
			inv.ThreatIntel = "暂无记录"
		}
	}

	inv.RiskLevel = incidentRiskLevel(inc.RuleID, inc.Severity, len(inv.ThreatSources))
	switch {
	case inc.UserLabel == "正常":
		inv.RiskJudgment = "已核实正常"
	case inv.RiskLevel == "高":
		inv.RiskJudgment = "优先调查"
	case inv.RiskLevel == "中高" || inv.RiskLevel == "中":
		inv.RiskJudgment = "需要调查"
	default:
		inv.RiskJudgment = "常规观察"
	}
	return inv
}

func (d *Daemon) BuildInvestigationsMap(ctx context.Context, rows []store.IncidentRow) map[string]IncidentInvestigation {
	out := make(map[string]IncidentInvestigation, len(rows))
	total := len(rows)
	for i, inc := range rows {
		out[inc.ID] = d.BuildIncidentInvestigation(ctx, inc, total-i)
	}
	return out
}

// ForensicContextForAI produces a strictly A03-sanitized forensic map (ZERO IPv4/domain/MAC/URL)
// so DeepSeek can assess "这个连接有没有可能是木马？" cleanly while passing AuditOutboundJSON.
func (d *Daemon) ForensicContextForAI(ctx context.Context, inc store.IncidentRow) map[string]any {
	inv := d.BuildIncidentInvestigation(ctx, inc, 1)
	if !inv.HasTarget {
		return nil
	}
	txMB := math.Round(float64(inv.TxBytes)/1048576.0*100) / 100
	rxMB := math.Round(float64(inv.RxBytes)/1048576.0*100) / 100
	ratio := 0.0
	if rxMB > 0.01 {
		ratio = math.Round(txMB/rxMB*10) / 10
	}
	svc := inv.Service
	if strings.HasPrefix(strings.ToLower(inv.Host), "epdg.") && strings.HasSuffix(strings.ToLower(inv.Host), ".3gppnetwork.org") && (inv.DstPort == 500 || inv.DstPort == 4500) && inv.Proto == "UDP" {
		svc = "运营商网关，可能与无线局域网通话有关"
	}
	if svc == "" {
		svc = "未知外部服务器"
	}
	out := map[string]any{
		"target_port":              inv.DstPort,
		"protocol":                 inv.Proto,
		"service_category":         svc,
		"first_seen_time":          inv.FirstSeenText,
		"connection_count":         inv.HitCount,
		"target_upload_mb":         txMB,
		"target_download_mb":       rxMB,
		"upload_to_download_ratio": ratio,
		"history_behavior":         inv.HistoryBehavior,
		"threat_intel_status":      inv.ThreatIntel,
		"threat_hit_count":         len(inv.ThreatSources),
		"risk_level":               inv.RiskLevel,
	}
	if len(inv.ThreatSources) > 0 {
		out["threat_sources"] = strings.Join(inv.ThreatSources, ",")
	}
	if st := d.Store(); st != nil && isDeviceTagHex(inc.SubjectAlias) {
		evCounts, _ := st.EventsBetween(ctx, inc.SubjectAlias, inc.StartUTCS-7200, inc.StartUTCS+3600)
		if len(evCounts) > 0 {
			out["correlated_2h_rules"] = evCounts
		}
	}
	return out
}
