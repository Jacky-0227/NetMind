package store

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/bits"
	"sort"
	"strings"
	"time"
)

type DeviceTarget struct {
	Tag             string `json:"tag"`
	DstKey          string `json:"dst_key"`
	DstIP           string `json:"dst_ip"`
	DstPort         int    `json:"dst_port"`
	Proto           string `json:"proto"`
	Host            string `json:"host,omitempty"`
	Service         string `json:"service,omitempty"`
	FirstSeen       int64  `json:"first_seen"`
	LastSeen        int64  `json:"last_seen"`
	HitCount        int64  `json:"hit_count"`
	TxBytes         int64  `json:"tx_bytes"`
	RxBytes         int64  `json:"rx_bytes"`
	HoursMask       int64  `json:"hours_mask"`
	PeriodicBuckets int64  `json:"periodic_buckets"`
	LastBucket      int64  `json:"last_bucket"`
	ThreatHits      string `json:"threat_hits,omitempty"`
}

func (t DeviceTarget) DistinctHours() int {
	return bits.OnesCount64(uint64(t.HoursMask) & ((1 << 24) - 1))
}

type DeviceGuard struct {
	Tag        string `json:"tag"`
	IP         string `json:"ip"`
	Zone       string `json:"zone"`
	Reason     string `json:"reason"`
	IncidentID string `json:"incident_id,omitempty"`
	CreatedAt  int64  `json:"created_at"`
	UntilS     int64  `json:"until_s"`
}

type DeviceProfile struct {
	Tag             string         `json:"tag"`
	FirstSeenUTCS   int64          `json:"first_seen_utc_s"`
	FirstSeenDate   string         `json:"first_seen_date"`
	OnlineHours     float64        `json:"online_hours"`
	ActiveDays      int            `json:"active_days"`
	DailyDownBytes  int64          `json:"daily_down_bytes"`
	DailyUpBytes    int64          `json:"daily_up_bytes"`
	UsualHours      string         `json:"usual_hours"`
	TopServices     []string       `json:"top_services"`
	NewTargets30d   int            `json:"new_targets_30d"`
	TotalTargets30d int            `json:"total_targets_30d"`
	ThreatHits      int            `json:"threat_hits"`
	RiskLevel       string         `json:"risk_level"`
	Restricted      bool           `json:"restricted"`
	RestrictUntilS  int64          `json:"restrict_until_s,omitempty"`
	RecentTargets   []DeviceTarget `json:"recent_targets"`
}

func (s *Store) UpsertDeviceTargets(ctx context.Context, items []DeviceTarget, now int64) error {
	if len(items) == 0 {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO device_targets(
	tag, dst_key, dst_ip, dst_port, proto, host, service,
	first_seen, last_seen, hit_count, tx_bytes, rx_bytes,
	hours_mask, periodic_buckets, last_bucket, threat_hits
) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(tag, dst_key, dst_port, proto) DO UPDATE SET
	dst_ip = CASE WHEN excluded.dst_ip != '' THEN excluded.dst_ip ELSE device_targets.dst_ip END,
	host = CASE WHEN excluded.host != '' THEN excluded.host ELSE device_targets.host END,
	service = CASE WHEN excluded.service != '' THEN excluded.service ELSE device_targets.service END,
	first_seen = MIN(device_targets.first_seen, excluded.first_seen),
	last_seen = MAX(device_targets.last_seen, excluded.last_seen),
	hit_count = device_targets.hit_count + excluded.hit_count,
	tx_bytes = device_targets.tx_bytes + excluded.tx_bytes,
	rx_bytes = device_targets.rx_bytes + excluded.rx_bytes,
	hours_mask = device_targets.hours_mask | excluded.hours_mask,
	periodic_buckets = CASE WHEN excluded.last_bucket > device_targets.last_bucket THEN device_targets.periodic_buckets + 1 ELSE device_targets.periodic_buckets END,
	last_bucket = MAX(device_targets.last_bucket, excluded.last_bucket),
	threat_hits = CASE WHEN excluded.threat_hits != '' THEN excluded.threat_hits ELSE device_targets.threat_hits END
`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, it := range items {
		if it.Tag == "" || it.DstKey == "" {
			continue
		}
		if _, err := stmt.ExecContext(ctx,
			it.Tag, it.DstKey, it.DstIP, it.DstPort, it.Proto, it.Host, it.Service,
			it.FirstSeen, it.LastSeen, max(int64(0), it.HitCount), max(int64(0), it.TxBytes), max(int64(0), it.RxBytes),
			it.HoursMask, max(int64(1), it.PeriodicBuckets), it.LastBucket, it.ThreatHits,
		); err != nil {
			return err
		}
	}

	cutoff := now - 30*86400
	if _, err := tx.ExecContext(ctx, "DELETE FROM device_targets WHERE last_seen < ?", cutoff); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) UpdateDeviceMeta(ctx context.Context, items []Interval, loc *time.Location) error {
	if len(items) == 0 {
		return nil
	}
	if loc == nil {
		loc = time.FixedZone("UTC+8", 8*3600)
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	type agg struct {
		zone      string
		firstSeen int64
		lastSeen  int64
		sec       int64
		up        int64
		down      int64
		days      map[string]bool
		lastDay   string
		hours     [24]int64
	}
	byTag := map[string]*agg{}
	for _, iv := range items {
		if iv.Tag == "" {
			continue
		}
		a := byTag[iv.Tag]
		if a == nil {
			a = &agg{zone: iv.Zone, firstSeen: iv.Stamp, lastSeen: iv.Stamp, days: map[string]bool{}}
			byTag[iv.Tag] = a
		}
		if iv.Stamp < a.firstSeen {
			a.firstSeen = iv.Stamp
		}
		if iv.Stamp > a.lastSeen {
			a.lastSeen = iv.Stamp
		}
		if iv.Zone != "" {
			a.zone = iv.Zone
		}
		a.sec += iv.Sec
		a.up += iv.Up
		a.down += iv.Down
		lt := time.Unix(iv.Stamp, 0).In(loc)
		day := lt.Format("2006-01-02")
		a.days[day] = true
		if day > a.lastDay {
			a.lastDay = day
		}
		if iv.Sec > 0 && (iv.Up+iv.Down > 0 || iv.Links > 0) {
			a.hours[lt.Hour()] += iv.Sec
		}
	}

	for tag, a := range byTag {
		var zone, lastDay, histJSON string
		var firstSeen, lastSeen, onlineSec, totalUp, totalDown int64
		var activeDays int
		err := tx.QueryRowContext(ctx, `SELECT zone,first_seen,last_seen,online_sec,total_up,total_down,active_days,last_day,hour_hist_json FROM device_meta WHERE tag=?`, tag).
			Scan(&zone, &firstSeen, &lastSeen, &onlineSec, &totalUp, &totalDown, &activeDays, &lastDay, &histJSON)
		var hours [24]int64
		if err != nil {
			firstSeen = a.firstSeen
			lastSeen = a.lastSeen
			zone = a.zone
			activeDays = max(1, len(a.days))
			lastDay = a.lastDay
		} else {
			if a.firstSeen < firstSeen {
				firstSeen = a.firstSeen
			}
			if a.lastSeen > lastSeen {
				lastSeen = a.lastSeen
			}
			if a.zone != "" {
				zone = a.zone
			}
			var existing []int64
			_ = json.Unmarshal([]byte(histJSON), &existing)
			for i := 0; i < 24 && i < len(existing); i++ {
				hours[i] = existing[i]
			}
			if a.lastDay > lastDay {
				activeDays++
				lastDay = a.lastDay
			}
		}
		onlineSec += a.sec
		totalUp += a.up
		totalDown += a.down
		for i := 0; i < 24; i++ {
			hours[i] += a.hours[i]
		}
		hb, _ := json.Marshal(hours[:])
		if _, err := tx.ExecContext(ctx, `
INSERT INTO device_meta(tag,zone,first_seen,last_seen,online_sec,total_up,total_down,active_days,last_day,hour_hist_json)
VALUES(?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(tag) DO UPDATE SET
	zone=excluded.zone, first_seen=excluded.first_seen, last_seen=excluded.last_seen,
	online_sec=excluded.online_sec, total_up=excluded.total_up, total_down=excluded.total_down,
	active_days=excluded.active_days, last_day=excluded.last_day, hour_hist_json=excluded.hour_hist_json
`, tag, zone, firstSeen, lastSeen, onlineSec, totalUp, totalDown, max(1, activeDays), lastDay, string(hb)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// BackfillDeviceMeta populates device_meta once from existing device_intervals if empty.
func (s *Store) BackfillDeviceMeta(ctx context.Context, loc *time.Location) error {
	var cnt int
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM device_meta").Scan(&cnt); err != nil || cnt > 0 {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, "SELECT stamp,tag,zone,sec,up,down,links FROM device_intervals ORDER BY stamp ASC")
	if err != nil {
		return err
	}
	var all []Interval
	for rows.Next() {
		var iv Interval
		if rows.Scan(&iv.Stamp, &iv.Tag, &iv.Zone, &iv.Sec, &iv.Up, &iv.Down, &iv.Links) == nil {
			all = append(all, iv)
		}
	}
	rows.Close()
	if len(all) == 0 {
		return nil
	}
	return s.UpdateDeviceMeta(ctx, all, loc)
}

func formatUsualHours(hours []int64) string {
	var total int64
	for _, v := range hours {
		total += v
	}
	if total <= 0 || len(hours) < 24 {
		return "样本积累中"
	}
	// Mark hours with meaningful activity (>= 25% of average active hour).
	nonZero := 0
	for _, v := range hours {
		if v > 0 {
			nonZero++
		}
	}
	if nonZero >= 21 {
		return "全天常驻（00:00–24:00）"
	}
	thresh := total / int64(max(1, nonZero)*3)
	var active []int
	for h := 0; h < 24; h++ {
		if hours[h] >= thresh && hours[h] > 0 {
			active = append(active, h)
		}
	}
	if len(active) == 0 {
		return "全天间歇在线"
	}
	// Find largest contiguous gap in circular 24h clock to determine natural start..end range.
	if len(active) == 1 {
		return fmt.Sprintf("%02d:00–%02d:59", active[0], active[0])
	}
	bestGap := -1
	startIdx := 0
	for i := 0; i < len(active); i++ {
		next := active[(i+1)%len(active)]
		gap := (next - active[i] + 24) % 24
		if gap > bestGap {
			bestGap = gap
			startIdx = (i + 1) % len(active)
		}
	}
	startH := active[startIdx]
	endH := active[(startIdx+len(active)-1)%len(active)]
	return fmt.Sprintf("%02d:00–%02d:30", startH, endH)
}

func (s *Store) LoadKnownTargets(ctx context.Context) map[string]DeviceTarget {
	out := map[string]DeviceTarget{}
	rows, err := s.db.QueryContext(ctx, `SELECT tag,dst_key,dst_ip,dst_port,proto,host,service,first_seen,last_seen,hit_count,tx_bytes,rx_bytes,hours_mask,periodic_buckets,last_bucket,threat_hits FROM device_targets`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var t DeviceTarget
		if rows.Scan(&t.Tag, &t.DstKey, &t.DstIP, &t.DstPort, &t.Proto, &t.Host, &t.Service, &t.FirstSeen, &t.LastSeen, &t.HitCount, &t.TxBytes, &t.RxBytes, &t.HoursMask, &t.PeriodicBuckets, &t.LastBucket, &t.ThreatHits) == nil {
			k := fmt.Sprintf("%s|%s|%d|%s", t.Tag, t.DstKey, t.DstPort, t.Proto)
			out[k] = t
		}
	}
	return out
}

func (s *Store) QueryDeviceProfiles(ctx context.Context, now int64, loc *time.Location) map[string]DeviceProfile {
	if loc == nil {
		loc = time.FixedZone("UTC+8", 8*3600)
	}
	out := map[string]DeviceProfile{}

	// 1. Load cumulative metadata
	rows, err := s.db.QueryContext(ctx, `SELECT tag,first_seen,last_seen,online_sec,total_up,total_down,active_days,hour_hist_json FROM device_meta`)
	if err == nil {
		for rows.Next() {
			var tag, histJSON string
			var firstSeen, lastSeen, onlineSec, totalUp, totalDown int64
			var activeDays int
			if rows.Scan(&tag, &firstSeen, &lastSeen, &onlineSec, &totalUp, &totalDown, &activeDays, &histJSON) == nil {
				var hours []int64
				_ = json.Unmarshal([]byte(histJSON), &hours)
				days := math.Max(1.0, float64(activeDays))
				if spanDays := float64(max(int64(1), now-firstSeen)) / 86400.0; spanDays > 1.0 && spanDays < days {
					days = spanDays
				}
				if activeDays <= 1 && onlineSec > 0 {
					// Use observed fractional day floor (at least 1 day so daily avg is never inflated)
					days = 1.0
				}
				out[tag] = DeviceProfile{
					Tag:            tag,
					FirstSeenUTCS:  firstSeen,
					FirstSeenDate:  time.Unix(firstSeen, 0).In(loc).Format("2006-01-02"),
					OnlineHours:    math.Round(float64(onlineSec)/36.0) / 100.0,
					ActiveDays:     max(1, activeDays),
					DailyDownBytes: int64(float64(totalDown) / days),
					DailyUpBytes:   int64(float64(totalUp) / days),
					UsualHours:     formatUsualHours(hours),
					TopServices:    []string{},
					RiskLevel:      "低",
					RecentTargets:  []DeviceTarget{},
				}
			}
		}
		rows.Close()
	}

	// 2. Enrich with observed external targets (last 30d)
	cutoff30d := now - 30*86400
	tRows, err := s.db.QueryContext(ctx, `SELECT tag,dst_key,dst_ip,dst_port,proto,host,service,first_seen,last_seen,hit_count,tx_bytes,rx_bytes,hours_mask,periodic_buckets,last_bucket,threat_hits FROM device_targets WHERE last_seen >= ? ORDER BY last_seen DESC`, cutoff30d)
	svcWeight := map[string]map[string]int64{}
	targetsByTag := map[string][]DeviceTarget{}
	if err == nil {
		for tRows.Next() {
			var t DeviceTarget
			if tRows.Scan(&t.Tag, &t.DstKey, &t.DstIP, &t.DstPort, &t.Proto, &t.Host, &t.Service, &t.FirstSeen, &t.LastSeen, &t.HitCount, &t.TxBytes, &t.RxBytes, &t.HoursMask, &t.PeriodicBuckets, &t.LastBucket, &t.ThreatHits) == nil {
				targetsByTag[t.Tag] = append(targetsByTag[t.Tag], t)
				if t.Service != "" {
					if svcWeight[t.Tag] == nil {
						svcWeight[t.Tag] = map[string]int64{}
					}
					svcWeight[t.Tag][t.Service] += max(int64(1), t.HitCount) + (t.TxBytes+t.RxBytes)/65536
				}
			}
		}
		tRows.Close()
	}

	// 3. Load active guards & recent unreviewed incidents for risk level
	guards := map[string]DeviceGuard{}
	for _, g := range s.ListActiveGuards(ctx, now) {
		guards[g.Tag] = g
	}
	openRisk := map[string]string{}
	iRows, err := s.db.QueryContext(ctx, `SELECT subject_alias,rule_id,severity FROM incidents WHERE is_synthetic=0 AND user_label != '正常' AND created_at >= ?`, now-7*86400)
	if err == nil {
		rank := map[string]int{"低": 1, "中": 2, "中高": 3, "高": 4}
		for iRows.Next() {
			var subj, ruleID, sev string
			if iRows.Scan(&subj, &ruleID, &sev) == nil {
				lv := "低"
				switch {
				case sev == "high" || ruleID == "S02":
					lv = "高"
				case ruleID == "S01" || ruleID == "D02":
					lv = "中高"
				case ruleID == "D03" || ruleID == "D04" || ruleID == "D05":
					lv = "中"
				}
				if rank[lv] > rank[openRisk[subj]] {
					openRisk[subj] = lv
				}
			}
		}
		iRows.Close()
	}

	for tag, targets := range targetsByTag {
		p, ok := out[tag]
		if !ok {
			p = DeviceProfile{Tag: tag, FirstSeenUTCS: now, FirstSeenDate: time.Unix(now, 0).In(loc).Format("2006-01-02"), UsualHours: "样本积累中", RiskLevel: "低"}
		}
		p.TotalTargets30d = len(targets)
		for _, t := range targets {
			if t.FirstSeen >= cutoff30d {
				p.NewTargets30d++
			}
			if t.ThreatHits != "" {
				p.ThreatHits++
			}
		}
		// Top services by weight
		type kv struct {
			k string
			v int64
		}
		var sw []kv
		for k, v := range svcWeight[tag] {
			sw = append(sw, kv{k, v})
		}
		sort.Slice(sw, func(i, j int) bool { return sw[i].v > sw[j].v })
		p.TopServices = nil
		for i := 0; i < len(sw) && i < 5; i++ {
			p.TopServices = append(p.TopServices, sw[i].k)
		}
		// Sort recent targets: threat hits first, then unknown high-tx, then total bytes
		sort.Slice(targets, func(i, j int) bool {
			ti, tj := targets[i].ThreatHits != "", targets[j].ThreatHits != ""
			if ti != tj {
				return ti
			}
			ui, uj := targets[i].Service == "" && targets[i].DstIP != "", targets[j].Service == "" && targets[j].DstIP != ""
			if ui != uj && (targets[i].TxBytes > 512*1024 || targets[j].TxBytes > 512*1024) {
				return ui
			}
			bi := targets[i].TxBytes + targets[i].RxBytes
			bj := targets[j].TxBytes + targets[j].RxBytes
			if bi != bj {
				return bi > bj
			}
			return targets[i].HitCount > targets[j].HitCount
		})
		if len(targets) > 12 {
			targets = targets[:12]
		}
		p.RecentTargets = targets
		out[tag] = p
	}

	for tag, p := range out {
		if lv := openRisk[tag]; lv != "" {
			p.RiskLevel = lv
		}
		if p.ThreatHits > 0 && p.RiskLevel == "低" {
			p.RiskLevel = "中高"
		}
		if g, ok := guards[tag]; ok && g.UntilS > now {
			p.Restricted = true
			p.RestrictUntilS = g.UntilS
		}
		if p.TopServices == nil {
			p.TopServices = []string{}
		}
		if p.RecentTargets == nil {
			p.RecentTargets = []DeviceTarget{}
		}
		out[tag] = p
	}
	return out
}

func (s *Store) GetDeviceTopTargets(ctx context.Context, tag string, limit int) []DeviceTarget {
	if limit <= 0 {
		limit = 8
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT tag,dst_key,dst_ip,dst_port,proto,host,service,first_seen,last_seen,hit_count,tx_bytes,rx_bytes,hours_mask,periodic_buckets,last_bucket,threat_hits
FROM device_targets WHERE tag=?
ORDER BY (threat_hits != '') DESC, (service = '' AND dst_ip != '') DESC, tx_bytes DESC, hit_count DESC
LIMIT ?`, tag, limit)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []DeviceTarget
	for rows.Next() {
		var t DeviceTarget
		if rows.Scan(&t.Tag, &t.DstKey, &t.DstIP, &t.DstPort, &t.Proto, &t.Host, &t.Service, &t.FirstSeen, &t.LastSeen, &t.HitCount, &t.TxBytes, &t.RxBytes, &t.HoursMask, &t.PeriodicBuckets, &t.LastBucket, &t.ThreatHits) == nil {
			out = append(out, t)
		}
	}
	return out
}

func (s *Store) ListActiveGuards(ctx context.Context, now int64) []DeviceGuard {
	rows, err := s.db.QueryContext(ctx, `SELECT tag,ip,zone,reason,incident_id,created_at,until_s FROM device_guards WHERE until_s > ? ORDER BY until_s DESC`, now)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []DeviceGuard
	for rows.Next() {
		var g DeviceGuard
		if rows.Scan(&g.Tag, &g.IP, &g.Zone, &g.Reason, &g.IncidentID, &g.CreatedAt, &g.UntilS) == nil {
			out = append(out, g)
		}
	}
	return out
}

func (s *Store) SetDeviceGuard(ctx context.Context, g DeviceGuard) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO device_guards(tag,ip,zone,reason,incident_id,created_at,until_s)
VALUES(?,?,?,?,?,?,?)
ON CONFLICT(tag) DO UPDATE SET
	ip=excluded.ip, zone=excluded.zone, reason=excluded.reason,
	incident_id=excluded.incident_id, created_at=excluded.created_at, until_s=excluded.until_s
`, g.Tag, g.IP, g.Zone, strings.TrimSpace(g.Reason), g.IncidentID, g.CreatedAt, g.UntilS)
	return err
}

func (s *Store) DeleteDeviceGuard(ctx context.Context, tag string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM device_guards WHERE tag=?", tag)
	return err
}

func (s *Store) FirstSeenTargets(ctx context.Context, tag string, start, end int64) []DeviceTarget {
	rows, err := s.db.QueryContext(ctx, `SELECT dst_ip,host,dst_port,proto FROM device_targets WHERE tag=? AND first_seen BETWEEN ? AND ? AND dst_ip!='' AND service='' ORDER BY first_seen,dst_ip`, tag, start, end)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var list []DeviceTarget
	for rows.Next() {
		var t DeviceTarget
		if rows.Scan(&t.DstIP, &t.Host, &t.DstPort, &t.Proto) == nil {
			list = append(list, t)
		}
	}
	return list
}
