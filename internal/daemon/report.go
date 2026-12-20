package daemon

import (
	"context"
	"math"
	"sort"
	"strings"
	"time"

	"netmind/internal/store"
)

// CorrelatedGroup merges multiple events for the same device within a 2-hour window
// into a chronological timeline (Cross-Event Correlation Analysis).
type CorrelatedGroup struct {
	Subject     string           `json:"subject"`
	DeviceLabel string           `json:"device_label"`
	Severity    string           `json:"severity"`
	StartUTCS   int64            `json:"start_utc_s"`
	EndUTCS     int64            `json:"end_utc_s"`
	Count       int              `json:"count"`
	Summary     string           `json:"summary"`
	Steps       []CorrelatedStep `json:"steps"`
}

type CorrelatedStep struct {
	ID        string `json:"id"`
	RuleID    string `json:"rule_id"`
	Title     string `json:"title"`
	TimeHK    string `json:"time_hk"`
	StartUTCS int64  `json:"start_utc_s"`
	UserLabel string `json:"user_label"`
}

// BuildCorrelatedTimelines groups multi-event chains per device/subject within 2h windows.
func (d *Daemon) BuildCorrelatedTimelines(live []store.IncidentRow) []CorrelatedGroup {
	loc := d.cfg.Location
	if loc == nil {
		loc = time.FixedZone("UTC+8", 8*3600)
	}
	bySubj := map[string][]store.IncidentRow{}
	for _, inc := range live {
		if inc.SubjectAlias == "" {
			continue
		}
		bySubj[inc.SubjectAlias] = append(bySubj[inc.SubjectAlias], inc)
	}
	var out []CorrelatedGroup
	for subj, list := range bySubj {
		if len(list) < 2 {
			continue
		}
		sort.Slice(list, func(i, j int) bool { return list[i].StartUTCS < list[j].StartUTCS })
		var cur []store.IncidentRow
		flush := func() {
			if len(cur) < 2 {
				cur = nil
				return
			}
			sev := "info"
			ruleSet := map[string]bool{}
			steps := make([]CorrelatedStep, 0, len(cur))
			label := cur[len(cur)-1].DeviceLabel
			if label == "" {
				label = subj
			}
			for _, it := range cur {
				ruleSet[it.RuleID] = true
				if it.RuleID == "S02" || it.RuleID == "D02+S02" || it.Severity == "high" {
					sev = "high"
				} else if sev != "high" && (it.RuleID == "D02" || it.RuleID == "D03" || it.RuleID == "S01" || it.RuleID == "P02") {
					sev = "warning"
				}
				steps = append(steps, CorrelatedStep{
					ID:        it.ID,
					RuleID:    it.RuleID,
					Title:     it.Title,
					TimeHK:    time.Unix(it.StartUTCS, 0).In(loc).Format("01-02 15:04"),
					StartUTCS: it.StartUTCS,
					UserLabel: it.UserLabel,
				})
			}
			var rules []string
			for r := range ruleSet {
				rules = append(rules, r)
			}
			sort.Strings(rules)
			out = append(out, CorrelatedGroup{
				Subject:     subj,
				DeviceLabel: label,
				Severity:    sev,
				StartUTCS:   cur[0].StartUTCS,
				EndUTCS:     cur[len(cur)-1].EndUTCS,
				Count:       len(cur),
				Summary:     "两小时内连续出现 " + itoa(len(cur)) + " 条关联活动（" + strings.Join(rules, " + ") + "），已自动归并成时间线，同时保留正常应用同步/更新等合理解释。",
				Steps:       steps,
			})
			cur = nil
		}
		for _, it := range list {
			if len(cur) > 0 && it.StartUTCS-cur[len(cur)-1].EndUTCS > 7200 {
				flush()
			}
			cur = append(cur, it)
		}
		flush()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EndUTCS > out[j].EndUTCS })
	return out
}

// BuildRiskTrend returns daily event counts over the last N days (UTC+8).
func (d *Daemon) BuildRiskTrend(live []store.IncidentRow, days int) []map[string]any {
	if days <= 0 || days > 30 {
		days = 7
	}
	loc := d.cfg.Location
	if loc == nil {
		loc = time.FixedZone("UTC+8", 8*3600)
	}
	now := time.Now().In(loc)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	type dayAgg struct {
		date       string
		total      int
		alerts     int
		newDevices int
	}
	buckets := make([]dayAgg, days)
	index := map[string]int{}
	for i := 0; i < days; i++ {
		dt := today.AddDate(0, 0, -(days - 1 - i))
		key := dt.Format("01-02")
		buckets[i] = dayAgg{date: key}
		index[key] = i
	}
	for _, inc := range live {
		key := time.Unix(inc.EndUTCS, 0).In(loc).Format("01-02")
		if idx, ok := index[key]; ok {
			buckets[idx].total++
			if inc.RuleID == "D01" {
				buckets[idx].newDevices++
			} else if inc.RuleID != "H01" {
				buckets[idx].alerts++
			}
		}
	}
	out := make([]map[string]any, 0, days)
	for _, b := range buckets {
		out = append(out, map[string]any{
			"date":        b.date,
			"total":       b.total,
			"alerts":      b.alerts,
			"new_devices": b.newDevices,
		})
	}
	return out
}

// BuildPeriodReport builds a real Daily (24h), Weekly (7d), or Monthly (30d) network & security report.
func (d *Daemon) BuildPeriodReport(ctx context.Context, period string) map[string]any {
	loc := d.cfg.Location
	if loc == nil {
		loc = time.FixedZone("UTC+8", 8*3600)
	}
	now := time.Now().UTC()
	end := now.Unix()
	var start int64
	var label string
	var days int
	switch strings.ToLower(strings.TrimSpace(period)) {
	case "week", "7d":
		period = "week"
		label = "近 7 天周报"
		days = 7
		start = end - 7*86400
	case "month", "30d":
		period = "month"
		label = "近 30 天月报"
		days = 30
		start = end - 30*86400
	default:
		period = "day"
		label = "近 24 小时日报"
		days = 1
		start = end - 86400
	}

	st := d.Store()
	var downBytes, upBytes, validSec float64
	var peakUpKbps, peakDownKbps float64
	var peakUpTimeHK string
	type trendPoint struct {
		Label  string  `json:"label"`
		DownMB float64 `json:"down_mb"`
		UpMB   float64 `json:"up_mb"`
	}
	var trend []trendPoint

	if st != nil {
		if period == "day" {
			rows, _ := st.QueryMinuteRollupsRange(ctx, "r4s-live", "eth0", start, end, 2000)
			byHour := map[string]*trendPoint{}
			var order []string
			for _, m := range rows {
				if m.DownBytes == nil || m.UpBytes == nil {
					continue
				}
				downBytes += *m.DownBytes
				upBytes += *m.UpBytes
				validSec += math.Min(m.ValidS, 60)
				if m.EligibleForPeak && m.UpKbps != nil && *m.UpKbps > peakUpKbps {
					peakUpKbps = *m.UpKbps
					peakUpTimeHK = time.Unix(m.MinuteUTCS, 0).In(loc).Format("01-02 15:04")
				}
				if m.EligibleForPeak && m.DownKbps != nil && *m.DownKbps > peakDownKbps {
					peakDownKbps = *m.DownKbps
				}
				hk := time.Unix(m.MinuteUTCS, 0).In(loc).Format("15:00")
				tp := byHour[hk]
				if tp == nil {
					tp = &trendPoint{Label: hk}
					byHour[hk] = tp
					order = append(order, hk)
				}
				tp.DownMB += *m.DownBytes / 1048576.0
				tp.UpMB += *m.UpBytes / 1048576.0
			}
			for _, k := range order {
				tp := byHour[k]
				tp.DownMB = math.Round(tp.DownMB*100) / 100
				tp.UpMB = math.Round(tp.UpMB*100) / 100
				trend = append(trend, *tp)
			}
		} else {
			rows, _ := st.QueryHourRollupsRange(ctx, "r4s-live", "eth0", start, end, 744)
			byDay := map[string]*trendPoint{}
			var order []string
			for _, h := range rows {
				if h.DownBytes == nil || h.UpBytes == nil {
					continue
				}
				downBytes += *h.DownBytes
				upBytes += *h.UpBytes
				validSec += math.Min(h.ValidS, 3600)
				if h.UpPeakKbps != nil && *h.UpPeakKbps > peakUpKbps {
					peakUpKbps = *h.UpPeakKbps
					peakUpTimeHK = time.Unix(h.HourUTCS, 0).In(loc).Format("01-02 15:04")
				}
				if h.DownPeakKbps != nil && *h.DownPeakKbps > peakDownKbps {
					peakDownKbps = *h.DownPeakKbps
				}
				dk := time.Unix(h.HourUTCS, 0).In(loc).Format("01-02")
				tp := byDay[dk]
				if tp == nil {
					tp = &trendPoint{Label: dk}
					byDay[dk] = tp
					order = append(order, dk)
				}
				tp.DownMB += *h.DownBytes / 1048576.0
				tp.UpMB += *h.UpBytes / 1048576.0
			}
			for _, k := range order {
				tp := byDay[k]
				tp.DownMB = math.Round(tp.DownMB*100) / 100
				tp.UpMB = math.Round(tp.UpMB*100) / 100
				trend = append(trend, *tp)
			}
		}
	}
	coveragePct := 0.0
	if end > start && validSec > 0 {
		coveragePct = math.Min(100.0, math.Round((validSec*100.0/float64(end-start))*10)/10)
	}

	// Top devices in window (device_intervals retains 7 days)
	labels := d.DeviceLabels(ctx)
	var topDevices []map[string]any
	if st != nil {
		devStart := start
		if end-devStart > 7*86400 {
			devStart = end - 7*86400
		}
		usage, _ := st.DeviceUsageBetween(ctx, devStart, end+1)
		sort.Slice(usage, func(i, j int) bool { return (usage[i].Up + usage[i].Down) > (usage[j].Up + usage[j].Down) })
		for i, u := range usage {
			if i >= 10 {
				break
			}
			name := labels[u.Tag]
			if name == "" && len(u.Tag) >= 5 {
				name = "设备 " + u.Tag[:5] + " · " + u.Zone
			}
			topDevices = append(topDevices, map[string]any{
				"tag":       u.Tag,
				"name":      name,
				"zone":      u.Zone,
				"down":      u.Down,
				"up":        u.Up,
				"valid_min": math.Round((float64(u.Sec)/60.0)*10) / 10,
				"max_links": u.Links,
			})
		}
	}

	// Route probe summary in window (path_results retains 7 days)
	var routes []map[string]any
	if st != nil {
		pStart := start
		if end-pStart > 7*86400 {
			pStart = end - 7*86400
		}
		probes, _ := st.ProbeRange(ctx, pStart, end+1)
		for _, pathName := range []string{"国内 HTTPS", "境外 HTTPS"} {
			var ms []int64
			var fails int
			var latest int64 = -1
			for _, p := range probes {
				if p.Path != pathName {
					continue
				}
				if p.MS >= 0 {
					ms = append(ms, p.MS)
					latest = p.MS
				} else {
					fails++
				}
			}
			total := len(ms) + fails
			if total == 0 {
				continue
			}
			sort.Slice(ms, func(i, j int) bool { return ms[i] < ms[j] })
			var med, p95 float64
			if len(ms) > 0 {
				med = float64(ms[(len(ms)-1)/2]+ms[len(ms)/2]) / 2.0
				p95 = float64(ms[(len(ms)*95-1)/100])
			}
			avail := math.Round((float64(len(ms))*100.0/float64(total))*10) / 10
			routes = append(routes, map[string]any{
				"path":             pathName,
				"label":            d.PathLabel(pathName),
				"success":          len(ms),
				"failures":         fails,
				"availability_pct": avail,
				"median_ms":        med,
				"p95_ms":           p95,
				"latest_ms":        latest,
			})
		}
	}

	// Security & incidents in window
	liveIncs, _, _ := d.ListIncidents(ctx)
	var periodIncs []store.IncidentRow
	byRule := map[string]int{}
	secAlerts := 0
	newDevs := 0
	unreviewed := 0
	for _, inc := range liveIncs {
		if inc.EndUTCS < start || inc.StartUTCS > end {
			continue
		}
		periodIncs = append(periodIncs, inc)
		byRule[inc.RuleID]++
		if inc.UserLabel != "正常" {
			unreviewed++
		}
		if inc.RuleID == "D01" {
			newDevs++
		} else if inc.RuleID != "H01" {
			secAlerts++
		}
	}
	trendDays := days
	if trendDays < 7 {
		trendDays = 7
	}
	if trendDays > 14 {
		trendDays = 14
	}

	return map[string]any{
		"period":                period,
		"label":                 label,
		"start_utc_s":           start,
		"end_utc_s":             end,
		"start_hk":              time.Unix(start, 0).In(loc).Format("2006-01-02 15:04"),
		"end_hk":                time.Unix(end, 0).In(loc).Format("2006-01-02 15:04"),
		"device_retention_days": 7,
		"traffic": map[string]any{
			"down_bytes":     int64(downBytes),
			"up_bytes":       int64(upBytes),
			"coverage_pct":   coveragePct,
			"peak_up_kbps":   math.Round(peakUpKbps*100) / 100,
			"peak_down_kbps": math.Round(peakDownKbps*100) / 100,
			"peak_up_time":   peakUpTimeHK,
			"trend":          trend,
		},
		"top_devices": topDevices,
		"routes":      routes,
		"security": map[string]any{
			"total_events":       len(periodIncs),
			"security_alerts":    secAlerts,
			"new_device_notices": newDevs,
			"unreviewed_events":  unreviewed,
			"by_rule":            byRule,
			"risk_trend":         d.BuildRiskTrend(liveIncs, trendDays),
			"correlated_groups":  d.BuildCorrelatedTimelines(periodIncs),
		},
		"openclash": d.OpenClashOverview(ctx),
		"runtime":   d.RuntimeStatus(ctx),
	}
}
