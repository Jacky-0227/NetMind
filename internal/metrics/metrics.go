package metrics

import (
	"fmt"
	"math"
	"sort"
	"time"
	_ "time/tzdata"

	"netmind/internal/store"
)

const (
	DefaultInterfacePeriodS = 10.0
	DefaultQueuePeriodS     = 30.0
	PeakCoverageThreshold   = 90.0
	ConntrackLimitDefault   = 65535
)

type InterfaceMeta struct {
	Ifname      string `json:"ifname"`
	Code        string `json:"code"`
	Label       string `json:"label"`
	Description string `json:"description"`
	IsWAN       bool   `json:"is_wan"`
}

var KnownInterfaces = []InterfaceMeta{
	{Ifname: "eth0", Code: "WAN", Label: "WAN", Description: "接收计为下行，发送计为上行。覆盖穿过 R4S 的总流量，含网关自身、代理外层与直连业务；不含电脑直连光猫的绕行流量。", IsWAN: true},
	{Ifname: "eth1.50", Code: "Proxy", Label: "Proxy (52段)", Description: "从设备发往网关计为上行，含 SSH 管理、局域网通信及分流后直连业务。绝不与 WAN 相加。", IsWAN: false},
	{Ifname: "eth1.20", Code: "Direct", Label: "Direct (20段)", Description: "直连业务网段，从设备发往网关计为上行。零增量仅表示窗口内计数未变，不代表受控验证通过。", IsWAN: false},
	{Ifname: "eth1.60", Code: "Game", Label: "Game (60段)", Description: "游戏业务网段，从设备发往网关计为上行。接口字节无法单独反映游戏时延或无线质量。", IsWAN: false},
	{Ifname: "br-lan", Code: "LAN", Label: "管理网 (50段)", Description: "管理桥仅作观察，无法覆盖同一交换网内全部二层直连流量。", IsWAN: false},
}

func MetaForInterface(ifname string) InterfaceMeta {
	for _, m := range KnownInterfaces {
		if m.Ifname == ifname {
			return m
		}
	}
	return InterfaceMeta{Ifname: ifname, Code: ifname, Label: ifname, Description: "其他接口计数，独立展示，不与 WAN 相加。", IsWAN: false}
}

func IsWANInterface(ifname string) bool {
	return ifname == "eth0"
}

// GapEvent represents an H01 data gap or discontinuity in samples.
type GapEvent struct {
	Ifname       string  `json:"ifname"`
	StartUTCS    int64   `json:"start_utc_s"`
	EndUTCS      int64   `json:"end_utc_s"`
	DurationS    float64 `json:"duration_s"`
	Reason       string  `json:"reason"`
	ExpectedMaxS float64 `json:"expected_max_s"`
}

// ComputeInterfaceDeltas computes 64-bit cumulative byte deltas and decimal kbit/s rates
// strictly within the same boot_id, breaking on reboots, clock jumps, counter decreases (T01),
// or gaps > 3*expectedPeriodS (H01).
func ComputeInterfaceDeltas(rows []store.SampleRow, expectedPeriodS float64) ([]store.SampleRow, []GapEvent) {
	if expectedPeriodS <= 0 {
		expectedPeriodS = DefaultInterfacePeriodS
	}
	maxGapS := 3.0 * expectedPeriodS

	byIface := map[string][]store.SampleRow{}
	var ifaces []string
	for _, r := range rows {
		if _, ok := byIface[r.Ifname]; !ok {
			ifaces = append(ifaces, r.Ifname)
		}
		byIface[r.Ifname] = append(byIface[r.Ifname], r)
	}
	sort.Strings(ifaces)

	out := make([]store.SampleRow, 0, len(rows))
	var gaps []GapEvent

	for _, ifname := range ifaces {
		list := byIface[ifname]
		sort.Slice(list, func(i, j int) bool {
			if list[i].UnixS != list[j].UnixS {
				return list[i].UnixS < list[j].UnixS
			}
			return list[i].UptimeS < list[j].UptimeS
		})

		isWAN := IsWANInterface(ifname)
		for i := range list {
			cur := list[i]
			// If already v1 rate-only row, preserve parsed rate and check gaps.
			if cur.SourceKind == "v1_rate" {
				if i > 0 && cur.UnixS-list[i-1].UnixS > int64(maxGapS) {
					cur.Valid = false
					cur.InvalidReason = "gap_gt_3_periods"
					cur.DownKbps = nil
					cur.UpKbps = nil
					cur.DownBytesDelta = nil
					cur.UpBytesDelta = nil
					gaps = append(gaps, GapEvent{
						Ifname:       ifname,
						StartUTCS:    list[i-1].UnixS,
						EndUTCS:      cur.UnixS,
						DurationS:    float64(cur.UnixS - list[i-1].UnixS),
						Reason:       "gap_gt_3_periods",
						ExpectedMaxS: maxGapS,
					})
				}
				out = append(out, cur)
				continue
			}

			// v2 cumulative counter differencing
			cur.DownBytesDelta = nil
			cur.UpBytesDelta = nil
			cur.DeltaUptimeS = nil
			cur.DownKbps = nil
			cur.UpKbps = nil
			cur.Valid = false
			cur.InvalidReason = ""

			if i == 0 {
				cur.InvalidReason = "baseline"
				out = append(out, cur)
				continue
			}
			prev := list[i-1]
			if cur.RxBytes == nil || cur.TxBytes == nil || prev.RxBytes == nil || prev.TxBytes == nil {
				cur.InvalidReason = "missing_counter"
				out = append(out, cur)
				continue
			}
			if cur.BootID != prev.BootID {
				cur.InvalidReason = "reboot_boot_id"
				gaps = append(gaps, GapEvent{
					Ifname:       ifname,
					StartUTCS:    prev.UnixS,
					EndUTCS:      cur.UnixS,
					DurationS:    float64(cur.UnixS - prev.UnixS),
					Reason:       "reboot_boot_id",
					ExpectedMaxS: maxGapS,
				})
				out = append(out, cur)
				continue
			}
			dt := round3(cur.UptimeS - prev.UptimeS)
			if dt <= 0 {
				cur.InvalidReason = "uptime_reset"
				gaps = append(gaps, GapEvent{
					Ifname:       ifname,
					StartUTCS:    prev.UnixS,
					EndUTCS:      cur.UnixS,
					DurationS:    math.Max(0, float64(cur.UnixS-prev.UnixS)),
					Reason:       "uptime_reset",
					ExpectedMaxS: maxGapS,
				})
				out = append(out, cur)
				continue
			}
			wallDt := float64(cur.UnixS - prev.UnixS)
			if wallDt <= 0 {
				cur.InvalidReason = "clock_backward"
				out = append(out, cur)
				continue
			}
			if math.Abs(wallDt-dt) > 10.0 {
				cur.InvalidReason = "clock_jump"
				gaps = append(gaps, GapEvent{
					Ifname:       ifname,
					StartUTCS:    prev.UnixS,
					EndUTCS:      cur.UnixS,
					DurationS:    dt,
					Reason:       "clock_jump",
					ExpectedMaxS: maxGapS,
				})
				out = append(out, cur)
				continue
			}
			if dt > maxGapS {
				cur.InvalidReason = "gap_gt_3_periods"
				gaps = append(gaps, GapEvent{
					Ifname:       ifname,
					StartUTCS:    prev.UnixS,
					EndUTCS:      cur.UnixS,
					DurationS:    dt,
					Reason:       "gap_gt_3_periods",
					ExpectedMaxS: maxGapS,
				})
				out = append(out, cur)
				continue
			}
			rxDelta := *cur.RxBytes - *prev.RxBytes
			txDelta := *cur.TxBytes - *prev.TxBytes
			if rxDelta < 0 || txDelta < 0 {
				// T01: counter decrease/wrap -> NULL interval, NO huge spike!
				cur.InvalidReason = "counter_decrease"
				out = append(out, cur)
				continue
			}

			downDelta, upDelta := rxDelta, txDelta
			if !isWAN {
				downDelta, upDelta = txDelta, rxDelta
			}
			// Decimal kbit/s: delta_bytes * 8 / delta_uptime_s / 1000
			downKbps := float64(downDelta) * 8.0 / dt / 1000.0
			upKbps := float64(upDelta) * 8.0 / dt / 1000.0

			cur.DownBytesDelta = &downDelta
			cur.UpBytesDelta = &upDelta
			cur.DeltaUptimeS = &dt
			cur.DownKbps = &downKbps
			cur.UpKbps = &upKbps
			cur.Valid = true
			out = append(out, cur)
		}
	}
	return out, gaps
}

// ComputeQueueDeltas computes cumulative deltas for tc CAKE counters,
// resetting baseline on handle change, counter regression, reboot, or gap > 3*period.
func ComputeQueueDeltas(rows []store.QueueRow, expectedPeriodS float64) []store.QueueRow {
	if expectedPeriodS <= 0 {
		expectedPeriodS = DefaultQueuePeriodS
	}
	maxGapS := 3.0 * expectedPeriodS

	byIface := map[string][]store.QueueRow{}
	var ifaces []string
	for _, r := range rows {
		if _, ok := byIface[r.Ifname]; !ok {
			ifaces = append(ifaces, r.Ifname)
		}
		byIface[r.Ifname] = append(byIface[r.Ifname], r)
	}
	sort.Strings(ifaces)

	out := make([]store.QueueRow, 0, len(rows))
	for _, ifname := range ifaces {
		list := byIface[ifname]
		sort.Slice(list, func(i, j int) bool {
			if list[i].UnixS != list[j].UnixS {
				return list[i].UnixS < list[j].UnixS
			}
			return list[i].UptimeS < list[j].UptimeS
		})
		for i := range list {
			cur := list[i]
			cur.SentBytesDelta = nil
			cur.DroppedDelta = nil
			cur.OverlimitsDelta = nil
			cur.Valid = false
			cur.InvalidReason = ""
			if i == 0 {
				cur.InvalidReason = "baseline"
				out = append(out, cur)
				continue
			}
			prev := list[i-1]
			if cur.BootID != prev.BootID {
				cur.InvalidReason = "reboot_boot_id"
				out = append(out, cur)
				continue
			}
			if cur.Handle != prev.Handle {
				cur.InvalidReason = "handle_changed"
				out = append(out, cur)
				continue
			}
			dt := round3(cur.UptimeS - prev.UptimeS)
			if dt <= 0 {
				cur.InvalidReason = "uptime_reset"
				out = append(out, cur)
				continue
			}
			if dt > maxGapS {
				cur.InvalidReason = "gap_gt_3_periods"
				out = append(out, cur)
				continue
			}
			ds := cur.SentBytes - prev.SentBytes
			dd := cur.Dropped - prev.Dropped
			do := cur.Overlimits - prev.Overlimits
			if ds < 0 || dd < 0 || do < 0 {
				cur.InvalidReason = "counter_decrease"
				out = append(out, cur)
				continue
			}
			cur.SentBytesDelta = &ds
			cur.DroppedDelta = &dd
			cur.OverlimitsDelta = &do
			cur.Valid = true
			out = append(out, cur)
		}
	}
	return out
}

// ComputeMinuteRollups builds calendar-minute buckets allocating cross-minute intervals
// proportionally by overlap duration, flagging is_estimated=true when split across a minute boundary,
// filling missing minutes as NULL (never 0), and marking coverage < 90% ineligible for peak ranking.
func ComputeMinuteRollups(samples []store.SampleRow) []store.MinuteRollupRow {
	if len(samples) == 0 {
		return nil
	}
	type key struct {
		sourceName  string
		sourceKind  string
		ifname      string
		isSynthetic bool
	}
	grouped := map[key][]store.SampleRow{}
	var keys []key
	for _, s := range samples {
		k := key{s.SourceName, s.SourceKind, s.Ifname, s.IsSynthetic}
		if _, ok := grouped[k]; !ok {
			keys = append(keys, k)
		}
		grouped[k] = append(grouped[k], s)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].ifname != keys[j].ifname {
			return keys[i].ifname < keys[j].ifname
		}
		return keys[i].sourceKind < keys[j].sourceKind
	})

	type acc struct {
		validS      float64
		downBytes   float64
		upBytes     float64
		isEstimated bool
	}

	var out []store.MinuteRollupRow
	for _, k := range keys {
		list := grouped[k]
		sort.Slice(list, func(i, j int) bool { return list[i].UnixS < list[j].UnixS })

		minMinute := (list[0].UnixS / 60) * 60
		maxMinute := (list[len(list)-1].UnixS / 60) * 60
		buckets := map[int64]*acc{}

		for _, s := range list {
			if !s.Valid || s.DeltaUptimeS == nil || *s.DeltaUptimeS <= 0 || s.DownBytesDelta == nil || s.UpBytesDelta == nil {
				continue
			}
			dt := *s.DeltaUptimeS
			endF := float64(s.UnixS)
			startF := endF - dt
			if startF < 0 {
				continue
			}
			startMin := int64(math.Floor(startF/60.0)) * 60
			endMin := int64(math.Floor((endF-1e-9)/60.0)) * 60
			if startMin < minMinute {
				minMinute = startMin
			}
			if endMin > maxMinute {
				maxMinute = endMin
			}
			crosses := startMin != endMin
			for m := startMin; m <= endMin; m += 60 {
				mStart := float64(m)
				mEnd := float64(m + 60)
				ovStart := math.Max(startF, mStart)
				ovEnd := math.Min(endF, mEnd)
				ov := ovEnd - ovStart
				if ov <= 1e-6 {
					continue
				}
				frac := ov / dt
				b := buckets[m]
				if b == nil {
					b = &acc{}
					buckets[m] = b
				}
				b.validS += ov
				b.downBytes += float64(*s.DownBytesDelta) * frac
				b.upBytes += float64(*s.UpBytesDelta) * frac
				if crosses {
					b.isEstimated = true
				}
			}
		}

		// Never fill an unbounded gap after a clock correction.
		timeline := make([]int64, 0, len(buckets))
		if maxMinute-minMinute > 31*86400 {
			for k := range buckets {
				timeline = append(timeline, k)
			}
			sort.Slice(timeline, func(i, j int) bool { return timeline[i] < timeline[j] })
		} else {
			for m := minMinute; m <= maxMinute; m += 60 {
				timeline = append(timeline, m)
			}
		}
		for _, m := range timeline {
			b := buckets[m]
			if b == nil || b.validS <= 0 {
				out = append(out, store.MinuteRollupRow{
					SourceName:      k.sourceName,
					SourceKind:      k.sourceKind,
					Ifname:          k.ifname,
					MinuteUTCS:      m,
					ValidS:          0,
					CoveragePct:     0,
					DownBytes:       nil,
					UpBytes:         nil,
					DownKbps:        nil,
					UpKbps:          nil,
					IsEstimated:     false,
					EligibleForPeak: false,
					IsSynthetic:     k.isSynthetic,
				})
				continue
			}
			cov := math.Min(100.0, (b.validS/60.0)*100.0)
			dk := b.downBytes * 8.0 / b.validS / 1000.0
			uk := b.upBytes * 8.0 / b.validS / 1000.0
			db, ub := b.downBytes, b.upBytes
			out = append(out, store.MinuteRollupRow{
				SourceName:      k.sourceName,
				SourceKind:      k.sourceKind,
				Ifname:          k.ifname,
				MinuteUTCS:      m,
				ValidS:          round3(b.validS),
				CoveragePct:     round2(cov),
				DownBytes:       &db,
				UpBytes:         &ub,
				DownKbps:        &dk,
				UpKbps:          &uk,
				IsEstimated:     b.isEstimated,
				EligibleForPeak: cov >= PeakCoverageThreshold,
				IsSynthetic:     k.isSynthetic,
			})
		}
	}
	return out
}

type SeriesPoint struct {
	UnixS         int64    `json:"unix_s"`
	TimeHK        string   `json:"time_hk"`
	DeltaS        *float64 `json:"delta_s"`
	DownBytes     *int64   `json:"down_bytes"`
	UpBytes       *int64   `json:"up_bytes"`
	DownKbps      *float64 `json:"down_kbps"`
	UpKbps        *float64 `json:"up_kbps"`
	Valid         bool     `json:"valid"`
	InvalidReason string   `json:"invalid_reason,omitempty"`
}

type InterfaceSummary struct {
	Meta           InterfaceMeta `json:"meta"`
	ReadingCount   int           `json:"reading_count"`
	ValidIntervals int           `json:"valid_intervals"`
	InvalidCount   int           `json:"invalid_count"`
	TotalValidSec  float64       `json:"total_valid_sec"`
	SpanSec        float64       `json:"span_sec"`
	CoveragePct    float64       `json:"coverage_pct"`
	DownBytes      int64         `json:"down_bytes"`
	UpBytes        int64         `json:"up_bytes"`
	DownAvgKbps    float64       `json:"down_avg_kbps"`
	UpAvgKbps      float64       `json:"up_avg_kbps"`
	DownPeakKbps   float64       `json:"down_peak_kbps"`
	UpPeakKbps     float64       `json:"up_peak_kbps"`
	UpPeakTimeHK   string        `json:"up_peak_time_hk,omitempty"`
	DownPeakTimeHK string        `json:"down_peak_time_hk,omitempty"`
	Series         []SeriesPoint `json:"series"`
}

// SixIntervalBucket matches NetMind-R4S-plan.md Section 1.3 & NetMind-snapshot.html:
// every 6 consecutive valid intervals starting from the first reading.
type SixIntervalBucket struct {
	StartUTCS  int64   `json:"start_utc_s"`
	EndUTCS    int64   `json:"end_utc_s"`
	StartHK    string  `json:"start_hk"`
	EndHK      string  `json:"end_hk"`
	DurationS  float64 `json:"duration_s"`
	DownBytes  int64   `json:"down_bytes"`
	UpBytes    int64   `json:"up_bytes"`
	DownKbps   float64 `json:"down_kbps"`
	UpKbps     float64 `json:"up_kbps"`
	IsPeakUp   bool    `json:"is_peak_up"`
	IsPeakDown bool    `json:"is_peak_down"`
}

type HealthSummary struct {
	SampleCount        int      `json:"sample_count"`
	CPUSampleCount     int      `json:"cpu_sample_count"`
	CurrentCPUPct      *float64 `json:"current_cpu_pct,omitempty"`
	CPUMeanPct         *float64 `json:"cpu_mean_pct,omitempty"`
	CPUP95Pct          *float64 `json:"cpu_p95_pct,omitempty"`
	CurrentMemAvailGiB *float64 `json:"current_mem_avail_gib,omitempty"`
	MemTotalGiB        *float64 `json:"mem_total_gib,omitempty"`
	CurrentMemUsedGiB  *float64 `json:"current_mem_used_gib,omitempty"`
	CurrentMemUsedPct  *float64 `json:"current_mem_used_pct,omitempty"`
	MinMemAvailGiB     *float64 `json:"min_mem_avail_gib,omitempty"`
	CurrentTempC       *float64 `json:"current_temp_c,omitempty"`
	MaxTempC           *float64 `json:"max_temp_c,omitempty"`
	StartHK            string   `json:"start_hk,omitempty"`
	EndHK              string   `json:"end_hk,omitempty"`
}

type QueueInterfaceSummary struct {
	Ifname          string   `json:"ifname"`
	DirectionNote   string   `json:"direction_note"`
	SampleCount     int      `json:"sample_count"`
	ValidIntervals  int      `json:"valid_intervals"`
	FromUTCS        int64    `json:"from_utc_s"`
	ToUTCS          int64    `json:"to_utc_s"`
	FromHK          string   `json:"from_hk"`
	ToHK            string   `json:"to_hk"`
	DropsDelta      int64    `json:"drops_delta"`
	OverlimitsDelta int64    `json:"overlimits_delta"`
	SentBytesDelta  int64    `json:"sent_bytes_delta"`
	MaxBacklogPkts  int64    `json:"max_backlog_pkts"`
	Handles         []string `json:"handles"`
	HandleChanged   bool     `json:"handle_changed"`
}

type QueueSummary struct {
	Interfaces []QueueInterfaceSummary `json:"interfaces"`
	CTMin      *int64                  `json:"ct_min,omitempty"`
	CTMax      *int64                  `json:"ct_max,omitempty"`
	CTLimit    int64                   `json:"ct_limit"`
	FromHK     string                  `json:"from_hk,omitempty"`
	ToHK       string                  `json:"to_hk,omitempty"`
}

type MinuteBucketView struct {
	MinuteUTCS      int64    `json:"minute_utc_s"`
	MinuteHK        string   `json:"minute_hk"`
	ValidS          float64  `json:"valid_s"`
	CoveragePct     float64  `json:"coverage_pct"`
	DownKbps        *float64 `json:"down_kbps"`
	UpKbps          *float64 `json:"up_kbps"`
	IsEstimated     bool     `json:"is_estimated"`
	EligibleForPeak bool     `json:"eligible_for_peak"`
	IsPeakUp        bool     `json:"is_peak_up"`
}

type ReplayReport struct {
	SourceName      string                        `json:"source_name"`
	SourceKind      string                        `json:"source_kind"`
	IsSynthetic     bool                          `json:"is_synthetic"`
	Timezone        string                        `json:"timezone"`
	StartUTCS       int64                         `json:"start_utc_s"`
	EndUTCS         int64                         `json:"end_utc_s"`
	StartHK         string                        `json:"start_hk"`
	EndHK           string                        `json:"end_hk"`
	Interfaces      []InterfaceSummary            `json:"interfaces"`
	SixBucketsWAN   []SixIntervalBucket           `json:"six_buckets_wan"`
	PeakSixUpWAN    *SixIntervalBucket            `json:"peak_six_up_wan,omitempty"`
	MinuteBuckets   map[string][]MinuteBucketView `json:"minute_buckets"`
	PeakMinuteUpWAN *MinuteBucketView             `json:"peak_minute_up_wan,omitempty"`
	Health          HealthSummary                 `json:"health"`
	Queues          QueueSummary                  `json:"queues"`
	Gaps            []GapEvent                    `json:"gaps"`
}

func BuildReplayReport(
	sourceName, sourceKind string,
	isSynthetic bool,
	samples []store.SampleRow,
	healthRows []store.HealthRow,
	queueRows []store.QueueRow,
	rollups []store.MinuteRollupRow,
	loc *time.Location,
) ReplayReport {
	if loc == nil {
		loc = time.FixedZone("UTC+8", 8*3600)
	}
	fmtTime := func(unixS int64) string {
		return time.Unix(unixS, 0).In(loc).Format("15:04:05")
	}
	fmtMin := func(unixS int64) string {
		return time.Unix(unixS, 0).In(loc).Format("15:04")
	}

	rep := ReplayReport{
		SourceName:    sourceName,
		SourceKind:    sourceKind,
		IsSynthetic:   isSynthetic,
		Timezone:      loc.String(),
		MinuteBuckets: map[string][]MinuteBucketView{},
	}

	// Group samples by interface.
	byIface := map[string][]store.SampleRow{}
	for _, s := range samples {
		byIface[s.Ifname] = append(byIface[s.Ifname], s)
		if rep.StartUTCS == 0 || s.UnixS < rep.StartUTCS {
			rep.StartUTCS = s.UnixS
		}
		if s.UnixS > rep.EndUTCS {
			rep.EndUTCS = s.UnixS
		}
	}
	if rep.StartUTCS > 0 {
		rep.StartHK = fmtTime(rep.StartUTCS)
		rep.EndHK = fmtTime(rep.EndUTCS)
	}

	// Deterministic interface order: KnownInterfaces first, then any extras.
	order := make([]string, 0, len(byIface))
	seen := map[string]bool{}
	for _, m := range KnownInterfaces {
		if _, ok := byIface[m.Ifname]; ok {
			order = append(order, m.Ifname)
			seen[m.Ifname] = true
		}
	}
	var extras []string
	for k := range byIface {
		if !seen[k] {
			extras = append(extras, k)
		}
	}
	sort.Strings(extras)
	order = append(order, extras...)

	for _, ifname := range order {
		list := byIface[ifname]
		sort.Slice(list, func(i, j int) bool {
			if list[i].UnixS != list[j].UnixS {
				return list[i].UnixS < list[j].UnixS
			}
			return list[i].UptimeS < list[j].UptimeS
		})

		sum := InterfaceSummary{
			Meta:         MetaForInterface(ifname),
			ReadingCount: len(list),
		}
		if len(list) >= 2 {
			sum.SpanSec = round2(float64(list[len(list)-1].UnixS - list[0].UnixS))
		}
		for idx, s := range list {
			// Skip pure baseline reading from chart series for v2 (chart plots intervals like snapshot.html),
			// while keeping any non-baseline invalid gap points as NULL so gaps break the chart line!
			if s.SourceKind == "v2_cumulative" && idx == 0 && !s.Valid && s.InvalidReason == "baseline" {
				continue
			}
			pt := SeriesPoint{
				UnixS:         s.UnixS,
				TimeHK:        fmtTime(s.UnixS),
				DeltaS:        s.DeltaUptimeS,
				DownBytes:     s.DownBytesDelta,
				UpBytes:       s.UpBytesDelta,
				DownKbps:      s.DownKbps,
				UpKbps:        s.UpKbps,
				Valid:         s.Valid,
				InvalidReason: s.InvalidReason,
			}
			sum.Series = append(sum.Series, pt)

			if !s.Valid {
				if s.InvalidReason != "baseline" {
					sum.InvalidCount++
					if s.InvalidReason == "gap_gt_3_periods" || s.InvalidReason == "reboot_boot_id" || s.InvalidReason == "clock_jump" || s.InvalidReason == "uptime_reset" {
						startU := s.UnixS
						if idx > 0 {
							startU = list[idx-1].UnixS
						}
						rep.Gaps = append(rep.Gaps, GapEvent{
							Ifname:       ifname,
							StartUTCS:    startU,
							EndUTCS:      s.UnixS,
							DurationS:    float64(s.UnixS - startU),
							Reason:       s.InvalidReason,
							ExpectedMaxS: 30.0,
						})
					}
				}
				continue
			}

			sum.ValidIntervals++
			if s.DeltaUptimeS != nil {
				sum.TotalValidSec += *s.DeltaUptimeS
			}
			if s.DownBytesDelta != nil {
				sum.DownBytes += *s.DownBytesDelta
			}
			if s.UpBytesDelta != nil {
				sum.UpBytes += *s.UpBytesDelta
			}
			if s.DownKbps != nil && *s.DownKbps >= sum.DownPeakKbps {
				sum.DownPeakKbps = *s.DownKbps
				sum.DownPeakTimeHK = pt.TimeHK
			}
			if s.UpKbps != nil && *s.UpKbps >= sum.UpPeakKbps {
				sum.UpPeakKbps = *s.UpKbps
				sum.UpPeakTimeHK = pt.TimeHK
			}
		}

		sum.TotalValidSec = round2(sum.TotalValidSec)
		if sum.TotalValidSec > 0 {
			sum.DownAvgKbps = float64(sum.DownBytes) * 8.0 / sum.TotalValidSec / 1000.0
			sum.UpAvgKbps = float64(sum.UpBytes) * 8.0 / sum.TotalValidSec / 1000.0
		}
		if sum.SpanSec > 0 {
			sum.CoveragePct = round2(math.Min(100.0, (sum.TotalValidSec/sum.SpanSec)*100.0))
		} else if sum.ValidIntervals > 0 {
			sum.CoveragePct = 100.0
		}

		rep.Interfaces = append(rep.Interfaces, sum)

		// Compute fixed 6-interval WAN replay buckets (exact match to plan Section 1.3 & summarize.py).
		if ifname == "eth0" {
			rep.SixBucketsWAN = buildSixBuckets(list, fmtTime)
			if len(rep.SixBucketsWAN) > 0 {
				bestUpIdx, bestDnIdx := 0, 0
				for i := range rep.SixBucketsWAN {
					if rep.SixBucketsWAN[i].UpKbps >= rep.SixBucketsWAN[bestUpIdx].UpKbps {
						bestUpIdx = i
					}
					if rep.SixBucketsWAN[i].DownKbps >= rep.SixBucketsWAN[bestDnIdx].DownKbps {
						bestDnIdx = i
					}
				}
				rep.SixBucketsWAN[bestUpIdx].IsPeakUp = true
				rep.SixBucketsWAN[bestDnIdx].IsPeakDown = true
				cp := rep.SixBucketsWAN[bestUpIdx]
				rep.PeakSixUpWAN = &cp
			}
		}
	}

	// Minute rollups
	for _, r := range rollups {
		v := MinuteBucketView{
			MinuteUTCS:      r.MinuteUTCS,
			MinuteHK:        fmtMin(r.MinuteUTCS),
			ValidS:          r.ValidS,
			CoveragePct:     r.CoveragePct,
			DownKbps:        r.DownKbps,
			UpKbps:          r.UpKbps,
			IsEstimated:     r.IsEstimated,
			EligibleForPeak: r.EligibleForPeak,
		}
		rep.MinuteBuckets[r.Ifname] = append(rep.MinuteBuckets[r.Ifname], v)
	}
	if wanMins := rep.MinuteBuckets["eth0"]; len(wanMins) > 0 {
		bestIdx := -1
		for i := range wanMins {
			if !wanMins[i].EligibleForPeak || wanMins[i].UpKbps == nil {
				continue
			}
			if bestIdx == -1 || *wanMins[i].UpKbps > *wanMins[bestIdx].UpKbps {
				bestIdx = i
			}
		}
		if bestIdx >= 0 {
			wanMins[bestIdx].IsPeakUp = true
			rep.MinuteBuckets["eth0"] = wanMins
			cp := wanMins[bestIdx]
			rep.PeakMinuteUpWAN = &cp
		}
	}

	// Health summary
	rep.Health = buildHealthSummary(healthRows, fmtTime)

	// Queue summary
	rep.Queues = buildQueueSummary(queueRows, fmtTime)

	return rep
}

func buildSixBuckets(list []store.SampleRow, fmtTime func(int64) string) []SixIntervalBucket {
	// Collect contiguous valid intervals; emit every 6 consecutive valid intervals.
	var buckets []SixIntervalBucket
	var cur []store.SampleRow
	var startUnix int64

	for i, s := range list {
		if !s.Valid || s.DeltaUptimeS == nil || s.DownBytesDelta == nil || s.UpBytesDelta == nil {
			cur = nil
			startUnix = 0
			continue
		}
		if len(cur) == 0 {
			if i > 0 {
				startUnix = list[i-1].UnixS
			} else {
				startUnix = s.UnixS - int64(math.Round(*s.DeltaUptimeS))
			}
		}
		cur = append(cur, s)
		if len(cur) == 6 {
			var dur float64
			var dn, up int64
			for _, x := range cur {
				dur += *x.DeltaUptimeS
				dn += *x.DownBytesDelta
				up += *x.UpBytesDelta
			}
			endUnix := cur[len(cur)-1].UnixS
			buckets = append(buckets, SixIntervalBucket{
				StartUTCS: startUnix,
				EndUTCS:   endUnix,
				StartHK:   fmtTime(startUnix),
				EndHK:     fmtTime(endUnix),
				DurationS: round2(dur),
				DownBytes: dn,
				UpBytes:   up,
				DownKbps:  float64(dn) * 8.0 / dur / 1000.0,
				UpKbps:    float64(up) * 8.0 / dur / 1000.0,
			})
			cur = nil
			startUnix = 0
		}
	}
	return buckets
}

func buildHealthSummary(rows []store.HealthRow, fmtTime func(int64) string) HealthSummary {
	h := HealthSummary{SampleCount: len(rows)}
	if len(rows) == 0 {
		return h
	}
	h.StartHK = fmtTime(rows[0].UnixS)
	h.EndHK = fmtTime(rows[len(rows)-1].UnixS)

	var cpus []float64
	var minMem *int64
	var latestMemAvail *int64
	var latestMemTotal *int64
	var latestCPU *float64
	var latestTemp *int64
	var maxTemp *int64
	for _, r := range rows {
		if r.CPUBusyPct != nil {
			v := *r.CPUBusyPct
			cpus = append(cpus, v)
			latestCPU = &v
		}
		if r.MemAvailableKiB != nil {
			v := *r.MemAvailableKiB
			latestMemAvail = &v
			if minMem == nil || v < *minMem {
				m := v
				minMem = &m
			}
		}
		if r.MemTotalKiB != nil && *r.MemTotalKiB > 0 {
			v := *r.MemTotalKiB
			latestMemTotal = &v
		}
		if r.CPUMilliC != nil {
			v := *r.CPUMilliC
			latestTemp = &v
			if maxTemp == nil || v > *maxTemp {
				t := v
				maxTemp = &t
			}
		}
	}
	if len(cpus) > 0 {
		h.CPUSampleCount = len(cpus)
		var sum float64
		for _, v := range cpus {
			sum += v
		}
		mean := round2(sum / float64(len(cpus)))
		sort.Float64s(cpus)
		p95Idx := int(math.Ceil(float64(len(cpus))*0.95)) - 1
		if p95Idx < 0 {
			p95Idx = 0
		}
		p95 := round2(cpus[p95Idx])
		h.CPUMeanPct = &mean
		h.CPUP95Pct = &p95
	}
	if latestCPU != nil {
		cur := round2(*latestCPU)
		h.CurrentCPUPct = &cur
	}
	if minMem != nil {
		gib := round2(float64(*minMem) / 1048576.0)
		h.MinMemAvailGiB = &gib
	}
	if latestMemAvail != nil {
		availGiB := round2(float64(*latestMemAvail) / 1048576.0)
		h.CurrentMemAvailGiB = &availGiB
	}
	if latestMemTotal != nil {
		totalGiB := round2(float64(*latestMemTotal) / 1048576.0)
		h.MemTotalGiB = &totalGiB
		if latestMemAvail != nil {
			usedKiB := *latestMemTotal - *latestMemAvail
			if usedKiB < 0 {
				usedKiB = 0
			}
			usedGiB := round2(float64(usedKiB) / 1048576.0)
			usedPct := round2(float64(usedKiB) * 100.0 / float64(*latestMemTotal))
			h.CurrentMemUsedGiB = &usedGiB
			h.CurrentMemUsedPct = &usedPct
		}
	}
	if latestTemp != nil {
		c := round2(float64(*latestTemp) / 1000.0)
		h.CurrentTempC = &c
	}
	if maxTemp != nil {
		c := float64(*maxTemp) / 1000.0
		h.MaxTempC = &c
	}
	return h
}

func buildQueueSummary(rows []store.QueueRow, fmtTime func(int64) string) QueueSummary {
	qs := QueueSummary{CTLimit: ConntrackLimitDefault}
	if len(rows) == 0 {
		return qs
	}

	byIface := map[string][]store.QueueRow{}
	var ifaces []string
	// Deduplicate CT readings per timestamp so we NEVER sum CT across interfaces.
	ctSeen := map[int64]int64{}
	var minUnix, maxUnix int64
	for _, r := range rows {
		if _, ok := byIface[r.Ifname]; !ok {
			ifaces = append(ifaces, r.Ifname)
		}
		byIface[r.Ifname] = append(byIface[r.Ifname], r)
		if r.CTCount != nil {
			ctSeen[r.UnixS] = *r.CTCount
		}
		if minUnix == 0 || r.UnixS < minUnix {
			minUnix = r.UnixS
		}
		if r.UnixS > maxUnix {
			maxUnix = r.UnixS
		}
	}
	sort.Strings(ifaces)
	qs.FromHK = fmtTime(minUnix)
	qs.ToHK = fmtTime(maxUnix)

	for _, v := range ctSeen {
		if qs.CTMin == nil || v < *qs.CTMin {
			x := v
			qs.CTMin = &x
		}
		if qs.CTMax == nil || v > *qs.CTMax {
			x := v
			qs.CTMax = &x
		}
	}

	for _, ifname := range ifaces {
		list := byIface[ifname]
		sort.Slice(list, func(i, j int) bool { return list[i].UnixS < list[j].UnixS })

		dirNote := "队列统计"
		if ifname == "eth0" {
			dirNote = "WAN 上行整形 (CAKE 58 Mbit/s)"
		} else if ifname == "eth1" {
			dirNote = "LAN 侧下行整形 (CAKE 750 Mbit/s，独立观察，不与 VLAN 合计)"
		}

		qis := QueueInterfaceSummary{
			Ifname:        ifname,
			DirectionNote: dirNote,
			SampleCount:   len(list),
			FromUTCS:      list[0].UnixS,
			ToUTCS:        list[len(list)-1].UnixS,
			FromHK:        fmtTime(list[0].UnixS),
			ToHK:          fmtTime(list[len(list)-1].UnixS),
		}
		handleSet := map[string]bool{}
		for _, r := range list {
			if !handleSet[r.Handle] {
				handleSet[r.Handle] = true
				qis.Handles = append(qis.Handles, r.Handle)
			}
			if r.BacklogPkts > qis.MaxBacklogPkts {
				qis.MaxBacklogPkts = r.BacklogPkts
			}
			if r.Valid {
				qis.ValidIntervals++
				if r.DroppedDelta != nil {
					qis.DropsDelta += *r.DroppedDelta
				}
				if r.OverlimitsDelta != nil {
					qis.OverlimitsDelta += *r.OverlimitsDelta
				}
				if r.SentBytesDelta != nil {
					qis.SentBytesDelta += *r.SentBytesDelta
				}
			}
		}
		qis.HandleChanged = len(qis.Handles) > 1
		qs.Interfaces = append(qs.Interfaces, qis)
	}
	return qs
}

func FormatBytes(b int64) string {
	if b == 0 {
		return "0 B"
	}
	if b >= 1048576 {
		return fmt.Sprintf("%.2f MiB", float64(b)/1048576.0)
	}
	if b >= 1024 {
		return fmt.Sprintf("%.2f KiB", float64(b)/1024.0)
	}
	return fmt.Sprintf("%d B", b)
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func round3(v float64) float64 {
	return math.Round(v*1000) / 1000
}
