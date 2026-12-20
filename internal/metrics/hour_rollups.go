package metrics

import (
	"math"
	"sort"

	"netmind/internal/store"
)

// ComputeHourRollups aggregates minute rollups into hourly rollups (30d retention on R4S).
func ComputeHourRollups(minutes []store.MinuteRollupRow) []store.HourRollupRow {
	if len(minutes) == 0 {
		return nil
	}
	type key struct {
		sourceName  string
		sourceKind  string
		ifname      string
		hourUTC     int64
		isSynthetic bool
	}
	type acc struct {
		validS       float64
		downBytes    float64
		upBytes      float64
		hasData      bool
		upPeakKbps   *float64
		downPeakKbps *float64
	}
	m := map[key]*acc{}
	var keys []key
	for _, r := range minutes {
		hUTC := (r.MinuteUTCS / 3600) * 3600
		k := key{r.SourceName, r.SourceKind, r.Ifname, hUTC, r.IsSynthetic}
		a := m[k]
		if a == nil {
			a = &acc{}
			m[k] = a
			keys = append(keys, k)
		}
		if r.ValidS <= 0 || r.DownBytes == nil || r.UpBytes == nil {
			continue
		}
		a.hasData = true
		a.validS += r.ValidS
		a.downBytes += *r.DownBytes
		a.upBytes += *r.UpBytes
		if r.EligibleForPeak && r.UpKbps != nil {
			if a.upPeakKbps == nil || *r.UpKbps > *a.upPeakKbps {
				v := *r.UpKbps
				a.upPeakKbps = &v
			}
		}
		if r.EligibleForPeak && r.DownKbps != nil {
			if a.downPeakKbps == nil || *r.DownKbps > *a.downPeakKbps {
				v := *r.DownKbps
				a.downPeakKbps = &v
			}
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].ifname != keys[j].ifname {
			return keys[i].ifname < keys[j].ifname
		}
		return keys[i].hourUTC < keys[j].hourUTC
	})

	out := make([]store.HourRollupRow, 0, len(keys))
	for _, k := range keys {
		a := m[k]
		if !a.hasData || a.validS <= 0 {
			out = append(out, store.HourRollupRow{
				SourceName:  k.sourceName,
				SourceKind:  k.sourceKind,
				Ifname:      k.ifname,
				HourUTCS:    k.hourUTC,
				ValidS:      0,
				CoveragePct: 0,
				IsSynthetic: k.isSynthetic,
			})
			continue
		}
		cov := round2(math.Min(100.0, (a.validS/3600.0)*100.0))
		dk := a.downBytes * 8.0 / a.validS / 1000.0
		uk := a.upBytes * 8.0 / a.validS / 1000.0
		db, ub := a.downBytes, a.upBytes
		out = append(out, store.HourRollupRow{
			SourceName:   k.sourceName,
			SourceKind:   k.sourceKind,
			Ifname:       k.ifname,
			HourUTCS:     k.hourUTC,
			ValidS:       round2(a.validS),
			CoveragePct:  cov,
			DownBytes:    &db,
			UpBytes:      &ub,
			DownKbps:     &dk,
			UpKbps:       &uk,
			UpPeakKbps:   a.upPeakKbps,
			DownPeakKbps: a.downPeakKbps,
			IsSynthetic:  k.isSynthetic,
		})
	}
	return out
}

// ComputeHealthMinutes aggregates 30s health rows + conntrack counts into 1-minute summaries.
func ComputeHealthMinutes(health []store.HealthRow, queues []store.QueueRow) []store.HealthMinuteRow {
	if len(health) == 0 && len(queues) == 0 {
		return nil
	}
	type key struct {
		sourceName  string
		minuteUTC   int64
		isSynthetic bool
	}
	type acc struct {
		count      int
		cpuSum     float64
		cpuCount   int
		cpuMax     *float64
		memMin     *int64
		tempMax    *int64
		ctMax      *int64
	}
	m := map[key]*acc{}
	var keys []key
	get := func(k key) *acc {
		a := m[k]
		if a == nil {
			a = &acc{}
			m[k] = a
			keys = append(keys, k)
		}
		return a
	}
	for _, r := range health {
		k := key{r.SourceName, (r.UnixS / 60) * 60, r.IsSynthetic}
		a := get(k)
		a.count++
		if r.CPUBusyPct != nil {
			a.cpuSum += *r.CPUBusyPct
			a.cpuCount++
			if a.cpuMax == nil || *r.CPUBusyPct > *a.cpuMax {
				v := *r.CPUBusyPct
				a.cpuMax = &v
			}
		}
		if r.MemAvailableKiB != nil {
			if a.memMin == nil || *r.MemAvailableKiB < *a.memMin {
				v := *r.MemAvailableKiB
				a.memMin = &v
			}
		}
		if r.CPUMilliC != nil {
			if a.tempMax == nil || *r.CPUMilliC > *a.tempMax {
				v := *r.CPUMilliC
				a.tempMax = &v
			}
		}
	}
	for _, q := range queues {
		if q.CTCount == nil {
			continue
		}
		k := key{q.SourceName, (q.UnixS / 60) * 60, q.IsSynthetic}
		a := get(k)
		if a.ctMax == nil || *q.CTCount > *a.ctMax {
			v := *q.CTCount
			a.ctMax = &v
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].minuteUTC < keys[j].minuteUTC })

	out := make([]store.HealthMinuteRow, 0, len(keys))
	for _, k := range keys {
		a := m[k]
		var cpuMean *float64
		if a.cpuCount > 0 {
			v := round2(a.cpuSum / float64(a.cpuCount))
			cpuMean = &v
		}
		out = append(out, store.HealthMinuteRow{
			SourceName:    k.sourceName,
			MinuteUTCS:    k.minuteUTC,
			SampleCount:   a.count,
			CPUMeanPct:    cpuMean,
			CPUMaxPct:     a.cpuMax,
			MemMinKiB:     a.memMin,
			TempMaxMilliC: a.tempMax,
			CTMax:         a.ctMax,
			IsSynthetic:   k.isSynthetic,
		})
	}
	return out
}

// ComputeQueueMinutes aggregates 30s CAKE queue rows into 1-minute summaries.
func ComputeQueueMinutes(queues []store.QueueRow) []store.QueueMinuteRow {
	if len(queues) == 0 {
		return nil
	}
	type key struct {
		sourceName  string
		ifname      string
		minuteUTC   int64
		isSynthetic bool
	}
	m := map[key]*store.QueueMinuteRow{}
	var keys []key
	for _, q := range queues {
		k := key{q.SourceName, q.Ifname, (q.UnixS / 60) * 60, q.IsSynthetic}
		r := m[k]
		if r == nil {
			r = &store.QueueMinuteRow{
				SourceName:  k.sourceName,
				Ifname:      k.ifname,
				MinuteUTCS:  k.minuteUTC,
				Handle:      q.Handle,
				IsSynthetic: k.isSynthetic,
			}
			m[k] = r
			keys = append(keys, k)
		}
		r.SampleCount++
		r.Handle = q.Handle
		if q.BacklogPkts > r.MaxBacklogPkts {
			r.MaxBacklogPkts = q.BacklogPkts
		}
		if q.Valid {
			if q.DroppedDelta != nil {
				r.DropsDelta += *q.DroppedDelta
			}
			if q.OverlimitsDelta != nil {
				r.OverlimitsDelta += *q.OverlimitsDelta
			}
			if q.SentBytesDelta != nil {
				r.SentBytesDelta += *q.SentBytesDelta
			}
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].ifname != keys[j].ifname {
			return keys[i].ifname < keys[j].ifname
		}
		return keys[i].minuteUTC < keys[j].minuteUTC
	})
	out := make([]store.QueueMinuteRow, 0, len(keys))
	for _, k := range keys {
		out = append(out, *m[k])
	}
	return out
}
