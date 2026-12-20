package metrics

import (
	"math"
	"sync"
	"time"

	"netmind/internal/store"
)

// RingBuffer keeps the most recent N minutes (default 60m: ~360 readings per iface at 10s)
// in bounded RAM so LuCI / Web UI refreshes cause ZERO SD card reads or writes.
// It also respects NTP clock-sync status: before clock is synced, rates are still computed
// accurately from monotonic uptime_s, while dirty-minute persistence to SQLite is withheld.
type RingBuffer struct {
	mu              sync.RWMutex
	sourceName      string
	maxIfacePoints  int
	maxHealthPoints int
	maxQueuePoints  int
	ifacePeriodS    float64
	queuePeriodS    float64

	ifaceSamples map[string][]store.SampleRow
	healthRows   []store.HealthRow
	queueRows    map[string][]store.QueueRow

	// Dirty rows queued for the 5-minute batched SD card commit (only populated when clockSynced=true).
	pendingSyncedSamples []store.SampleRow
	pendingSyncedHealth  []store.HealthRow
	pendingSyncedQueues  []store.QueueRow

	pendingFloor int64
	wasSynced    bool
	lastFlushUTC int64
	totalSamples int64
}

func NewRingBuffer(sourceName string, ringMinutes, ifacePeriodS, queuePeriodS int) *RingBuffer {
	if sourceName == "" {
		sourceName = "r4s-live"
	}
	if ringMinutes <= 0 {
		ringMinutes = 60
	}
	if ifacePeriodS <= 0 {
		ifacePeriodS = 10
	}
	if queuePeriodS <= 0 {
		queuePeriodS = 30
	}
	return &RingBuffer{
		sourceName:      sourceName,
		maxIfacePoints:  (ringMinutes*60)/ifacePeriodS + 2,
		maxHealthPoints: (ringMinutes*60)/30 + 2,
		maxQueuePoints:  (ringMinutes*60)/queuePeriodS + 2,
		ifacePeriodS:    float64(ifacePeriodS),
		queuePeriodS:    float64(queuePeriodS),
		ifaceSamples:    map[string][]store.SampleRow{},
		queueRows:       map[string][]store.QueueRow{},
	}
}

// PushInterfaces appends a batch of raw interface readings, computes monotonic uptime_s deltas
// immediately, detects H01 gaps, enforces bounded RAM size, and queues synced intervals for 5m commit.
func (r *RingBuffer) PushInterfaces(rawRows []store.SampleRow, clockSynced bool) []GapEvent {
	r.mu.Lock()
	defer r.mu.Unlock()

	if clockSynced && !r.wasSynced && len(rawRows) > 0 {
		r.pendingFloor = rawRows[0].UnixS
		if r.lastFlushUTC > r.pendingFloor {
			r.lastFlushUTC = 0
		}
	}
	r.wasSynced = clockSynced
	var gaps []GapEvent
	maxGapS := 3.0 * r.ifacePeriodS

	for _, cur := range rawRows {
		cur.SourceName = r.sourceName
		cur.SourceKind = "v2_cumulative"
		list := r.ifaceSamples[cur.Ifname]
		cur.DownBytesDelta = nil
		cur.UpBytesDelta = nil
		cur.DeltaUptimeS = nil
		cur.DownKbps = nil
		cur.UpKbps = nil
		cur.Valid = false
		cur.InvalidReason = ""

		if len(list) == 0 {
			cur.InvalidReason = "baseline"
		} else {
			prev := list[len(list)-1]
			dt := round3(cur.UptimeS - prev.UptimeS)
			switch {
			case cur.BootID != prev.BootID:
				cur.InvalidReason = "reboot_boot_id"
				gaps = append(gaps, GapEvent{Ifname: cur.Ifname, StartUTCS: prev.UnixS, EndUTCS: cur.UnixS, DurationS: math.Max(0, float64(cur.UnixS-prev.UnixS)), Reason: "reboot_boot_id", ExpectedMaxS: maxGapS})
			case dt <= 0:
				cur.InvalidReason = "uptime_reset"
				gaps = append(gaps, GapEvent{Ifname: cur.Ifname, StartUTCS: prev.UnixS, EndUTCS: cur.UnixS, DurationS: 0, Reason: "uptime_reset", ExpectedMaxS: maxGapS})
			case dt > maxGapS:
				cur.InvalidReason = "gap_gt_3_periods"
				gaps = append(gaps, GapEvent{Ifname: cur.Ifname, StartUTCS: prev.UnixS, EndUTCS: cur.UnixS, DurationS: dt, Reason: "gap_gt_3_periods", ExpectedMaxS: maxGapS})
			case clockSynced && prev.UnixS > 0 && cur.UnixS <= prev.UnixS:
				cur.InvalidReason = "clock_backward"
			case clockSynced && prev.UnixS > 0 && math.Abs(float64(cur.UnixS-prev.UnixS)-dt) > 10.0:
				// NTP step jump: cleanly start new synced segment.
				cur.InvalidReason = "clock_jump"
			case cur.RxBytes == nil || cur.TxBytes == nil || prev.RxBytes == nil || prev.TxBytes == nil:
				cur.InvalidReason = "missing_counter"
			case *cur.RxBytes < *prev.RxBytes || *cur.TxBytes < *prev.TxBytes:
				// T01: counter decrease -> NULL interval, no spike.
				cur.InvalidReason = "counter_decrease"
			default:
				rxD := *cur.RxBytes - *prev.RxBytes
				txD := *cur.TxBytes - *prev.TxBytes
				dnD, upD := rxD, txD
				if !IsWANInterface(cur.Ifname) {
					dnD, upD = txD, rxD
				}
				dnK := float64(dnD) * 8.0 / dt / 1000.0
				upK := float64(upD) * 8.0 / dt / 1000.0
				cur.DownBytesDelta = &dnD
				cur.UpBytesDelta = &upD
				cur.DeltaUptimeS = &dt
				cur.DownKbps = &dnK
				cur.UpKbps = &upK
				cur.Valid = true
			}
		}

		list = append(list, cur)
		if len(list) > r.maxIfacePoints {
			list = list[len(list)-r.maxIfacePoints:]
		}
		r.ifaceSamples[cur.Ifname] = list
		r.totalSamples++

		// Only buffer for SD card persistence once clock is confirmed synced!
		if clockSynced && cur.Valid {
			r.pendingSyncedSamples = append(r.pendingSyncedSamples, cur)
			// Bound pending buffer in case DB is offline for hours.
			if len(r.pendingSyncedSamples) > r.maxIfacePoints*8 {
				r.pendingSyncedSamples = r.pendingSyncedSamples[len(r.pendingSyncedSamples)-r.maxIfacePoints*8:]
			}
		}
	}
	return gaps
}

func (r *RingBuffer) PushHealth(row store.HealthRow, clockSynced bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	row.SourceName = r.sourceName
	r.healthRows = append(r.healthRows, row)
	if len(r.healthRows) > r.maxHealthPoints {
		r.healthRows = r.healthRows[len(r.healthRows)-r.maxHealthPoints:]
	}
	if clockSynced {
		r.pendingSyncedHealth = append(r.pendingSyncedHealth, row)
		if len(r.pendingSyncedHealth) > r.maxHealthPoints*2 {
			r.pendingSyncedHealth = r.pendingSyncedHealth[len(r.pendingSyncedHealth)-r.maxHealthPoints*2:]
		}
	}
}

func (r *RingBuffer) PushQueues(rawRows []store.QueueRow, clockSynced bool) []store.QueueRow {
	r.mu.Lock()
	defer r.mu.Unlock()
	maxGapS := 3.0 * r.queuePeriodS
	computed := make([]store.QueueRow, 0, len(rawRows))
	for _, cur := range rawRows {
		cur.SourceName = r.sourceName
		list := r.queueRows[cur.Ifname]
		cur.SentBytesDelta = nil
		cur.DroppedDelta = nil
		cur.OverlimitsDelta = nil
		cur.Valid = false
		cur.InvalidReason = ""
		if len(list) == 0 {
			cur.InvalidReason = "baseline"
		} else {
			prev := list[len(list)-1]
			dt := round3(cur.UptimeS - prev.UptimeS)
			switch {
			case cur.BootID != prev.BootID:
				cur.InvalidReason = "reboot_boot_id"
			case cur.Handle != prev.Handle:
				cur.InvalidReason = "handle_changed"
			case dt <= 0:
				cur.InvalidReason = "uptime_reset"
			case dt > maxGapS:
				cur.InvalidReason = "gap_gt_3_periods"
			case cur.SentBytes < prev.SentBytes || cur.Dropped < prev.Dropped || cur.Overlimits < prev.Overlimits:
				cur.InvalidReason = "counter_decrease"
			default:
				ds := cur.SentBytes - prev.SentBytes
				dd := cur.Dropped - prev.Dropped
				do := cur.Overlimits - prev.Overlimits
				cur.SentBytesDelta = &ds
				cur.DroppedDelta = &dd
				cur.OverlimitsDelta = &do
				cur.Valid = true
			}
		}
		list = append(list, cur)
		if len(list) > r.maxQueuePoints {
			list = list[len(list)-r.maxQueuePoints:]
		}
		r.queueRows[cur.Ifname] = list
		computed = append(computed, cur)
		if clockSynced {
			r.pendingSyncedQueues = append(r.pendingSyncedQueues, cur)
			if len(r.pendingSyncedQueues) > r.maxQueuePoints*4 {
				r.pendingSyncedQueues = r.pendingSyncedQueues[len(r.pendingSyncedQueues)-r.maxQueuePoints*4:]
			}
		}
	}
	return computed
}

// FlushBatch builds compact minute & hour rollups from pending synced RAM samples.
// Calling CommitFlushed marks the snapshot flushed after SQLite commit succeeds.
type PendingBatch struct {
	Minutes       []store.MinuteRollupRow
	Hours         []store.HourRollupRow
	HealthMinutes []store.HealthMinuteRow
	QueueMinutes  []store.QueueMinuteRow
	sampleCount   int
	healthCount   int
	queueCount    int
}

func (r *RingBuffer) SnapshotPendingBatch() PendingBatch {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.pendingSyncedSamples) == 0 && len(r.pendingSyncedHealth) == 0 && len(r.pendingSyncedQueues) == 0 {
		return PendingBatch{}
	}
	// Compute rollups using the full ring context for touched minutes so cross-minute overlap is accurate!
	allSamples := make([]store.SampleRow, 0, len(r.pendingSyncedSamples))
	for _, list := range r.ifaceSamples {
		for _, sample := range list {
			if sample.UnixS >= r.lastFlushUTC-100 && sample.UnixS >= r.pendingFloor {
				allSamples = append(allSamples, sample)
			}
		}
	}
	mins := ComputeMinuteRollups(allSamples)
	if r.lastFlushUTC > 0 {
		recent := mins[:0]
		for _, m := range mins {
			if m.MinuteUTCS+60 > r.lastFlushUTC-30 {
				recent = append(recent, m)
			}
		}
		mins = recent
	}
	hours := ComputeHourRollups(mins)
	var queues []store.QueueRow
	for _, q := range r.queueRows {
		for _, row := range q {
			if row.UnixS >= r.pendingFloor && row.UnixS/60 >= r.lastFlushUTC/60 {
				queues = append(queues, row)
			}
		}
	}
	var health []store.HealthRow
	for _, row := range r.healthRows {
		if row.UnixS >= r.pendingFloor && row.UnixS/60 >= r.lastFlushUTC/60 {
			health = append(health, row)
		}
	}
	hMins := ComputeHealthMinutes(health, queues)
	qMins := ComputeQueueMinutes(queues)
	return PendingBatch{
		Minutes:       mins,
		Hours:         hours,
		HealthMinutes: hMins,
		QueueMinutes:  qMins,
		sampleCount:   len(r.pendingSyncedSamples),
		healthCount:   len(r.pendingSyncedHealth),
		queueCount:    len(r.pendingSyncedQueues),
	}
}

func (r *RingBuffer) MarkFlushed(b PendingBatch, nowUTC int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b.sampleCount > 0 && b.sampleCount <= len(r.pendingSyncedSamples) {
		r.pendingSyncedSamples = r.pendingSyncedSamples[b.sampleCount:]
	}
	if b.healthCount > 0 && b.healthCount <= len(r.pendingSyncedHealth) {
		r.pendingSyncedHealth = r.pendingSyncedHealth[b.healthCount:]
	}
	if b.queueCount > 0 && b.queueCount <= len(r.pendingSyncedQueues) {
		r.pendingSyncedQueues = r.pendingSyncedQueues[b.queueCount:]
	}
	r.lastFlushUTC = nowUTC
}

func (r *RingBuffer) HasData() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.totalSamples > 0
}

type RingStats struct {
	TotalReadings    int64 `json:"total_readings"`
	BufferedIfaces   int   `json:"buffered_ifaces"`
	BufferedSamples  int   `json:"buffered_samples"`
	BufferedHealth   int   `json:"buffered_health"`
	BufferedQueues   int   `json:"buffered_queues"`
	PendingFlushRows int   `json:"pending_flush_rows"`
	LastFlushUTC     int64 `json:"last_flush_utc"`
}

func (r *RingBuffer) Stats() RingStats {
	r.mu.RLock()
	defer r.mu.RUnlock()
	nS, nQ := 0, 0
	for _, l := range r.ifaceSamples {
		nS += len(l)
	}
	for _, l := range r.queueRows {
		nQ += len(l)
	}
	return RingStats{
		TotalReadings:    r.totalSamples,
		BufferedIfaces:   len(r.ifaceSamples),
		BufferedSamples:  nS,
		BufferedHealth:   len(r.healthRows),
		BufferedQueues:   nQ,
		PendingFlushRows: len(r.pendingSyncedSamples) + len(r.pendingSyncedHealth) + len(r.pendingSyncedQueues),
		LastFlushUTC:     r.lastFlushUTC,
	}
}

// BuildLiveReport renders a ReplayReport strictly from bounded RAM (zero SD card I/O!).
func (r *RingBuffer) BuildLiveReport(loc *time.Location) ReplayReport {
	return r.ReportWindow(loc, 0, 0)
}
func (r *RingBuffer) ReportWindow(loc *time.Location, start, end int64) ReplayReport {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var samples []store.SampleRow
	for _, list := range r.ifaceSamples {
		samples = append(samples, list...)
	}
	health := append([]store.HealthRow(nil), r.healthRows...)
	var queues []store.QueueRow
	for _, list := range r.queueRows {
		queues = append(queues, list...)
	}
	if start != 0 || end != 0 {
		inside := func(t int64) bool { return t >= start && (end == 0 || t <= end) }
		s := samples[:0]
		for _, v := range samples {
			if inside(v.UnixS) {
				s = append(s, v)
			}
		}
		samples = s
		h := health[:0]
		for _, v := range health {
			if inside(v.UnixS) {
				h = append(h, v)
			}
		}
		health = h
		q := queues[:0]
		for _, v := range queues {
			if inside(v.UnixS) {
				q = append(q, v)
			}
		}
		queues = q
	}
	rollups := ComputeMinuteRollups(samples)
	return BuildReplayReport(r.sourceName, "v2_cumulative", false, samples, health, queues, rollups, loc)
}
