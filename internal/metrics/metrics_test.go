package metrics_test

import (
	"math"
	"os"
	"testing"
	"time"
	_ "time/tzdata"

	"netmind/internal/metrics"
	"netmind/internal/source"
	"netmind/internal/store"
)

func i64(v int64) *int64 { return &v }

// T01: 10s increase of 12,500,000 bytes -> exact 10 Mbps (10,000 kbit/s);
// next counter decreases -> NULL interval (Valid=false), NO huge spike.
func TestT01_CounterIncreaseAndDecreaseNoSpike(t *testing.T) {
	rows := []store.SampleRow{
		{SourceName: "t01", SourceKind: "v2_cumulative", BootID: "b1", Ifname: "eth0", UnixS: 1797681000, UptimeS: 100.0, RxBytes: i64(1_000_000), TxBytes: i64(500_000)},
		{SourceName: "t01", SourceKind: "v2_cumulative", BootID: "b1", Ifname: "eth0", UnixS: 1797681010, UptimeS: 110.0, RxBytes: i64(13_500_000), TxBytes: i64(500_000)},
		{SourceName: "t01", SourceKind: "v2_cumulative", BootID: "b1", Ifname: "eth0", UnixS: 1797681020, UptimeS: 120.0, RxBytes: i64(200_000), TxBytes: i64(100_000)},
	}
	computed, _ := metrics.ComputeInterfaceDeltas(rows, 10.0)
	if len(computed) != 3 {
		t.Fatalf("expected 3 rows, got %d", len(computed))
	}
	if computed[0].Valid || computed[0].InvalidReason != "baseline" {
		t.Fatalf("row 0 expected baseline invalid, got valid=%v reason=%s", computed[0].Valid, computed[0].InvalidReason)
	}
	if !computed[1].Valid || computed[1].DownKbps == nil {
		t.Fatalf("row 1 expected valid 10 Mbps interval, got valid=%v reason=%s", computed[1].Valid, computed[1].InvalidReason)
	}
	if math.Abs(*computed[1].DownKbps-10000.0) > 1e-6 {
		t.Fatalf("expected 10000 kbit/s (10 Mbps), got %.6f", *computed[1].DownKbps)
	}
	if computed[2].Valid || computed[2].DownKbps != nil || computed[2].UpKbps != nil {
		t.Fatalf("T01 failed: counter decrease produced non-null rate: valid=%v down=%v", computed[2].Valid, computed[2].DownKbps)
	}
	if computed[2].InvalidReason != "counter_decrease" {
		t.Fatalf("expected counter_decrease, got %q", computed[2].InvalidReason)
	}
}

// Replay verification against real R4S sample NetMind-samples.zip matching NetMind-R4S-plan.md Section 1.3.
func TestReplayRealSamplesZip(t *testing.T) {
	zipPath := os.Getenv("NETMIND_SAMPLE_ZIP")
	if zipPath == "" {
		t.Skip("NETMIND_SAMPLE_ZIP not set; skipping optional external sample replay")
	}
	if _, err := os.Stat(zipPath); err != nil {
		t.Skipf("sample zip not present at %s", zipPath)
	}
	b, err := source.ParseSamplesZip(zipPath, "sample-2026-12-19", false)
	if err != nil {
		t.Fatalf("ParseSamplesZip: %v", err)
	}
	if len(b.V2Samples) != 305 { // 5 interfaces * 61 readings
		t.Fatalf("expected 305 v2 rows, got %d", len(b.V2Samples))
	}

	computed, gaps := metrics.ComputeInterfaceDeltas(b.V2Samples, 10.0)
	if len(gaps) != 0 {
		t.Fatalf("expected 0 gaps in real sample, got %d", len(gaps))
	}
	rollups := metrics.ComputeMinuteRollups(computed)
	qComputed := metrics.ComputeQueueDeltas(b.Queues, 30.0)

	loc, _ := time.LoadLocation("Asia/Hong_Kong")
	rep := metrics.BuildReplayReport("sample-2026-12-19", source.KindV2Cumulative, false, computed, b.Health, qComputed, rollups, loc)

	if rep.StartHK != "19:53:58" || rep.EndHK != "20:03:59" {
		t.Fatalf("expected 19:53:58–20:03:59, got %s–%s", rep.StartHK, rep.EndHK)
	}

	byCode := map[string]metrics.InterfaceSummary{}
	for _, is := range rep.Interfaces {
		byCode[is.Meta.Code] = is
	}

	assertNear := func(name string, got, want, tol float64) {
		t.Helper()
		if math.Abs(got-want) > tol {
			t.Errorf("%s: got %.4f, want %.4f (tol %.4f)", name, got, want, tol)
		}
	}

	wan := byCode["WAN"]
	if wan.DownBytes != 17279825 || wan.UpBytes != 1827623 {
		t.Errorf("WAN bytes mismatch: down=%d up=%d", wan.DownBytes, wan.UpBytes)
	}
	assertNear("WAN total sec", wan.TotalValidSec, 601.75, 0.02)
	assertNear("WAN down kbps", wan.DownAvgKbps, 229.73, 0.01)
	assertNear("WAN up kbps", wan.UpAvgKbps, 24.30, 0.01)
	assertNear("WAN up peak", wan.UpPeakKbps, 338.04, 0.01)

	proxy := byCode["Proxy"]
	if proxy.DownBytes != 16205943 || proxy.UpBytes != 2055243 {
		t.Errorf("Proxy bytes mismatch: down=%d up=%d", proxy.DownBytes, proxy.UpBytes)
	}
	assertNear("Proxy down kbps", proxy.DownAvgKbps, 215.45, 0.01)
	assertNear("Proxy up kbps", proxy.UpAvgKbps, 27.32, 0.01)
	assertNear("Proxy up peak", proxy.UpPeakKbps, 382.80, 0.01)

	if byCode["Direct"].DownBytes != 0 || byCode["Direct"].UpBytes != 0 {
		t.Errorf("Direct expected 0/0")
	}
	if byCode["Game"].DownBytes != 0 || byCode["Game"].UpBytes != 0 {
		t.Errorf("Game expected 0/0")
	}
	if byCode["LAN"].DownBytes != 12700 || byCode["LAN"].UpBytes != 17248 {
		t.Errorf("LAN bytes mismatch: %d/%d", byCode["LAN"].DownBytes, byCode["LAN"].UpBytes)
	}

	// Fixed 6-interval peak WAN up: 20:01:59–20:02:59, 83.98 kbit/s
	if rep.PeakSixUpWAN == nil {
		t.Fatalf("missing PeakSixUpWAN")
	}
	if rep.PeakSixUpWAN.StartHK != "20:01:59" || rep.PeakSixUpWAN.EndHK != "20:02:59" {
		t.Errorf("PeakSixUpWAN window got %s–%s, want 20:01:59–20:02:59", rep.PeakSixUpWAN.StartHK, rep.PeakSixUpWAN.EndHK)
	}
	assertNear("PeakSixUpWAN kbps", rep.PeakSixUpWAN.UpKbps, 83.98, 0.01)

	// Calendar minute rollups: boundary minutes (<90% coverage) must be ineligible for peak!
	wanMins := rep.MinuteBuckets["eth0"]
	if len(wanMins) < 10 {
		t.Fatalf("expected >=10 minute buckets, got %d", len(wanMins))
	}
	if wanMins[0].EligibleForPeak {
		t.Errorf("first boundary minute %s (cov=%.1f%%) should NOT be eligible for peak", wanMins[0].MinuteHK, wanMins[0].CoveragePct)
	}

	// Health: CPU mean 1.28%, P95 5.13%, max temp 36.25 C, min avail mem 3.50 GiB
	assertNear("CPU mean", *rep.Health.CPUMeanPct, 1.28, 0.01)
	assertNear("CPU P95", *rep.Health.CPUP95Pct, 5.13, 0.01)
	assertNear("Max temp C", *rep.Health.MaxTempC, 36.25, 0.01)
	assertNear("Min avail mem GiB", *rep.Health.MinMemAvailGiB, 3.50, 0.01)

	// Queues: eth0 & eth1 17 pts, drops 0/0, overlimits 1005/1007, backlog 0/0, ct 42-591
	if *rep.Queues.CTMin != 42 || *rep.Queues.CTMax != 591 {
		t.Errorf("CT range got %d–%d, want 42–591", *rep.Queues.CTMin, *rep.Queues.CTMax)
	}
	qByIf := map[string]metrics.QueueInterfaceSummary{}
	for _, qi := range rep.Queues.Interfaces {
		qByIf[qi.Ifname] = qi
	}
	if qByIf["eth0"].SampleCount != 17 || qByIf["eth0"].DropsDelta != 0 || qByIf["eth0"].OverlimitsDelta != 1005 || qByIf["eth0"].MaxBacklogPkts != 0 {
		t.Errorf("eth0 queue mismatch: %+v", qByIf["eth0"])
	}
	if qByIf["eth1"].SampleCount != 17 || qByIf["eth1"].DropsDelta != 0 || qByIf["eth1"].OverlimitsDelta != 1007 || qByIf["eth1"].MaxBacklogPkts != 0 {
		t.Errorf("eth1 queue mismatch: %+v", qByIf["eth1"])
	}
}

// Verifies NTP unsynced mode computes rates in RAM without flushing bad dates to SQLite,
// and verifies bounded 60-minute ring eviction + H01 gap detection (>30s).
func TestRingBufferAndClockGuard(t *testing.T) {
	cg := metrics.NewClockGuard(1767225600, 1797681000)
	if cg.Check(1700000000).Synced {
		t.Fatal("expected pre-2026 clock to be unsynced")
	}
	if cg.Check(1797680000).Synced {
		t.Fatal("expected clock behind persisted max to be unsynced")
	}
	if !cg.Check(1797681200).Synced {
		t.Fatal("expected valid forward clock to be synced")
	}

	ring := metrics.NewRingBuffer("r4s-live", 1, 10, 30) // 1-minute ring => max 8 points
	// Unsynced push: computes valid rate from uptime_s, queues 0 rows for SQLite!
	ring.PushInterfaces([]store.SampleRow{
		{BootID: "b1", Ifname: "eth0", UnixS: 1700000000, UptimeS: 10, RxBytes: i64(1000), TxBytes: i64(1000)},
	}, false)
	ring.PushInterfaces([]store.SampleRow{
		{BootID: "b1", Ifname: "eth0", UnixS: 1700000010, UptimeS: 20, RxBytes: i64(126000), TxBytes: i64(1000)},
	}, false)
	if batch := ring.SnapshotPendingBatch(); len(batch.Minutes) != 0 {
		t.Fatalf("unsynced samples must NOT produce SQLite rollups, got %d", len(batch.Minutes))
	}
	rep := ring.BuildLiveReport(time.FixedZone("UTC+8", 8*3600))
	if len(rep.Interfaces) != 1 || rep.Interfaces[0].DownBytes != 125000 {
		t.Fatalf("expected live RAM rate computed via uptime_s during unsynced clock, got %+v", rep.Interfaces)
	}

	// Gap > 30s triggers H01 GapEvent
	gaps := ring.PushInterfaces([]store.SampleRow{
		{BootID: "b1", Ifname: "eth0", UnixS: 1797681200, UptimeS: 65, RxBytes: i64(200000), TxBytes: i64(2000)},
	}, true)
	if len(gaps) != 1 || gaps[0].Reason != "gap_gt_3_periods" {
		t.Fatalf("expected H01 gap_gt_3_periods, got %+v", gaps)
	}

	// Ring memory bound: push 20 synced samples and ensure buffered count never exceeds max (8)
	for i := 1; i <= 20; i++ {
		ring.PushInterfaces([]store.SampleRow{
			{BootID: "b1", Ifname: "eth0", UnixS: 1797681200 + int64(i*10), UptimeS: 65 + float64(i*10), RxBytes: i64(200000 + int64(i*10000)), TxBytes: i64(2000 + int64(i*1000))},
		}, true)
	}
	if st := ring.Stats(); st.BufferedSamples > 8 {
		t.Fatalf("ring buffer exceeded bound: got %d, max 8", st.BufferedSamples)
	}
	if batch := ring.SnapshotPendingBatch(); len(batch.Minutes) == 0 || len(batch.Hours) == 0 {
		t.Fatalf("expected synced batch to produce minute & hour rollups")
	}
}
