package daemon

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"netmind/internal/assistant"
	"netmind/internal/config"
	"netmind/internal/store"
)

func TestBuildCorrelatedTimelinesAndPeriodReport(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.DBPath = filepath.Join(t.TempDir(), "rep.db")
	cfg.Storage.RequireDistinctDev = false
	cfg.Storage.ExpectedMountPoint = ""
	cfg.Storage.ExpectedMountDevice = ""
	cfg.Collector.Enabled = false

	d := New(cfg, assistant.OfflineProvider{})
	defer d.Close()

	st := d.Store()
	if st == nil {
		t.Fatal("expected SQLite store")
	}
	now := time.Now().Unix()
	up, dn := 2097152.0, 8388608.0
	uk, dk := 120.0, 480.0
	if err := st.UpsertMinuteRollups(ctx, []store.MinuteRollupRow{{
		SourceName:      "r4s-live",
		SourceKind:      "v2_cumulative",
		Ifname:          "eth0",
		MinuteUTCS:      (now / 60 * 60) - 600,
		ValidS:          60,
		CoveragePct:     100,
		DownBytes:       &dn,
		UpBytes:         &up,
		DownKbps:        &dk,
		UpKbps:          &uk,
		EligibleForPeak: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveObservations(ctx,
		[]store.Interval{{Stamp: now - 300, Tag: "abcdef012345", Zone: "Proxy", Sec: 60, Up: 1048576, Down: 4194304, Links: 15}},
		[]store.Probe{{Stamp: now - 120, Path: "国内 HTTPS", MS: 42, FirstMS: 20, Result: "204"}, {Stamp: now - 120, Path: "境外 HTTPS", MS: 55, FirstMS: 30, Result: "204"}},
	); err != nil {
		t.Fatal(err)
	}
	for _, inc := range []store.IncidentRow{
		{ID: "e1", DedupKey: "e1", RuleID: "D01", Title: "新设备接入", SubjectAlias: "abcdef012345", StartUTCS: now - 600, EndUTCS: now - 600, Status: "open"},
		{ID: "e2", DedupKey: "e2", RuleID: "D03", Title: "短时间大量建立连接", SubjectAlias: "abcdef012345", StartUTCS: now - 300, EndUTCS: now - 300, Status: "open"},
	} {
		if err := st.UpsertIncident(ctx, inc); err != nil {
			t.Fatal(err)
		}
	}

	rep := d.BuildPeriodReport(ctx, "day")
	tr := rep["traffic"].(map[string]any)
	if tr["down_bytes"].(int64) != int64(dn) || tr["up_bytes"].(int64) != int64(up) {
		t.Fatalf("unexpected traffic summary: %+v", tr)
	}
	sec := rep["security"].(map[string]any)
	groups := sec["correlated_groups"].([]CorrelatedGroup)
	if len(groups) != 1 || groups[0].Count != 2 || len(groups[0].Steps) != 2 {
		t.Fatalf("expected 1 correlated 2-step chain, got %+v", groups)
	}
	routes := rep["routes"].([]map[string]any)
	if len(routes) != 2 {
		t.Fatalf("expected 2 route summaries, got %+v", routes)
	}
}
