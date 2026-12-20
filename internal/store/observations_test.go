package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestRollingHourDoesNotOverwrite(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "test.db"), Options{DiskChecker: func(string, StoragePolicy) DiskHealth {
		return DiskHealth{Mounted: true, ReadWrite: true, DistinctFromRoot: true, Status: "ok", FreePct: 80}
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b := 12000.0
	var mins []MinuteRollupRow
	for i := 0; i < 60; i++ {
		mins = append(mins, MinuteRollupRow{SourceName: "r4s-live", SourceKind: "v2_cumulative", Ifname: "eth0", MinuteUTCS: 3600 + int64(i)*60, ValidS: 60, UpBytes: &b, DownBytes: &b, CoveragePct: 100})
	}
	if e := s.UpsertMinuteRollups(ctx, mins); e != nil {
		t.Fatal(e)
	}
	mins[59].ValidS = 3
	if e := s.UpsertMinuteRollups(ctx, mins[59:]); e != nil {
		t.Fatal(e)
	}
	if e := s.RebuildLiveHours(ctx, []HourRollupRow{{HourUTCS: 3600, ValidS: 3}}); e != nil {
		t.Fatal(e)
	}
	rows, e := s.QueryHourRollupsRange(ctx, "r4s-live", "eth0", 0, 0, 50)
	if e != nil || len(rows) != 1 || rows[0].ValidS != 3600 || *rows[0].UpBytes != 720000 {
		t.Fatalf("%+v %v", rows, e)
	}
	now := time.Now().Unix()
	interval := []Interval{{Tag: "a", Zone: "Proxy", Stamp: now, Sec: 30, Up: 40}}
	for range 2 {
		if err = s.SaveObservations(ctx, interval, nil); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.DeviceUsage(ctx, now-60)
	if err != nil || len(got) != 1 || got[0].Up != 40 {
		t.Fatal(got, err)
	}
}

func TestStandaloneOps(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, e := Open(filepath.Join(dir, "metrics.db"), Options{DiskChecker: func(string, StoragePolicy) DiskHealth {
		return DiskHealth{Mounted: true, ReadWrite: true, Status: "ok"}
	}})
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	now := time.Now().Unix()
	must := func(e error) {
		if e != nil {
			t.Fatal(e)
		}
	}
	var periods []Interval
	for j := int64(1); j < 11; j++ {
		periods = append(periods, Interval{Tag: "x", Zone: "Direct", Stamp: now - 900*j, Sec: 890, Up: 20971520})
	}
	must(st.SaveObservations(ctx, periods, []Probe{{Stamp: now, Path: "p", MS: 190, FirstMS: 180, Result: "204"}}))
	if len(st.Baseline(ctx, "x", "Direct", now)) != 10 {
		t.Fatal("baseline missing")
	}
	must(st.SetRoutine(ctx, "x", "备份", now-901))
	if len(st.Baseline(ctx, "x", "Direct", now)) != 9 || st.Routines(ctx, now)["x"] != "备份" {
		t.Fatal("routine exclusion")
	}
	if len(st.LastProbes(ctx)) != 1 || st.LastProbes(ctx)[0].FirstMS != 180 {
		t.Fatal("first byte")
	}
	for j := int64(0); j < 3; j++ {
		must(st.SaveAudit(ctx, AuditPoint{Stamp: now - 600 + j*300, Run: 42, Boot: "a", RSS: 19, Sectors: 100 + j*50, Services: true}))
	}
	a := st.Audit(ctx, 24)
	if a["partition_write_bytes"] != int64(51200) || a["samples"] != int64(3) || a["window_reached"] != false || a["services_missing"] != int64(0) {
		t.Fatal(a)
	}
	i := IncidentRow{ID: "event", DedupKey: "event", RuleID: "D02", Status: "open", SubjectAlias: "x", EndUTCS: now, StartUTCS: now}
	must(st.UpsertIncident(ctx, i))
	for _, label := range []string{"正常", "排查中", ""} {
		must(st.SetLabel(ctx, i.ID, label))
		saved, err := st.GetIncident(ctx, i.ID)
		if err != nil || saved.UserLabel != label || (saved.Status == "reviewed") != (label == "正常") {
			t.Fatal(label, saved, err)
		}
	}
	must(st.QueueNotice(ctx, i, now+100))
	must(st.QueueNotice(ctx, i, now+100))
	if len(st.Due(ctx, now)) != 0 || len(st.Due(ctx, now+100)) != 1 {
		t.Fatal("dedup or early")
	}
	st.FinishNotice(ctx, st.Due(ctx, now+100), false, now+100)
	if len(st.Due(ctx, now+101)) != 0 || len(st.Due(ctx, now+400)) != 1 {
		t.Fatal("retry")
	}
	st.FinishNotice(ctx, st.Due(ctx, now+400), true, now+400)
	if len(st.Due(ctx, now+500)) != 0 {
		t.Fatal("sent twice")
	}
	if key, _ := st.RecentIncident(ctx, "S02", "x", now+1000); key != "event" {
		t.Fatal("join")
	}
	must(st.DailySnapshot(ctx, filepath.Join(dir, "backups"), now))
	v, e := VerifyBackup(ctx, filepath.Join(dir, "backups", "daily.db"), filepath.Join(dir, "restore"))
	if e != nil || !v.IntegrityOK || v.TableRowCounts["incidents"] != 1 {
		t.Fatal(v, e)
	}
}
