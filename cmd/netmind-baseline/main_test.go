package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T) *sql.DB {
	db, e := sql.Open("sqlite", ":memory:")
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	_, e = db.Exec(`CREATE TABLE device_intervals(tag TEXT,zone TEXT,stamp INTEGER,sec INTEGER,up INTEGER);
 CREATE TABLE routines(tag TEXT,activity TEXT,since_s INTEGER,until_s INTEGER);
 CREATE TABLE incidents(rule_id TEXT,subject_alias TEXT,is_synthetic INTEGER,start_utc_s INTEGER,end_utc_s INTEGER,user_label TEXT);
 CREATE TABLE minute_rollups(ifname TEXT,source_name TEXT,is_synthetic INTEGER,minute_utc_s INTEGER,valid_s REAL);`)
	if e != nil {
		t.Fatal(e)
	}
	return db
}

func TestDailySplitAndExclusions(t *testing.T) {
	db := fixture(t)
	ctx := context.Background()
	base := midnight(1800000000) - day
	add := func(q string, a ...any) {
		if _, e := db.Exec(q, a...); e != nil {
			t.Fatal(e)
		}
	}
	// Half of the first minute comes from the interval spanning local midnight.
	for i := int64(0); i <= 60; i++ {
		add("INSERT INTO device_intervals VALUES('123456abcdef','Proxy',?,60,120)", base+30+i*60)
	}
	add("INSERT INTO routines VALUES('123456abcdef','备份',?,?)", base+920, base+950)
	add("INSERT INTO incidents VALUES('S01','123456abcdef',0,?,?,'')", base+3400, base+3410)
	add("INSERT INTO incidents VALUES('H02','gateway',1,?,?,'')", base+100, base+110)
	add("INSERT INTO minute_rollups VALUES('eth0','r4s-live',0,?,68)", base)
	add("INSERT INTO device_intervals VALUES('123456abcdef','Proxy',?,60,20000)", base+3700)
	add("INSERT INTO device_intervals VALUES('malformed','Proxy',?,60,1)", base+930)
	add("INSERT INTO device_intervals VALUES('123456abcdef','Proxy',?,60,200)", base+day+30)
	result, e := run(ctx, db, t.TempDir(), base+day+600, "yesterday")
	if e != nil {
		t.Fatal(e)
	}
	d := result.(daily)
	if len(d.Devices) != 1 || d.ValidWAN != 60 || d.Start != base {
		t.Fatal(d)
	}
	v := d.Devices[0]
	if len(v.Clean) != 1 || v.Clean[0] != 1800 || v.Risk != 2 || v.Planned != 1 || v.Missing != 2 {
		t.Fatal(v)
	}
}
func TestReview14DaysAndMissingDays(t *testing.T) {
	db := fixture(t)
	root := t.TempDir()
	end := midnight(1800000000)
	for i := int64(1); i <= 14; i++ {
		t0 := end - i*day
		a := daily{Start: t0, End: t0 + day, ValidWAN: day, Devices: []device{{Tag: "123456abcdef", Zone: "Proxy", Clean: []int64{i * 10}}}}
		b, _ := json.Marshal(a)
		if e := os.WriteFile(filepath.Join(root, slot(t0)), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := db.Exec("INSERT INTO incidents VALUES('D01','x',0,?,?,'正常'),('H02','x',1,?,?,'')", end-1, end-1, end-2, end-1); e != nil {
		t.Fatal(e)
	}
	out, e := run(context.Background(), db, root, end+100, "review")
	if e != nil {
		t.Fatal(e)
	}
	v := out.([]period)
	if v[0].Archived != 7 || v[1].Archived != 14 || v[1].Coverage != 100 || v[1].Events != 1 || v[1].Normal != 1 || *v[1].Devices[0].Median != 75 || *v[0].Devices[0].P95 != 70 {
		t.Fatal(v)
	}
	if err := os.Remove(filepath.Join(root, slot(end-day))); err != nil {
		t.Fatal(err)
	}
	p, e := summarize(context.Background(), db, root, end, 7)
	if e != nil || p.Devices[0].Median != nil || p.Archived != 6 || p.Coverage >= 86 {
		t.Fatal(p, e)
	}
}
func TestOnlyCommittedWindows(t *testing.T) {
	db := fixture(t)
	now := midnight(1800000000) + 1200
	out, e := run(context.Background(), db, t.TempDir(), now, "today")
	if e != nil || out.(daily).End != midnight(now) {
		t.Fatal(out, e)
	}
	out, e = run(context.Background(), db, t.TempDir(), now+60, "today")
	if e != nil || out.(daily).End != midnight(now)+900 {
		t.Fatal(out, e)
	}
}

func TestEligibilityBoundary(t *testing.T) {
	db := fixture(t)
	day0 := midnight(1800000000)
	for i := int64(1); i <= 9; i++ {
		for _, tag := range []string{"aaaaaaaaaaaa", "bbbbbbbbbbbb"} {
			sec := 90
			if tag == "bbbbbbbbbbbb" && i == 1 {
				sec = 89
			}
			if _, e := db.Exec("INSERT INTO device_intervals VALUES(?,'Game',?,?,100)", tag, day0+90*i, sec); e != nil {
				t.Fatal(e)
			}
		}
	}
	d := daily{Start: day0, End: day0 + day}
	if e := d.read(context.Background(), db); e != nil {
		t.Fatal(e)
	}
	if len(d.Devices) != 2 || len(d.Devices[0].Clean) != 1 || d.Devices[0].Clean[0] != 900 || d.Devices[1].Missing != 1 {
		t.Fatal(d)
	}
}

func TestStaleSlotDoesNotCount(t *testing.T) {
	db := fixture(t)
	root := t.TempDir()
	end := midnight(1800000000)
	data := daily{Start: end - day*15, End: end - day*14, ValidWAN: day}
	b, _ := json.Marshal(data)
	if err := os.WriteFile(filepath.Join(root, slot(data.Start)), b, 0600); err != nil {
		t.Fatal(err)
	}
	p, e := summarize(context.Background(), db, root, end, 14)
	if e != nil || p.Archived != 0 || p.Coverage != 0 {
		t.Fatal(p, e)
	}
}
