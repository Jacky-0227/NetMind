// netmind-baseline reads the gateway WAL in read-only mode and never changes live thresholds.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	_ "modernc.org/sqlite"
)

const dir = "/opt/netmind/data"
const day int64 = 86400
const bucket int64 = 900

var tagPattern = regexp.MustCompile("^[0-9a-f]{12}$")

func midnight(t int64) int64  { return (t+28800)/day*day - 28800 }
func slot(start int64) string { return fmt.Sprintf("day-%02d.json", ((start+28800)/day)%14) }

type device struct {
	Tag     string  `json:"device"`
	Zone    string  `json:"zone"`
	Clean   []int64 `json:"clean_upload_bytes"`
	Missing int     `json:"low_coverage"`
	Planned int     `json:"planned"`
	Risk    int     `json:"flagged"`
}
type daily struct {
	Start    int64    `json:"start"`
	End      int64    `json:"end"`
	ValidWAN int64    `json:"wan_seconds"`
	Devices  []device `json:"devices"`
}
type stats struct {
	Device       string `json:"device"`
	Zone         string `json:"zone"`
	ObservedDays int    `json:"days_with_valid_windows"`
	Valid        int    `json:"valid_windows"`
	Planned      int    `json:"planned"`
	Risk         int    `json:"flagged"`
	Low          int    `json:"low_coverage"`
	Median       *int64 `json:"median_upload_bytes"`
	P95          *int64 `json:"p95_upload_bytes"`
	clean        []int64
}
type period struct {
	Start         int64    `json:"start"`
	End           int64    `json:"end"`
	Days          int      `json:"calendar_days"`
	Archived      int      `json:"archived_days"`
	Coverage      float64  `json:"wan_coverage_pct"`
	Events        int      `json:"real_events"`
	Normal        int      `json:"labelled_normal"`
	Investigating int      `json:"investigating"`
	Devices       []*stats `json:"devices"`
}

func (dbday *daily) read(ctx context.Context, db *sql.DB) error {
	if err := db.QueryRowContext(ctx, `SELECT coalesce(cast(sum(min(60,max(0,valid_s))) as integer),0)
 FROM minute_rollups WHERE ifname='eth0' AND source_name='r4s-live' AND is_synthetic=0 AND minute_utc_s>=? AND minute_utc_s<?`, dbday.Start, dbday.End).Scan(&dbday.ValidWAN); err != nil {
		return err
	}

	// Allocate the observed interval to the minutes it overlaps, including midnight.
	rows, err := db.QueryContext(ctx, `WITH intervals AS (
 SELECT stamp-sec AS lo,stamp AS hi,sec,up,tag,zone FROM device_intervals
 WHERE stamp>? AND stamp<?+90 AND sec BETWEEN 1 AND 90 AND up>=0
 ), pieces AS (
 SELECT *,((hi-1)/900)*900 AS t FROM intervals
 UNION ALL SELECT *,(lo/900)*900 FROM intervals WHERE lo/900!=(hi-1)/900
 ), windows AS (
 SELECT tag,zone,t,sum(min(t+900,hi)-max(t,lo)) as seconds,
 cast(round(sum(1.0*up*(min(t+900,hi)-max(t,lo))/sec)) as integer) AS upload
 FROM pieces WHERE t>=? AND t<? GROUP BY tag,zone,t)
 SELECT tag,zone,seconds,upload,
 EXISTS(SELECT 1 FROM routines r WHERE r.tag=w.tag AND r.activity!='' AND r.since_s<t+900 AND r.until_s>t),
 EXISTS(SELECT 1 FROM incidents i WHERE i.is_synthetic=0 AND i.start_utc_s<t+1800 AND i.end_utc_s>=t
 AND (i.rule_id IN ('H01','H02') OR (i.subject_alias=w.tag AND i.rule_id IN ('D02','S01','S02','D03'))))
 FROM windows w ORDER BY tag,zone,t`, dbday.Start, dbday.End, dbday.Start, dbday.End)
	if err != nil {
		return err
	}
	defer rows.Close()
	var d *device
	for rows.Next() {
		var tag, zone string
		var sec, up int64
		var planned, flagged bool
		if err := rows.Scan(&tag, &zone, &sec, &up, &planned, &flagged); err != nil {
			return err
		}
		if !tagPattern.MatchString(tag) || (zone != "Direct" && zone != "Proxy" && zone != "Game") {
			continue
		}
		if d == nil || tag != d.Tag || zone != d.Zone {
			if len(dbday.Devices) >= 256 {
				return errors.New("too many device groups")
			}
			dbday.Devices = append(dbday.Devices, device{Tag: tag, Zone: zone})
			d = &dbday.Devices[len(dbday.Devices)-1]
		}
		switch {
		case sec < 810 || sec > 900:
			d.Missing++
		case flagged:
			d.Risk++
		case planned:
			d.Planned++
		default:
			d.Clean = append(d.Clean, up)
		}
	}
	return rows.Err()
}

func summarize(ctx context.Context, db *sql.DB, root string, end int64, days int) (period, error) {
	p := period{Start: end - int64(days)*day, End: end, Days: days}
	index := map[string]*stats{}
	var valid int64
	for start := p.Start; start < end; start += day {
		b, err := os.ReadFile(filepath.Join(root, slot(start)))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return p, err
		}
		var data daily
		if len(b) > 524288 || json.Unmarshal(b, &data) != nil {
			return p, errors.New("invalid daily report")
		}
		if data.Start != start || data.End != start+day {
			continue
		}
		p.Archived++
		valid += data.ValidWAN
		for _, r := range data.Devices {
			key := r.Tag + "/" + r.Zone
			s := index[key]
			if s == nil {
				s = &stats{Device: r.Tag, Zone: r.Zone}
				index[key] = s
				p.Devices = append(p.Devices, s)
			}
			if len(r.Clean) > 0 {
				s.ObservedDays++
			}
			s.clean = append(s.clean, r.Clean...)
			s.Low += r.Missing
			s.Risk += r.Risk
			s.Planned += r.Planned
		}
	}
	p.Coverage = 100 * float64(valid) / float64(p.End-p.Start)
	for _, s := range p.Devices {
		sort.Slice(s.clean, func(i, j int) bool { return s.clean[i] < s.clean[j] })
		n := len(s.clean)
		s.Valid = n
		if n >= 7 {
			median := s.clean[(n-1)/2] + (s.clean[n/2]-s.clean[(n-1)/2])/2
			s.Median = &median
			s.P95 = &s.clean[(95*n-1)/100]
		}
	}
	// Read current review labels, including decisions made after the day was archived.
	e := db.QueryRowContext(ctx, `SELECT count(*),coalesce(sum(user_label='正常'),0),coalesce(sum(user_label='排查中'),0)
 FROM incidents WHERE is_synthetic=0 AND start_utc_s>=? AND start_utc_s<?`, p.Start, p.End).Scan(&p.Events, &p.Normal, &p.Investigating)
	return p, e
}

func run(ctx context.Context, db *sql.DB, root string, now int64, mode string) (any, error) {
	today := midnight(now)
	switch mode {
	case "yesterday", "today":
		d := daily{Start: today - day, End: today}
		if mode == "today" {
			d.Start = today
			d.End = max(today, (now-360)/bucket*bucket)
		}
		if e := d.read(ctx, db); e != nil {
			return nil, e
		}
		return d, nil
	case "review":
		var result []period
		for _, n := range []int{7, 14} {
			p, e := summarize(ctx, db, root, today, n)
			if e != nil {
				return nil, e
			}
			result = append(result, p)
		}
		return result, nil
	}
	return nil, errors.New("expected: today, yesterday or review")
}
func main() {
	mode := "review"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	db, e := sql.Open("sqlite", "file:"+dir+"/metrics.db?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(1200)&_pragma=temp_store(memory)")
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	db.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	result, e := run(ctx, db, filepath.Join(dir, "baseline"), time.Now().Unix(), mode)
	cancel()
	db.Close()
	if e == nil {
		e = json.NewEncoder(os.Stdout).Encode(result)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
