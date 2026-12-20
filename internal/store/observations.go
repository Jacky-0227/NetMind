package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

func (s *Store) RebuildLiveHours(ctx context.Context, rows []HourRollupRow) error {
	if len(rows) == 0 {
		return nil
	}
	lo, hi := rows[0].HourUTCS, rows[0].HourUTCS
	for _, v := range rows {
		lo = min(lo, v.HourUTCS)
		hi = max(hi, v.HourUTCS)
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, rebuildSQL+" WHERE source_name='r4s-live' AND minute_utc_s>=? AND minute_utc_s<? "+groupSQL, lo, hi+3600)
	return err
}

type Interval struct {
	Stamp                int64
	Tag, Zone            string
	Sec, Up, Down, Links int64
}
type Probe struct {
	Stamp   int64
	Path    string
	MS      int64
	FirstMS int64
	Result  string
}

func (s *Store) SaveObservations(ctx context.Context, items []Interval, probes []Probe) error {
	if len(items)+len(probes) == 0 {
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
	for _, d := range items {
		if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO device_intervals VALUES(?,?,?,?,?,?,?)", d.Stamp, d.Tag, d.Zone, d.Sec, d.Up, d.Down, d.Links); err != nil {
			return err
		}
	}
	for _, p := range probes {
		if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO path_results VALUES(?,?,?,?,?)", p.Stamp, p.Path, p.MS, p.FirstMS, p.Result); err != nil {
			return err
		}
	}
	cutoff := time.Now().Unix() - 7*86400
	for _, t := range []string{"device_intervals", "path_results"} {
		if _, err = tx.ExecContext(ctx, "DELETE FROM "+t+" WHERE stamp<?", cutoff); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM routines WHERE until_s<?", cutoff); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DeviceNames(ctx context.Context) map[string]string {
	out := map[string]string{}
	rows, err := s.db.QueryContext(ctx, "SELECT tag,label FROM device_names")
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if rows.Scan(&k, &v) == nil {
			out[k] = v
		}
	}
	return out
}
func (s *Store) Rename(ctx context.Context, tag, label string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, "INSERT OR REPLACE INTO device_names VALUES(?,?)", tag, label)
	return err
}
func (s *Store) DeviceUsage(ctx context.Context, since int64) ([]Interval, error) {
	return s.DeviceUsageBetween(ctx, since, time.Now().Unix()+1)
}
func (s *Store) DeviceUsageBetween(ctx context.Context, since, end int64) ([]Interval, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT max(stamp),tag,zone,sum(sec),sum(up),sum(down),max(links) FROM device_intervals WHERE stamp>=? AND stamp<? GROUP BY tag,zone ORDER BY sum(up) DESC LIMIT 256", since, end)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Interval
	for rows.Next() {
		var d Interval
		if err = rows.Scan(&d.Stamp, &d.Tag, &d.Zone, &d.Sec, &d.Up, &d.Down, &d.Links); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
func (s *Store) Baseline(ctx context.Context, tag, zone string, before int64) []float64 {
	rows, err := s.db.QueryContext(ctx, `SELECT sum(up)/1048576.0 FROM device_intervals d WHERE tag=? AND zone=? AND stamp<? AND stamp>=?
 AND NOT EXISTS (SELECT 1 FROM incidents i WHERE i.subject_alias=d.tag AND i.is_synthetic=0 AND i.rule_id IN ('D02','S02','S01','H01') AND d.stamp BETWEEN i.start_utc_s-900 AND i.end_utc_s)
 AND NOT EXISTS (SELECT 1 FROM routines r WHERE r.tag=d.tag AND d.stamp BETWEEN r.since_s AND r.until_s)
 GROUP BY stamp/900 HAVING sum(sec)>=810
 ORDER BY ((stamp+28800)/3600%24=(?+28800)/3600%24) DESC, (((stamp+28800)/86400+3)%7<5)=(((?+28800)/86400+3)%7<5) DESC,stamp/900 DESC LIMIT 12`, tag, zone, before, before-7*86400, before, before)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []float64
	for rows.Next() {
		var v float64
		if rows.Scan(&v) == nil {
			out = append(out, v)
		}
	}
	return out
}
func (s *Store) LinkBaseline(ctx context.Context, tag, zone string, before int64) []int64 {
	rows, err := s.db.QueryContext(ctx, `SELECT max(links) FROM device_intervals WHERE tag=? AND zone=? AND stamp<? AND stamp>=? AND links>0 GROUP BY stamp/900 ORDER BY stamp/900 DESC LIMIT 48`, tag, zone, before, before-7*86400)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var v int64
		if rows.Scan(&v) == nil {
			out = append(out, v)
		}
	}
	return out
}
func (s *Store) SetLabel(ctx context.Context, id, label string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, "UPDATE incidents SET user_label=?,status=CASE WHEN status='closed' THEN 'closed' WHEN ?='正常' THEN 'reviewed' ELSE 'open' END WHERE id=? AND is_synthetic=0", label, label, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("event not found")
	}
	return nil
}
func (s *Store) Coverage(ctx context.Context, h int64) map[string]any {
	end := time.Now().Unix()/60*60 - 300
	start := end - h*3600
	var valid float64
	var n int64
	var first sql.NullInt64
	err := s.db.QueryRowContext(ctx, "SELECT count(*),coalesce(sum(min(60,valid_s)),0),min(minute_utc_s) FROM minute_rollups WHERE source_name='r4s-live' AND ifname='eth0' AND is_synthetic=0 AND minute_utc_s>=? AND minute_utc_s<?", start, end).Scan(&n, &valid, &first)
	return map[string]any{"hours": h, "ok": err == nil, "start": start, "end": end, "observed_minutes": n, "expected_minutes": 60 * h, "coverage_pct": valid * 100 / float64(h*3600), "window_reached": first.Valid && first.Int64 <= start}
}
func (s *Store) LastProbes(ctx context.Context) []Probe {
	rows, e := s.db.QueryContext(ctx, "SELECT stamp,path,ms,first_ms,result FROM path_results ORDER BY stamp DESC LIMIT 512")
	if e != nil {
		return nil
	}
	defer rows.Close()
	var p []Probe
	for rows.Next() {
		var r Probe
		if rows.Scan(&r.Stamp, &r.Path, &r.MS, &r.FirstMS, &r.Result) == nil {
			p = append(p, r)
		}
	}
	for i, j := 0, len(p)-1; i < j; i, j = i+1, j-1 {
		p[i], p[j] = p[j], p[i]
	}
	return p
}
