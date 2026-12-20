package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type AuditPoint struct {
	DNS, Fake, Cooling, OOM      int
	Ping                         float64
	Stamp, Run, Sectors          int64
	Boot                         string
	RSS                          float64
	Core, AP, Observer, Services bool
}

func (s *Store) SaveAudit(ctx context.Context, a AuditPoint) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if e := s.checkWriteAllowed(); e != nil {
		return e
	}
	h := s.DiskHealth()
	_, e := s.db.ExecContext(ctx, "INSERT OR REPLACE INTO audit VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", a.Stamp, a.Boot, a.Run, a.RSS, h.DataDirBytes, h.FreeBytes, a.Sectors, a.Core, a.AP, a.Observer, a.Services, a.DNS, a.Fake, a.Ping, a.Cooling, a.OOM)
	if e != nil {
		return e
	}
	if _, e = s.db.ExecContext(ctx, "DELETE FROM notification_queue WHERE NOT EXISTS(SELECT 1 FROM incidents i WHERE i.id||'|'||i.rule_id=notification_queue.id AND i.end_utc_s>?)", a.Stamp-86400); e != nil {
		return e
	}
	_, e = s.db.ExecContext(ctx, "DELETE FROM audit WHERE stamp<?", a.Stamp-14*86400)
	return e
}
func (s *Store) Audit(ctx context.Context, hours int64) map[string]any {
	now := time.Now().Unix()
	start := now - 3600*hours
	var first, last, n, boots, runs, miss, service, core, ap, used, free, gap int64
	var rss float64
	var written sql.NullInt64
	err := s.db.QueryRowContext(ctx, `WITH pts AS (SELECT *,lag(stamp) OVER (ORDER BY stamp) prev,lag(sectors) OVER (PARTITION BY boot ORDER BY stamp) before FROM audit WHERE stamp>=? AND stamp<=?)
 SELECT coalesce(min(stamp),0),coalesce(max(stamp),0),count(*),count(distinct boot),count(distinct run),coalesce(max(rss),0),coalesce(sum(1-observer),0),coalesce(sum(1-services),0),coalesce(sum(1-core),0),coalesce(sum(1-ap),0),coalesce(max(bytes),0),coalesce(min(free),0),coalesce(max(stamp-prev),0),sum(case when sectors>=before and before>=0 then (sectors-before)*512 end) FROM pts`, start, now).Scan(&first, &last, &n, &boots, &runs, &rss, &miss, &service, &core, &ap, &used, &free, &gap, &written)
	if err != nil || n == 0 {
		return map[string]any{"ok": false, "hours": hours}
	}
	var cpu, temp sql.NullFloat64
	var mem sql.NullInt64
	err = s.db.QueryRowContext(ctx, "SELECT max(cpu_max_pct),max(temp_max_millic)/1000.0,min(mem_min_kib) FROM health_minute WHERE source_name='r4s-live' AND is_synthetic=0 AND minute_utc_s BETWEEN ? AND ?", start, now).Scan(&cpu, &temp, &mem)
	v := map[string]any{"hours": hours, "ok": err == nil, "first": first, "last": last, "samples": n, "boots": boots, "runs": runs, "rss_peak_mib": rss, "observer_missing": miss, "services_missing": service, "core_missing": core, "ap_missing": ap, "max_data_bytes": used, "min_free_bytes": free, "max_gap_s": gap, "window_reached": first <= start+305 && last >= now-305 && gap <= 315}
	var queries, failed, thermal, oom, pings int64
	var peak sql.NullFloat64
	if s.db.QueryRowContext(ctx, `SELECT sum(dns>=0 AND fake>=0),sum(dns=0 OR fake=0),sum(heat>0),sum(oom>0),sum(ping>=0),max(CASE WHEN ping>=0 THEN ping END) FROM audit WHERE stamp BETWEEN ? AND ?`, start, now).Scan(&queries, &failed, &thermal, &oom, &pings, &peak) == nil {
		v["dns_samples"] = queries
		v["dns_failures"] = failed
		v["cooling_samples"] = thermal
		v["oom_log_samples"] = oom
		v["gateway_replies"] = pings
		if peak.Valid {
			v["gateway_max_ms"] = peak.Float64
		}
	}
	if written.Valid {
		v["partition_write_bytes"] = written.Int64
	}
	if cpu.Valid {
		v["cpu_peak_pct"] = cpu.Float64
	}
	if temp.Valid {
		v["temp_peak_c"] = temp.Float64
	}
	if mem.Valid {
		v["mem_min_kib"] = mem.Int64
	}
	return v
}

// Keep the previous snapshot until a complete replacement passes integrity_check.
func (s *Store) DailySnapshot(ctx context.Context, dir string, now int64) error {
	if dir == "" || filepath.Clean(dir) != filepath.Join(filepath.Dir(s.path), "backups") {
		return fmt.Errorf("unexpected backup directory")
	}
	dst := filepath.Join(dir, "daily.db")
	if st, e := os.Stat(dst); e == nil && now-st.ModTime().Unix() < 86400 {
		return nil
	}
	h := s.DiskHealth()
	if err := s.checkWriteAllowed(); err != nil {
		return err
	}
	var pages, size int64
	if e := s.db.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pages); e != nil {
		return e
	}
	if e := s.db.QueryRowContext(ctx, "PRAGMA page_size").Scan(&size); e != nil {
		return e
	}
	need := pages*size + (1 << 20)
	if (h.MaxDataBudgetBytes > 0 && need+h.DataDirBytes >= h.MaxDataBudgetBytes) || (h.MinFreeReserveBytes > 0 && uint64(need)+h.MinFreeReserveBytes >= h.FreeBytes) {
		return fmt.Errorf("snapshot exceeds storage reserve")
	}
	tmp := dst + ".partial"
	if err := s.BackupTo(ctx, tmp); err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := os.Chmod(tmp, 0600); err != nil {
		return err
	}
	db, e := sql.Open("sqlite", "file:"+filepath.ToSlash(tmp)+"?mode=ro&immutable=1")
	if e != nil {
		return e
	}
	var result string
	e = db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result)
	db.Close()
	if e != nil || result != "ok" {
		return fmt.Errorf("snapshot integrity check failed")
	}
	return os.Rename(tmp, dst)
}

func (s *Store) ClosePerformance(ctx context.Context, rule, tag string, now int64) {
	if rule != "P01" && rule != "P02" {
		return
	}
	var id string
	if s.db.QueryRowContext(ctx, "SELECT id FROM incidents WHERE subject_alias=? AND rule_id=? AND status='open' AND is_synthetic=0 LIMIT 1", tag, rule).Scan(&id) != nil {
		return
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.checkWriteAllowed() == nil {
		_, _ = s.db.ExecContext(ctx, "UPDATE incidents SET status='closed',updated_at=? WHERE subject_alias=? AND rule_id=? AND status='open' AND is_synthetic=0", now, tag, rule)
	}
}

func (s *Store) SetRoutine(ctx context.Context, tag, activity string, now int64) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return err
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "UPDATE routines SET until_s=? WHERE tag=? AND until_s>?", now, tag, now); e != nil {
		return e
	}
	if activity != "" {
		if _, e = tx.ExecContext(ctx, "INSERT OR REPLACE INTO routines VALUES(?,?,?,?)", tag, activity, now+3600, now); e != nil {
			return e
		}
	}
	return tx.Commit()
}
func (s *Store) Routines(ctx context.Context, now int64) map[string]string {
	out := map[string]string{}
	rows, e := s.db.QueryContext(ctx, "SELECT tag,activity FROM routines WHERE until_s>? AND activity!=''", now)
	if e != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var tag, a string
		if rows.Scan(&tag, &a) == nil {
			out[tag] = a
		}
	}
	return out
}
func (s *Store) RecentIncident(ctx context.Context, rule, subject string, now int64) (key string, reviewed bool) {
	var status string
	var family = rule
	if rule == "S02" {
		family = "D02"
	}
	err := s.db.QueryRowContext(ctx, "SELECT dedup_key,status FROM incidents WHERE rule_id IN (?,?) AND subject_alias=? AND end_utc_s>? AND end_utc_s<=? AND status!='closed' AND is_synthetic=0 ORDER BY end_utc_s DESC LIMIT 1", rule, family, subject, now-1800, now).Scan(&key, &status)
	return key, err == nil && status == "reviewed"
}

type Notice struct {
	ID, Rule, Level string
	Tries           int
}

func (s *Store) QueueNotice(ctx context.Context, i IncidentRow, due int64) error {
	if i.IsSynthetic || i.Status != "open" {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return err
	}
	_, e := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO notification_queue(id,due,rule,severity)
 SELECT ?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM incidents WHERE id=? AND status!='open')`, i.ID+"|"+i.RuleID, due, i.RuleID, i.Severity, i.ID)
	return e
}
func (s *Store) Due(ctx context.Context, now int64) []Notice {
	rows, e := s.db.QueryContext(ctx, `SELECT q.id,q.rule,q.severity,q.tries FROM notification_queue q JOIN incidents i ON q.id=i.id||'|'||i.rule_id WHERE q.due<=? AND q.due>0 AND i.status='open' AND i.end_utc_s>? ORDER BY q.due LIMIT 100`, now, now-86400)
	if e != nil {
		return nil
	}
	defer rows.Close()
	var out []Notice
	for rows.Next() {
		var a Notice
		if rows.Scan(&a.ID, &a.Rule, &a.Level, &a.Tries) == nil {
			out = append(out, a)
		}
	}
	return out
}
func (s *Store) FinishNotice(ctx context.Context, items []Notice, ok bool, now int64) bool {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.checkWriteAllowed() != nil {
		return false
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false
	}
	defer tx.Rollback()
	for _, v := range items {
		due := int64(0)
		if !ok && v.Tries < 2 {
			due = now + int64(v.Tries+1)*300
		}
		if _, err = tx.ExecContext(ctx, "UPDATE notification_queue SET due=?,tries=tries+1 WHERE id=?", due, v.ID); err != nil {
			return false
		}
		if ok {
			if _, err = tx.ExecContext(ctx, "UPDATE incidents SET notification_count=notification_count+1 WHERE id||'|'||rule_id=?", v.ID); err != nil {
				return false
			}
		}
	}
	return tx.Commit() == nil
}
func (s *Store) ResetQueue(ctx context.Context) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if e := s.checkWriteAllowed(); e != nil {
		return e
	}
	_, e := s.db.ExecContext(ctx, "DELETE FROM notification_queue")
	return e
}

func (s *Store) ProbeRange(ctx context.Context, start, end int64) ([]Probe, error) {
	rows, e := s.db.QueryContext(ctx, "SELECT stamp,path,ms,first_ms,result FROM path_results WHERE stamp>=? AND stamp<? ORDER BY stamp LIMIT 21000", start, end)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []Probe
	for rows.Next() {
		var v Probe
		if err := rows.Scan(&v.Stamp, &v.Path, &v.MS, &v.FirstMS, &v.Result); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func (s *Store) EventsBetween(ctx context.Context, tag string, start, end int64) (map[string]int, error) {
	rows, e := s.db.QueryContext(ctx, "SELECT rule_id,count(*) FROM incidents WHERE is_synthetic=0 AND start_utc_s<? AND end_utc_s>=? AND (?='' OR subject_alias=?) GROUP BY rule_id", end, start, tag, tag)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if e := rows.Scan(&k, &n); e != nil {
			return nil, e
		}
		out[k] = n
	}
	return out, rows.Err()
}
