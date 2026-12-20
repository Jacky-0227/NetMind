package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrStorageStopped   = errors.New("storage write protection active: volume unmounted or below stop threshold")
	ErrDailyQuotaLimit  = errors.New("daily AI request quota reached")
	ErrMonthlyBudgetCap = errors.New("monthly AI budget limit reached")
)

type Store struct {
	db     *sql.DB
	path   string
	policy StoragePolicy

	// Single-writer serialization mutex (SQLite single-writer + atomic budget ledger).
	writeMu sync.Mutex

	// Optional disk checker override for T09 / mount-loss unit tests.
	diskChecker func(path string, policy StoragePolicy) DiskHealth
}

type Options struct {
	Policy      StoragePolicy
	WarnFreePct float64 // shorthand fallback if Policy is zero
	StopFreePct float64 // shorthand fallback if Policy is zero
	DiskChecker func(path string, policy StoragePolicy) DiskHealth
}

func Open(dbPath string, opts Options) (*Store, error) {
	pol := opts.Policy
	if pol.WarnFreePct <= 0 {
		pol.WarnFreePct = opts.WarnFreePct
		if pol.WarnFreePct <= 0 {
			pol.WarnFreePct = 20.0
		}
	}
	if pol.StopFreePct <= 0 {
		pol.StopFreePct = opts.StopFreePct
		if pol.StopFreePct <= 0 {
			pol.StopFreePct = 10.0
		}
	}
	if pol.MaxDataBudgetMiB <= 0 {
		pol.MaxDataBudgetMiB = 512
	}
	if pol.MinFreeReserveMiB <= 0 {
		pol.MinFreeReserveMiB = 2048
	}
	checker := opts.DiskChecker
	if checker == nil {
		checker = CheckDiskHealth
	}

	if dbPath != ":memory:" {
		h := checker(dbPath, pol)
		if !h.Mounted || !h.ReadWrite || h.Status == "unmounted" || h.Status == "readonly" || h.Status == "stopped" || h.Status == "budget_exceeded" {
			return nil, fmt.Errorf("%w: %s", ErrStorageStopped, h.Message)
		}
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}

	dsn := dbPath
	if dbPath != ":memory:" {
		dsn = fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)&_pragma=journal_size_limit(33554432)", filepath.ToSlash(dbPath))
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single connection pool ensures predictable single-writer behavior & low RSS on R4S.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	if dbPath != ":memory:" {
		if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA journal_size_limit=33554432; PRAGMA wal_autocheckpoint=1000;`); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("set sqlite pragmas: %w", err)
		}
	}
	if err := runMigrations(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	return &Store{
		db:          db,
		path:        dbPath,
		policy:      pol,
		diskChecker: checker,
	}, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) DBPath() string {
	return s.path
}

func (s *Store) DiskHealth() DiskHealth {
	if s.path == ":memory:" {
		return DiskHealth{Path: ":memory:", Mounted: true, ReadWrite: true, DistinctFromRoot: true, FreePct: 100, Status: "ok", Message: "内存数据库"}
	}
	return s.diskChecker(s.path, s.policy)
}

func (s *Store) checkWriteAllowed() error {
	if s.path == ":memory:" {
		return nil
	}
	h := s.diskChecker(s.path, s.policy)
	if !h.Mounted || !h.ReadWrite || h.Status == "stopped" || h.Status == "unmounted" || h.Status == "readonly" || h.Status == "budget_exceeded" {
		return fmt.Errorf("%w: %s", ErrStorageStopped, h.Message)
	}
	return nil
}

// UpsertSamples writes interface samples idempotently in a single transaction.
func (s *Store) UpsertSamples(ctx context.Context, rows []SampleRow) (inserted int, skipped int, err error) {
	if len(rows) == 0 {
		return 0, 0, nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return 0, 0, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO samples(
	source_name, source_kind, boot_id, ifname, unix_s, uptime_s,
	rx_bytes, tx_bytes, down_bytes_delta, up_bytes_delta, delta_uptime_s,
	down_kbps, up_kbps, valid, invalid_reason, is_synthetic, imported_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(source_name, source_kind, boot_id, ifname, unix_s, uptime_s) DO UPDATE SET
	down_bytes_delta = excluded.down_bytes_delta,
	up_bytes_delta   = excluded.up_bytes_delta,
	delta_uptime_s   = excluded.delta_uptime_s,
	down_kbps        = excluded.down_kbps,
	up_kbps          = excluded.up_kbps,
	valid            = excluded.valid,
	invalid_reason   = excluded.invalid_reason
WHERE samples.valid = 0 AND excluded.valid = 1
`)
	if err != nil {
		_ = tx.Rollback()
		return 0, 0, err
	}
	defer stmt.Close()

	now := time.Now().UTC().Unix()
	for _, r := range rows {
		imp := r.ImportedAt
		if imp == 0 {
			imp = now
		}
		res, err := stmt.ExecContext(ctx,
			r.SourceName, r.SourceKind, r.BootID, r.Ifname, r.UnixS, r.UptimeS,
			r.RxBytes, r.TxBytes, r.DownBytesDelta, r.UpBytesDelta, r.DeltaUptimeS,
			r.DownKbps, r.UpKbps, boolInt(r.Valid), r.InvalidReason, boolInt(r.IsSynthetic), imp,
		)
		if err != nil {
			_ = tx.Rollback()
			return 0, 0, err
		}
		aff, _ := res.RowsAffected()
		if aff > 0 {
			inserted++
		} else {
			skipped++
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return inserted, skipped, nil
}

// UpsertHealth writes health rows idempotently.
func (s *Store) UpsertHealth(ctx context.Context, rows []HealthRow) (inserted int, skipped int, err error) {
	if len(rows) == 0 {
		return 0, 0, nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return 0, 0, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	stmt, err := tx.PrepareContext(ctx, `
INSERT OR IGNORE INTO health(
	source_name, boot_id, unix_s, uptime_s, cpu_busy_pct, mem_available_kib, cpu_millic, is_synthetic, imported_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
`)
	if err != nil {
		_ = tx.Rollback()
		return 0, 0, err
	}
	defer stmt.Close()

	now := time.Now().UTC().Unix()
	for _, r := range rows {
		imp := r.ImportedAt
		if imp == 0 {
			imp = now
		}
		res, err := stmt.ExecContext(ctx,
			r.SourceName, r.BootID, r.UnixS, r.UptimeS, r.CPUBusyPct, r.MemAvailableKiB, r.CPUMilliC, boolInt(r.IsSynthetic), imp,
		)
		if err != nil {
			_ = tx.Rollback()
			return 0, 0, err
		}
		aff, _ := res.RowsAffected()
		if aff > 0 {
			inserted++
		} else {
			skipped++
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return inserted, skipped, nil
}

// UpsertQueues writes CAKE queue & conntrack rows idempotently.
func (s *Store) UpsertQueues(ctx context.Context, rows []QueueRow) (inserted int, skipped int, err error) {
	if len(rows) == 0 {
		return 0, 0, nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return 0, 0, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO queues(
	source_name, boot_id, unix_s, uptime_s, ct_count, ifname, handle,
	sent_bytes, dropped, overlimits, backlog_pkts,
	sent_bytes_delta, dropped_delta, overlimits_delta,
	valid, invalid_reason, is_synthetic, imported_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(source_name, boot_id, ifname, unix_s, uptime_s) DO UPDATE SET
	sent_bytes_delta = excluded.sent_bytes_delta,
	dropped_delta    = excluded.dropped_delta,
	overlimits_delta = excluded.overlimits_delta,
	valid            = excluded.valid,
	invalid_reason   = excluded.invalid_reason
WHERE queues.valid = 0 AND excluded.valid = 1
`)
	if err != nil {
		_ = tx.Rollback()
		return 0, 0, err
	}
	defer stmt.Close()

	now := time.Now().UTC().Unix()
	for _, r := range rows {
		imp := r.ImportedAt
		if imp == 0 {
			imp = now
		}
		res, err := stmt.ExecContext(ctx,
			r.SourceName, r.BootID, r.UnixS, r.UptimeS, r.CTCount, r.Ifname, r.Handle,
			r.SentBytes, r.Dropped, r.Overlimits, r.BacklogPkts,
			r.SentBytesDelta, r.DroppedDelta, r.OverlimitsDelta,
			boolInt(r.Valid), r.InvalidReason, boolInt(r.IsSynthetic), imp,
		)
		if err != nil {
			_ = tx.Rollback()
			return 0, 0, err
		}
		aff, _ := res.RowsAffected()
		if aff > 0 {
			inserted++
		} else {
			skipped++
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return inserted, skipped, nil
}

// ReplaceMinuteRollups replaces rollups for a given (sourceName, sourceKind, isSynthetic).
func (s *Store) ReplaceMinuteRollups(ctx context.Context, sourceName, sourceKind string, isSynthetic bool, rows []MinuteRollupRow) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM minute_rollups WHERE source_name = ? AND source_kind = ? AND is_synthetic = ?`, sourceName, sourceKind, boolInt(isSynthetic)); err != nil {
		_ = tx.Rollback()
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO minute_rollups(
	source_name, source_kind, ifname, minute_utc_s, valid_s, coverage_pct,
	down_bytes, up_bytes, down_kbps, up_kbps, is_estimated, eligible_for_peak, is_synthetic
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.ExecContext(ctx,
			r.SourceName, r.SourceKind, r.Ifname, r.MinuteUTCS, r.ValidS, r.CoveragePct,
			r.DownBytes, r.UpBytes, r.DownKbps, r.UpKbps, boolInt(r.IsEstimated), boolInt(r.EligibleForPeak), boolInt(r.IsSynthetic),
		); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// UpsertIncident inserts or updates an incident by dedup_key (idempotent, preserves user_label).
func (s *Store) UpsertIncident(ctx context.Context, inc IncidentRow) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	if inc.CreatedAt == 0 {
		inc.CreatedAt = now
	}
	inc.UpdatedAt = now
	_, err := s.db.ExecContext(ctx, `
INSERT INTO incidents(
	id, rule_id, rule_version, title, severity, status, is_synthetic,
	start_utc_s, end_utc_s, subject_alias, coverage_pct, confidence,
	summary_local, evidence_json, alternatives_json, next_check_local, limitations_local,
	dedup_key, notification_count, user_label, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(dedup_key) DO UPDATE SET
 rule_id=excluded.rule_id,title=excluded.title,severity=excluded.severity,coverage_pct=excluded.coverage_pct,
 status=CASE WHEN excluded.rule_id='S02' AND incidents.rule_id='D02' THEN 'open' ELSE incidents.status END,
	end_utc_s         = excluded.end_utc_s,
	summary_local     = excluded.summary_local,
	evidence_json     = excluded.evidence_json,
	alternatives_json = excluded.alternatives_json,
	next_check_local  = excluded.next_check_local,
	limitations_local = excluded.limitations_local,
	updated_at        = excluded.updated_at
`,
		inc.ID, inc.RuleID, inc.RuleVersion, inc.Title, inc.Severity, inc.Status, boolInt(inc.IsSynthetic),
		inc.StartUTCS, inc.EndUTCS, inc.SubjectAlias, inc.CoveragePct, inc.Confidence,
		inc.SummaryLocal, inc.EvidenceJSON, inc.AlternativesJSON, inc.NextCheckLocal, inc.LimitationsLocal,
		inc.DedupKey, inc.NotificationCount, inc.UserLabel, inc.CreatedAt, inc.UpdatedAt,
	)
	return err
}

func (s *Store) ListDatasets(ctx context.Context) ([]DatasetInfo, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT source_name, source_kind, is_synthetic, COUNT(1), MIN(unix_s), MAX(unix_s)
FROM samples
GROUP BY source_name, source_kind, is_synthetic
ORDER BY is_synthetic ASC, source_kind DESC, MAX(unix_s) DESC
`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DatasetInfo
	for rows.Next() {
		var d DatasetInfo
		var syn int
		if err := rows.Scan(&d.SourceName, &d.SourceKind, &syn, &d.RowCount, &d.StartUTCS, &d.EndUTCS); err != nil {
			return nil, err
		}
		d.IsSynthetic = syn == 1
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) ListSamples(ctx context.Context, sourceName, sourceKind, ifname string, isSynthetic bool) ([]SampleRow, error) {
	q := `
SELECT id, source_name, source_kind, boot_id, ifname, unix_s, uptime_s,
	rx_bytes, tx_bytes, down_bytes_delta, up_bytes_delta, delta_uptime_s,
	down_kbps, up_kbps, valid, invalid_reason, is_synthetic, imported_at
FROM samples
WHERE source_name = ? AND source_kind = ? AND is_synthetic = ?`
	args := []any{sourceName, sourceKind, boolInt(isSynthetic)}
	if ifname != "" {
		q += ` AND ifname = ?`
		args = append(args, ifname)
	}
	q += ` ORDER BY ifname ASC, unix_s ASC, uptime_s ASC`

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SampleRow
	for rows.Next() {
		var r SampleRow
		var rx, tx, ddn, dup sql.NullInt64
		var du, dkbps, ukbps sql.NullFloat64
		var valid, syn int
		if err := rows.Scan(
			&r.ID, &r.SourceName, &r.SourceKind, &r.BootID, &r.Ifname, &r.UnixS, &r.UptimeS,
			&rx, &tx, &ddn, &dup, &du,
			&dkbps, &ukbps, &valid, &r.InvalidReason, &syn, &r.ImportedAt,
		); err != nil {
			return nil, err
		}
		r.RxBytes = nullIntPtr(rx)
		r.TxBytes = nullIntPtr(tx)
		r.DownBytesDelta = nullIntPtr(ddn)
		r.UpBytesDelta = nullIntPtr(dup)
		r.DeltaUptimeS = nullFloatPtr(du)
		r.DownKbps = nullFloatPtr(dkbps)
		r.UpKbps = nullFloatPtr(ukbps)
		r.Valid = valid == 1
		r.IsSynthetic = syn == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListHealth(ctx context.Context, sourceName string, isSynthetic bool) ([]HealthRow, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, source_name, boot_id, unix_s, uptime_s, cpu_busy_pct, mem_available_kib, cpu_millic, is_synthetic, imported_at
FROM health
WHERE source_name = ? AND is_synthetic = ?
ORDER BY unix_s ASC, uptime_s ASC
`, sourceName, boolInt(isSynthetic))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HealthRow
	for rows.Next() {
		var r HealthRow
		var cpu sql.NullFloat64
		var mem, temp sql.NullInt64
		var syn int
		if err := rows.Scan(&r.ID, &r.SourceName, &r.BootID, &r.UnixS, &r.UptimeS, &cpu, &mem, &temp, &syn, &r.ImportedAt); err != nil {
			return nil, err
		}
		r.CPUBusyPct = nullFloatPtr(cpu)
		r.MemAvailableKiB = nullIntPtr(mem)
		r.CPUMilliC = nullIntPtr(temp)
		r.IsSynthetic = syn == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListQueues(ctx context.Context, sourceName string, isSynthetic bool) ([]QueueRow, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, source_name, boot_id, unix_s, uptime_s, ct_count, ifname, handle,
	sent_bytes, dropped, overlimits, backlog_pkts,
	sent_bytes_delta, dropped_delta, overlimits_delta,
	valid, invalid_reason, is_synthetic, imported_at
FROM queues
WHERE source_name = ? AND is_synthetic = ?
ORDER BY ifname ASC, unix_s ASC, uptime_s ASC
`, sourceName, boolInt(isSynthetic))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QueueRow
	for rows.Next() {
		var r QueueRow
		var ct, ds, dd, do sql.NullInt64
		var valid, syn int
		if err := rows.Scan(
			&r.ID, &r.SourceName, &r.BootID, &r.UnixS, &r.UptimeS, &ct, &r.Ifname, &r.Handle,
			&r.SentBytes, &r.Dropped, &r.Overlimits, &r.BacklogPkts,
			&ds, &dd, &do, &valid, &r.InvalidReason, &syn, &r.ImportedAt,
		); err != nil {
			return nil, err
		}
		r.CTCount = nullIntPtr(ct)
		r.SentBytesDelta = nullIntPtr(ds)
		r.DroppedDelta = nullIntPtr(dd)
		r.OverlimitsDelta = nullIntPtr(do)
		r.Valid = valid == 1
		r.IsSynthetic = syn == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListMinuteRollups(ctx context.Context, sourceName, sourceKind, ifname string, isSynthetic bool) ([]MinuteRollupRow, error) {
	q := `
SELECT source_name, source_kind, ifname, minute_utc_s, valid_s, coverage_pct,
	down_bytes, up_bytes, down_kbps, up_kbps, is_estimated, eligible_for_peak, is_synthetic
FROM minute_rollups
WHERE source_name = ? AND source_kind = ? AND is_synthetic = ?`
	args := []any{sourceName, sourceKind, boolInt(isSynthetic)}
	if ifname != "" {
		q += ` AND ifname = ?`
		args = append(args, ifname)
	}
	q += ` ORDER BY ifname ASC, minute_utc_s ASC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MinuteRollupRow
	for rows.Next() {
		var r MinuteRollupRow
		var db, ub, dk, uk sql.NullFloat64
		var est, elig, syn int
		if err := rows.Scan(&r.SourceName, &r.SourceKind, &r.Ifname, &r.MinuteUTCS, &r.ValidS, &r.CoveragePct,
			&db, &ub, &dk, &uk, &est, &elig, &syn); err != nil {
			return nil, err
		}
		r.DownBytes = nullFloatPtr(db)
		r.UpBytes = nullFloatPtr(ub)
		r.DownKbps = nullFloatPtr(dk)
		r.UpKbps = nullFloatPtr(uk)
		r.IsEstimated = est == 1
		r.EligibleForPeak = elig == 1
		r.IsSynthetic = syn == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListIncidents returns incidents filtered optionally by synthetic flag (nil = all, separated in response).
func (s *Store) ListIncidents(ctx context.Context, syntheticFilter *bool) ([]IncidentRow, error) {
	q := `
SELECT id, rule_id, rule_version, title, severity, status, is_synthetic,
	start_utc_s, end_utc_s, subject_alias, coverage_pct, confidence,
	summary_local, evidence_json, alternatives_json, next_check_local, limitations_local,
	dedup_key, notification_count, user_label, created_at, updated_at
FROM incidents`
	var args []any
	if syntheticFilter != nil {
		q += ` WHERE is_synthetic = ?`
		args = append(args, boolInt(*syntheticFilter))
	}
	q += ` ORDER BY is_synthetic ASC, start_utc_s DESC, id ASC LIMIT 150`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IncidentRow
	for rows.Next() {
		var r IncidentRow
		var syn int
		var cov sql.NullFloat64
		if err := rows.Scan(
			&r.ID, &r.RuleID, &r.RuleVersion, &r.Title, &r.Severity, &r.Status, &syn,
			&r.StartUTCS, &r.EndUTCS, &r.SubjectAlias, &cov, &r.Confidence,
			&r.SummaryLocal, &r.EvidenceJSON, &r.AlternativesJSON, &r.NextCheckLocal, &r.LimitationsLocal,
			&r.DedupKey, &r.NotificationCount, &r.UserLabel, &r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		r.IsSynthetic = syn == 1
		r.CoveragePct = nullFloatPtr(cov)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetIncident(ctx context.Context, id string) (*IncidentRow, error) {
	var r IncidentRow
	var syn int
	var cov sql.NullFloat64
	err := s.db.QueryRowContext(ctx, `
SELECT id, rule_id, rule_version, title, severity, status, is_synthetic,
	start_utc_s, end_utc_s, subject_alias, coverage_pct, confidence,
	summary_local, evidence_json, alternatives_json, next_check_local, limitations_local,
	dedup_key, notification_count, user_label, created_at, updated_at
FROM incidents WHERE id = ?
`, id).Scan(
		&r.ID, &r.RuleID, &r.RuleVersion, &r.Title, &r.Severity, &r.Status, &syn,
		&r.StartUTCS, &r.EndUTCS, &r.SubjectAlias, &cov, &r.Confidence,
		&r.SummaryLocal, &r.EvidenceJSON, &r.AlternativesJSON, &r.NextCheckLocal, &r.LimitationsLocal,
		&r.DedupKey, &r.NotificationCount, &r.UserLabel, &r.CreatedAt, &r.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.IsSynthetic = syn == 1
	r.CoveragePct = nullFloatPtr(cov)
	return &r, nil
}

// ReserveAIUsage atomically checks daily request cap and monthly budget cap, then inserts a 'reserved' row.
// Satisfies A05: concurrent clicks when 1 slot remains emit at most 1 external request, persisted across restarts.
func (s *Store) ReserveAIUsage(ctx context.Context, row AIUsageRow, dailyLimit int, monthlyBudget float64, unlimited bool) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	if !unlimited {
		var dailyCount int
		err = tx.QueryRowContext(ctx, `
SELECT COUNT(1) FROM ai_usage
WHERE hk_date = ? AND status IN ('reserved', 'settled', 'unreconciled')
`, row.HKDate).Scan(&dailyCount)
		if err != nil {
			_ = tx.Rollback()
			return err
		}
		if dailyLimit <= 0 || dailyCount >= dailyLimit {
			_ = tx.Rollback()
			return ErrDailyQuotaLimit
		}

		// Effective monthly commitment: settled_cost for settled rows, reserved_cost for reserved/unreconciled rows.
		var monthCommitted float64
		err = tx.QueryRowContext(ctx, `
SELECT COALESCE(SUM(
	CASE
		WHEN status = 'settled' THEN COALESCE(settled_cost, reserved_cost)
		WHEN status IN ('reserved', 'unreconciled') THEN reserved_cost
		ELSE 0
	END
), 0)
FROM ai_usage
WHERE hk_month = ?
`, row.HKMonth).Scan(&monthCommitted)
		if err != nil {
			_ = tx.Rollback()
			return err
		}
		if monthlyBudget <= 0 || monthCommitted+row.ReservedCost > monthlyBudget+1e-9 {
			_ = tx.Rollback()
			return ErrMonthlyBudgetCap
		}
	}

	_, err = tx.ExecContext(ctx, `
INSERT INTO ai_usage(
	request_id, created_at_utc, hk_date, hk_month, endpoint, provider, model, is_synthetic,
	status, reserved_cost, settled_cost, currency,
	prompt_tokens, cached_tokens, completion_tokens, reasoning_tokens, total_tokens,
	error_category, evidence_ids_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'reserved', ?, NULL, ?, 0, 0, 0, 0, 0, '', ?)
`, row.RequestID, row.CreatedAtUTC, row.HKDate, row.HKMonth, row.Endpoint, row.Provider, row.Model,
		boolInt(row.IsSynthetic), row.ReservedCost, row.Currency, row.EvidenceIDsJSON)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// SettleAIUsage updates a reserved row after response arrival.
// status should be 'settled', 'unreconciled' (timeout or missing usage -> retain reserved_cost), or 'failed' (confirmed error -> 0 cost).
func (s *Store) SettleAIUsage(ctx context.Context, requestID, status string, settledCost *float64, promptTok, cachedTok, compTok, reasonTok, totalTok int, errCat, evidenceIDsJSON string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE ai_usage SET
	status = ?,
	settled_cost = ?,
	prompt_tokens = ?,
	cached_tokens = ?,
	completion_tokens = ?,
	reasoning_tokens = ?,
	total_tokens = ?,
	error_category = ?,
	evidence_ids_json = CASE WHEN ? != '' THEN ? ELSE evidence_ids_json END
WHERE request_id = ?
`, status, settledCost, promptTok, cachedTok, compTok, reasonTok, totalTok, errCat, evidenceIDsJSON, evidenceIDsJSON, requestID)
	return err
}

type AIUsageSummary struct {
	HKDate              string       `json:"hk_date"`
	HKMonth             string       `json:"hk_month"`
	DailyCount          int          `json:"daily_count"`
	DailySyntheticCount int          `json:"daily_synthetic_count"`
	DailyLiveCount      int          `json:"daily_live_count"`
	MonthReservedCost   float64      `json:"month_reserved_cost"`
	MonthSettledCost    float64      `json:"month_settled_cost"`
	MonthTotalCommitted float64      `json:"month_total_committed"`
	LastSuccessUTC      *int64       `json:"last_success_utc,omitempty"`
	LastErrorCategory   string       `json:"last_error_category,omitempty"`
	LastErrorUTC        *int64       `json:"last_error_utc,omitempty"`
	Recent              []AIUsageRow `json:"recent"`
}

func (s *Store) GetAIUsageSummary(ctx context.Context, hkDate, hkMonth string, recentLimit int) (AIUsageSummary, error) {
	if recentLimit <= 0 {
		recentLimit = 20
	}
	out := AIUsageSummary{HKDate: hkDate, HKMonth: hkMonth}
	_ = s.db.QueryRowContext(ctx, `
SELECT
	COUNT(1),
	COALESCE(SUM(CASE WHEN is_synthetic = 1 THEN 1 ELSE 0 END), 0),
	COALESCE(SUM(CASE WHEN is_synthetic = 0 THEN 1 ELSE 0 END), 0)
FROM ai_usage
WHERE hk_date = ? AND status IN ('reserved', 'settled', 'unreconciled')
`, hkDate).Scan(&out.DailyCount, &out.DailySyntheticCount, &out.DailyLiveCount)

	_ = s.db.QueryRowContext(ctx, `
SELECT
	COALESCE(SUM(CASE WHEN status IN ('reserved', 'unreconciled') THEN reserved_cost ELSE 0 END), 0),
	COALESCE(SUM(CASE WHEN status = 'settled' THEN COALESCE(settled_cost, reserved_cost) ELSE 0 END), 0)
FROM ai_usage
WHERE hk_month = ?
`, hkMonth).Scan(&out.MonthReservedCost, &out.MonthSettledCost)
	out.MonthTotalCommitted = out.MonthReservedCost + out.MonthSettledCost

	var lastOK sql.NullInt64
	_ = s.db.QueryRowContext(ctx, `SELECT MAX(created_at_utc) FROM ai_usage WHERE status = 'settled'`).Scan(&lastOK)
	out.LastSuccessUTC = nullIntPtr(lastOK)

	var lastErrCat sql.NullString
	var lastErrTS sql.NullInt64
	_ = s.db.QueryRowContext(ctx, `
SELECT error_category, created_at_utc FROM ai_usage
WHERE error_category != ''
ORDER BY id DESC LIMIT 1
`).Scan(&lastErrCat, &lastErrTS)
	if lastErrCat.Valid {
		out.LastErrorCategory = lastErrCat.String
		out.LastErrorUTC = nullIntPtr(lastErrTS)
	}

	rows, err := s.db.QueryContext(ctx, `
SELECT id, request_id, created_at_utc, hk_date, hk_month, endpoint, provider, model, is_synthetic,
	status, reserved_cost, settled_cost, currency,
	prompt_tokens, cached_tokens, completion_tokens, reasoning_tokens, total_tokens,
	error_category, evidence_ids_json
FROM ai_usage ORDER BY id DESC LIMIT ?
`, recentLimit)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var r AIUsageRow
		var syn int
		var sc sql.NullFloat64
		if err := rows.Scan(
			&r.ID, &r.RequestID, &r.CreatedAtUTC, &r.HKDate, &r.HKMonth, &r.Endpoint, &r.Provider, &r.Model, &syn,
			&r.Status, &r.ReservedCost, &sc, &r.Currency,
			&r.PromptTokens, &r.CachedTokens, &r.CompletionTokens, &r.ReasoningTokens, &r.TotalTokens,
			&r.ErrorCategory, &r.EvidenceIDsJSON,
		); err != nil {
			return out, err
		}
		r.IsSynthetic = syn == 1
		r.SettledCost = nullFloatPtr(sc)
		out.Recent = append(out.Recent, r)
	}
	return out, rows.Err()
}

func (s *Store) GetAICache(ctx context.Context, key string, nowUTC int64) (string, bool) {
	var body string
	err := s.db.QueryRowContext(ctx, `SELECT response_json FROM ai_cache WHERE cache_key = ? AND expires_at_utc > ?`, key, nowUTC).Scan(&body)
	if err != nil {
		return "", false
	}
	return body, true
}

func (s *Store) PutAICache(ctx context.Context, key, endpoint, model string, isSynthetic bool, responseJSON string, nowUTC, ttlSeconds int64) error {
	if ttlSeconds <= 0 {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO ai_cache(cache_key, endpoint, model, is_synthetic, response_json, created_at_utc, expires_at_utc)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(cache_key) DO UPDATE SET
	response_json = excluded.response_json,
	created_at_utc = excluded.created_at_utc,
	expires_at_utc = excluded.expires_at_utc
`, key, endpoint, model, boolInt(isSynthetic), responseJSON, nowUTC, nowUTC+ttlSeconds)
	return err
}

// BackupTo creates a consistent online SQLite snapshot via VACUUM INTO (safe with WAL).
func (s *Store) BackupTo(ctx context.Context, dstPath string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.checkWriteAllowed(); err != nil {
		return err
	}
	if filepath.Clean(s.path) == filepath.Clean(dstPath) {
		return fmt.Errorf("cannot overwrite active database")
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return fmt.Errorf("create backup dir: %w", err)
	}
	_ = os.Remove(dstPath)
	escaped := strings.ReplaceAll(filepath.ToSlash(dstPath), "'", "''")
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", escaped)); err != nil {
		return fmt.Errorf("sqlite online backup (VACUUM INTO): %w", err)
	}
	return nil
}

// VerifyBackup copies backupPath into an isolated restoreDir, opens it read-only,
// runs PRAGMA integrity_check, and counts rows across core tables.
func VerifyBackup(ctx context.Context, backupPath, restoreDir string) (*BackupVerifyResult, error) {
	if err := os.MkdirAll(restoreDir, 0o755); err != nil {
		return nil, fmt.Errorf("create restore dir: %w", err)
	}
	restored := filepath.Join(restoreDir, fmt.Sprintf("restored-%d.db", time.Now().UTC().UnixNano()))
	if err := copyFile(backupPath, restored); err != nil {
		return nil, fmt.Errorf("copy backup to restore dir: %w", err)
	}

	dsn := fmt.Sprintf("file:%s?mode=ro", filepath.ToSlash(restored))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open restored db: %w", err)
	}
	defer db.Close()

	var msg string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&msg); err != nil {
		return nil, fmt.Errorf("integrity_check query: %w", err)
	}

	counts := map[string]int{}
	for _, tbl := range []string{"samples", "health", "queues", "minute_rollups", "incidents", "ai_usage"} {
		var c int
		if err := db.QueryRowContext(ctx, "SELECT COUNT(1) FROM "+tbl).Scan(&c); err == nil {
			counts[tbl] = c
		}
	}

	return &BackupVerifyResult{
		BackupPath:     backupPath,
		RestorePath:    restored,
		IntegrityOK:    strings.EqualFold(strings.TrimSpace(msg), "ok"),
		IntegrityMsg:   msg,
		TableRowCounts: counts,
	}, nil
}

func (s *Store) TableCounts(ctx context.Context) map[string]int {
	counts := map[string]int{}
	for _, tbl := range []string{"samples", "health", "queues", "minute_rollups", "hour_rollups", "health_minute", "queue_minute", "incidents", "ai_usage"} {
		var c int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(1) FROM "+tbl).Scan(&c); err == nil {
			counts[tbl] = c
		}
	}
	return counts
}

// UpsertMinuteRollups inserts or updates minute rollups in a single 5-minute batch transaction.
func (s *Store) UpsertMinuteRollups(ctx context.Context, rows []MinuteRollupRow) error {
	if len(rows) == 0 {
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
	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO minute_rollups(
	source_name, source_kind, ifname, minute_utc_s, valid_s, coverage_pct,
	down_bytes, up_bytes, down_kbps, up_kbps, is_estimated, eligible_for_peak, is_synthetic
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(source_name, source_kind, ifname, minute_utc_s, is_synthetic) DO UPDATE SET
	valid_s           = excluded.valid_s,
	coverage_pct      = excluded.coverage_pct,
	down_bytes        = excluded.down_bytes,
	up_bytes          = excluded.up_bytes,
	down_kbps         = excluded.down_kbps,
	up_kbps           = excluded.up_kbps,
	is_estimated      = excluded.is_estimated,
	eligible_for_peak = excluded.eligible_for_peak
WHERE excluded.valid_s >= minute_rollups.valid_s
`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.ExecContext(ctx,
			r.SourceName, r.SourceKind, r.Ifname, r.MinuteUTCS, r.ValidS, r.CoveragePct,
			r.DownBytes, r.UpBytes, r.DownKbps, r.UpKbps, boolInt(r.IsEstimated), boolInt(r.EligibleForPeak), boolInt(r.IsSynthetic),
		); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// UpsertHourRollups persists hourly summaries (retained 30 days on R4S).
func (s *Store) UpsertHourRollups(ctx context.Context, rows []HourRollupRow) error {
	if len(rows) == 0 {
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
	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO hour_rollups(
	source_name, source_kind, ifname, hour_utc_s, valid_s, coverage_pct,
	down_bytes, up_bytes, down_kbps, up_kbps, up_peak_kbps, down_peak_kbps, is_synthetic
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(source_name, source_kind, ifname, hour_utc_s, is_synthetic) DO UPDATE SET
	valid_s        = excluded.valid_s,
	coverage_pct   = excluded.coverage_pct,
	down_bytes     = excluded.down_bytes,
	up_bytes       = excluded.up_bytes,
	down_kbps      = excluded.down_kbps,
	up_kbps        = excluded.up_kbps,
	up_peak_kbps   = excluded.up_peak_kbps,
	down_peak_kbps = excluded.down_peak_kbps
`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.ExecContext(ctx,
			r.SourceName, r.SourceKind, r.Ifname, r.HourUTCS, r.ValidS, r.CoveragePct,
			r.DownBytes, r.UpBytes, r.DownKbps, r.UpKbps, r.UpPeakKbps, r.DownPeakKbps, boolInt(r.IsSynthetic),
		); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpsertHealthMinute(ctx context.Context, rows []HealthMinuteRow) error {
	if len(rows) == 0 {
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
	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO health_minute(
	source_name, minute_utc_s, sample_count, cpu_mean_pct, cpu_max_pct, mem_min_kib, temp_max_millic, ct_max, is_synthetic
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(source_name, minute_utc_s, is_synthetic) DO UPDATE SET
	sample_count    = excluded.sample_count,
	cpu_mean_pct    = excluded.cpu_mean_pct,
	cpu_max_pct     = excluded.cpu_max_pct,
	mem_min_kib     = excluded.mem_min_kib,
	temp_max_millic = excluded.temp_max_millic,
	ct_max          = excluded.ct_max
`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.ExecContext(ctx, r.SourceName, r.MinuteUTCS, r.SampleCount, r.CPUMeanPct, r.CPUMaxPct, r.MemMinKiB, r.TempMaxMilliC, r.CTMax, boolInt(r.IsSynthetic)); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpsertQueueMinute(ctx context.Context, rows []QueueMinuteRow) error {
	if len(rows) == 0 {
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
	stmt, err := tx.PrepareContext(ctx, `
INSERT INTO queue_minute(
	source_name, ifname, minute_utc_s, sample_count, drops_delta, overlimits_delta, sent_bytes_delta, max_backlog_pkts, handle, is_synthetic
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(source_name, ifname, minute_utc_s, is_synthetic) DO UPDATE SET
	sample_count     = excluded.sample_count,
	drops_delta      = excluded.drops_delta,
	overlimits_delta = excluded.overlimits_delta,
	sent_bytes_delta = excluded.sent_bytes_delta,
	max_backlog_pkts = excluded.max_backlog_pkts,
	handle           = excluded.handle
`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.ExecContext(ctx, r.SourceName, r.Ifname, r.MinuteUTCS, r.SampleCount, r.DropsDelta, r.OverlimitsDelta, r.SentBytesDelta, r.MaxBacklogPkts, r.Handle, boolInt(r.IsSynthetic)); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// QueryMinuteRollupsRange queries persisted minute rollups for history view (e.g. last 24h / 7d).
func (s *Store) QueryMinuteRollupsRange(ctx context.Context, sourceName, ifname string, startUTCS, endUTCS int64, limit int) ([]MinuteRollupRow, error) {
	if limit <= 0 || limit > 15000 {
		limit = 2000
	}
	q := `
SELECT source_name, source_kind, ifname, minute_utc_s, valid_s, coverage_pct,
	down_bytes, up_bytes, down_kbps, up_kbps, is_estimated, eligible_for_peak, is_synthetic
FROM minute_rollups
WHERE is_synthetic = 0 AND source_kind = 'v2_cumulative'`
	var args []any
	if sourceName != "" {
		q += ` AND source_name = ?`
		args = append(args, sourceName)
	}
	if ifname != "" {
		q += ` AND ifname = ?`
		args = append(args, ifname)
	}
	if startUTCS > 0 {
		q += ` AND minute_utc_s >= ?`
		args = append(args, startUTCS)
	}
	if endUTCS > 0 {
		q += ` AND minute_utc_s <= ?`
		args = append(args, endUTCS)
	}
	q += ` ORDER BY minute_utc_s DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MinuteRollupRow
	for rows.Next() {
		var r MinuteRollupRow
		var db, ub, dk, uk sql.NullFloat64
		var est, elig, syn int
		if err := rows.Scan(&r.SourceName, &r.SourceKind, &r.Ifname, &r.MinuteUTCS, &r.ValidS, &r.CoveragePct,
			&db, &ub, &dk, &uk, &est, &elig, &syn); err != nil {
			return nil, err
		}
		r.DownBytes = nullFloatPtr(db)
		r.UpBytes = nullFloatPtr(ub)
		r.DownKbps = nullFloatPtr(dk)
		r.UpKbps = nullFloatPtr(uk)
		r.IsEstimated = est == 1
		r.EligibleForPeak = elig == 1
		r.IsSynthetic = syn == 1
		out = append(out, r)
	}
	// Reverse to ascending chronological order.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}

// QueryHourRollupsRange queries persisted hourly rollups (30d retention).
func (s *Store) QueryHourRollupsRange(ctx context.Context, sourceName, ifname string, startUTCS, endUTCS int64, limit int) ([]HourRollupRow, error) {
	if limit <= 0 || limit > 5000 {
		limit = 720
	}
	q := `
SELECT source_name, source_kind, ifname, hour_utc_s, valid_s, coverage_pct,
	down_bytes, up_bytes, down_kbps, up_kbps, up_peak_kbps, down_peak_kbps, is_synthetic
FROM hour_rollups
WHERE is_synthetic = 0`
	var args []any
	if sourceName != "" {
		q += ` AND source_name = ?`
		args = append(args, sourceName)
	}
	if ifname != "" {
		q += ` AND ifname = ?`
		args = append(args, ifname)
	}
	if startUTCS > 0 {
		q += ` AND hour_utc_s >= ?`
		args = append(args, startUTCS)
	}
	if endUTCS > 0 {
		q += ` AND hour_utc_s <= ?`
		args = append(args, endUTCS)
	}
	q += ` ORDER BY hour_utc_s DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HourRollupRow
	for rows.Next() {
		var r HourRollupRow
		var db, ub, dk, uk, upk, dpk sql.NullFloat64
		var syn int
		if err := rows.Scan(&r.SourceName, &r.SourceKind, &r.Ifname, &r.HourUTCS, &r.ValidS, &r.CoveragePct,
			&db, &ub, &dk, &uk, &upk, &dpk, &syn); err != nil {
			return nil, err
		}
		r.DownBytes = nullFloatPtr(db)
		r.UpBytes = nullFloatPtr(ub)
		r.DownKbps = nullFloatPtr(dk)
		r.UpKbps = nullFloatPtr(uk)
		r.UpPeakKbps = nullFloatPtr(upk)
		r.DownPeakKbps = nullFloatPtr(dpk)
		r.IsSynthetic = syn == 1
		out = append(out, r)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}

// MaxPersistedTimestamp returns the newest persisted UTC unix timestamp across rollups/usage
// so NTP clock guard can detect clock rollback on boot.
func (s *Store) MaxPersistedTimestamp(ctx context.Context) int64 {
	var m1, m2, m3 sql.NullInt64
	_ = s.db.QueryRowContext(ctx, `SELECT MAX(minute_utc_s) FROM minute_rollups WHERE is_synthetic = 0`).Scan(&m1)
	_ = s.db.QueryRowContext(ctx, `SELECT MAX(created_at_utc) FROM ai_usage`).Scan(&m2)
	_ = s.db.QueryRowContext(ctx, `SELECT MAX(unix_s) FROM samples WHERE is_synthetic = 0`).Scan(&m3)
	best := int64(0)
	for _, n := range []sql.NullInt64{m1, m2, m3} {
		if n.Valid && n.Int64 > best {
			best = n.Int64
		}
	}
	return best
}

// PruneExpired enforces R4S retention (7d minute, 30d hour, 90d incidents) and truncates WAL
// without performing heavy full-DB VACUUM on SD card.
func (s *Store) PruneExpired(ctx context.Context, nowUTC int64, minuteDays, hourDays, incidentDays int) (PruneReport, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	var rep PruneReport
	h := s.DiskHealth()
	if s.path != ":memory:" && (!h.Mounted || !h.ReadWrite || (h.Status != "ok" && h.Status != "warn" && h.Status != "budget_exceeded")) {
		return rep, ErrStorageStopped
	}
	if minuteDays <= 0 {
		minuteDays = 7
	}
	if hourDays <= 0 {
		hourDays = 30
	}
	if incidentDays <= 0 {
		incidentDays = 90
	}
	minCut := nowUTC - int64(minuteDays*86400)
	hourCut := nowUTC - int64(hourDays*86400)
	incCut := nowUTC - int64(incidentDays*86400)

	if r, err := s.db.ExecContext(ctx, `DELETE FROM minute_rollups WHERE is_synthetic = 0 AND minute_utc_s < ?`, minCut); err == nil {
		rep.MinutesDeleted, _ = r.RowsAffected()
	}
	if r, err := s.db.ExecContext(ctx, `DELETE FROM health_minute WHERE is_synthetic = 0 AND minute_utc_s < ?`, minCut); err == nil {
		rep.HealthDeleted, _ = r.RowsAffected()
	}
	if r, err := s.db.ExecContext(ctx, `DELETE FROM queue_minute WHERE is_synthetic = 0 AND minute_utc_s < ?`, minCut); err == nil {
		rep.QueuesDeleted, _ = r.RowsAffected()
	}
	if r, err := s.db.ExecContext(ctx, `DELETE FROM hour_rollups WHERE is_synthetic = 0 AND hour_utc_s < ?`, hourCut); err == nil {
		rep.HoursDeleted, _ = r.RowsAffected()
	}
	if r, err := s.db.ExecContext(ctx, `DELETE FROM incidents WHERE is_synthetic = 0 AND end_utc_s < ?`, incCut); err == nil {
		rep.IncidentsDeleted, _ = r.RowsAffected()
	}
	if r, err := s.db.ExecContext(ctx, `DELETE FROM ai_cache WHERE expires_at_utc < ?`, nowUTC); err == nil {
		rep.CacheDeleted, _ = r.RowsAffected()
	}
	_, _ = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE);`)
	return rep, nil
}

func (s *Store) FileSizeBytes() int64 {
	if s.path == ":memory:" {
		return 0
	}
	var total int64
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if st, err := os.Stat(s.path + suffix); err == nil {
			total += st.Size()
		}
	}
	return total
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nullIntPtr(n sql.NullInt64) *int64 {
	if !n.Valid {
		return nil
	}
	v := n.Int64
	return &v
}

func nullFloatPtr(n sql.NullFloat64) *float64 {
	if !n.Valid {
		return nil
	}
	v := n.Float64
	return &v
}
