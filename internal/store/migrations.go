package store

import (
	"database/sql"
	"fmt"
	"time"
)

type migration struct {
	version int
	name    string
	sql     string
}

var migrations = []migration{
	{
		version: 1,
		name:    "p1_core_tables",
		sql: `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version INTEGER PRIMARY KEY,
	name TEXT NOT NULL,
	applied_at INTEGER NOT NULL
);

-- Interface cumulative counter samples (v2) and legacy rate-only samples (v1).
-- source_kind: 'v2_cumulative' (primary) or 'v1_rate' (legacy WAN-only rate; never mixed with v2).
CREATE TABLE IF NOT EXISTS samples (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	source_name TEXT NOT NULL,
	source_kind TEXT NOT NULL,
	boot_id TEXT NOT NULL,
	ifname TEXT NOT NULL,
	unix_s INTEGER NOT NULL,
	uptime_s REAL NOT NULL,
	rx_bytes INTEGER,
	tx_bytes INTEGER,
	down_bytes_delta INTEGER,
	up_bytes_delta INTEGER,
	delta_uptime_s REAL,
	down_kbps REAL,
	up_kbps REAL,
	valid INTEGER NOT NULL DEFAULT 0,
	invalid_reason TEXT NOT NULL DEFAULT '',
	is_synthetic INTEGER NOT NULL DEFAULT 0,
	imported_at INTEGER NOT NULL,
	UNIQUE(source_name, source_kind, boot_id, ifname, unix_s, uptime_s)
);
CREATE INDEX IF NOT EXISTS idx_samples_lookup ON samples(source_name, source_kind, ifname, unix_s, uptime_s);
CREATE INDEX IF NOT EXISTS idx_samples_synth ON samples(is_synthetic, source_kind, ifname, unix_s);

-- Router health metrics (CPU busy %, available memory KiB, CPU temp millic).
CREATE TABLE IF NOT EXISTS health (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	source_name TEXT NOT NULL,
	boot_id TEXT NOT NULL,
	unix_s INTEGER NOT NULL,
	uptime_s REAL NOT NULL,
	cpu_busy_pct REAL,
	mem_available_kib INTEGER,
	cpu_millic INTEGER,
	is_synthetic INTEGER NOT NULL DEFAULT 0,
	imported_at INTEGER NOT NULL,
	UNIQUE(source_name, boot_id, unix_s, uptime_s)
);
CREATE INDEX IF NOT EXISTS idx_health_lookup ON health(source_name, unix_s);

-- CAKE qdisc & conntrack samples on an independent cadence (e.g. 30s).
CREATE TABLE IF NOT EXISTS queues (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	source_name TEXT NOT NULL,
	boot_id TEXT NOT NULL,
	unix_s INTEGER NOT NULL,
	uptime_s REAL NOT NULL,
	ct_count INTEGER,
	ifname TEXT NOT NULL,
	handle TEXT NOT NULL,
	sent_bytes INTEGER NOT NULL,
	dropped INTEGER NOT NULL,
	overlimits INTEGER NOT NULL,
	backlog_pkts INTEGER NOT NULL,
	sent_bytes_delta INTEGER,
	dropped_delta INTEGER,
	overlimits_delta INTEGER,
	valid INTEGER NOT NULL DEFAULT 0,
	invalid_reason TEXT NOT NULL DEFAULT '',
	is_synthetic INTEGER NOT NULL DEFAULT 0,
	imported_at INTEGER NOT NULL,
	UNIQUE(source_name, boot_id, ifname, unix_s, uptime_s)
);
CREATE INDEX IF NOT EXISTS idx_queues_lookup ON queues(source_name, ifname, unix_s);

-- Calendar-minute rollups with overlap allocation and coverage gating (<90% excluded from peak ranking).
CREATE TABLE IF NOT EXISTS minute_rollups (
	source_name TEXT NOT NULL,
	source_kind TEXT NOT NULL,
	ifname TEXT NOT NULL,
	minute_utc_s INTEGER NOT NULL,
	valid_s REAL NOT NULL,
	coverage_pct REAL NOT NULL,
	down_bytes REAL,
	up_bytes REAL,
	down_kbps REAL,
	up_kbps REAL,
	is_estimated INTEGER NOT NULL DEFAULT 0,
	eligible_for_peak INTEGER NOT NULL DEFAULT 0,
	is_synthetic INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY(source_name, source_kind, ifname, minute_utc_s, is_synthetic)
);
CREATE INDEX IF NOT EXISTS idx_rollups_ifname ON minute_rollups(source_name, source_kind, ifname, minute_utc_s);

-- Incidents (H01 data gaps in live mode, T06 synthetic upload fixture, future P2/P3 rules).
CREATE TABLE IF NOT EXISTS incidents (
	id TEXT PRIMARY KEY,
	rule_id TEXT NOT NULL,
	rule_version TEXT NOT NULL,
	title TEXT NOT NULL,
	severity TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'open',
	is_synthetic INTEGER NOT NULL DEFAULT 0,
	start_utc_s INTEGER NOT NULL,
	end_utc_s INTEGER NOT NULL,
	subject_alias TEXT NOT NULL,
	coverage_pct REAL,
	confidence TEXT NOT NULL,
	summary_local TEXT NOT NULL,
	evidence_json TEXT NOT NULL,
	alternatives_json TEXT NOT NULL,
	next_check_local TEXT NOT NULL,
	limitations_local TEXT NOT NULL,
	dedup_key TEXT NOT NULL UNIQUE,
	notification_count INTEGER NOT NULL DEFAULT 1,
	user_label TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_synth ON incidents(is_synthetic, created_at);

-- Persistent AI quota & cost ledger (Hong Kong calendar day/month).
CREATE TABLE IF NOT EXISTS ai_usage (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	request_id TEXT NOT NULL UNIQUE,
	created_at_utc INTEGER NOT NULL,
	hk_date TEXT NOT NULL,
	hk_month TEXT NOT NULL,
	endpoint TEXT NOT NULL,
	provider TEXT NOT NULL,
	model TEXT NOT NULL,
	is_synthetic INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL, -- 'reserved', 'settled', 'unreconciled', 'failed', 'blocked'
	reserved_cost REAL NOT NULL,
	settled_cost REAL,
	currency TEXT NOT NULL,
	prompt_tokens INTEGER NOT NULL DEFAULT 0,
	cached_tokens INTEGER NOT NULL DEFAULT 0,
	completion_tokens INTEGER NOT NULL DEFAULT 0,
	reasoning_tokens INTEGER NOT NULL DEFAULT 0,
	total_tokens INTEGER NOT NULL DEFAULT 0,
	error_category TEXT NOT NULL DEFAULT '',
	evidence_ids_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_ai_usage_date ON ai_usage(hk_date, status);
CREATE INDEX IF NOT EXISTS idx_ai_usage_month ON ai_usage(hk_month, status);

-- Local 10-minute response cache separated by synthetic vs live.
CREATE TABLE IF NOT EXISTS ai_cache (
	cache_key TEXT PRIMARY KEY,
	endpoint TEXT NOT NULL,
	model TEXT NOT NULL,
	is_synthetic INTEGER NOT NULL,
	response_json TEXT NOT NULL,
	created_at_utc INTEGER NOT NULL,
	expires_at_utc INTEGER NOT NULL
);
`,
	},
	{
		version: 2,
		name:    "r4s_standalone_rollups",
		sql: `
-- Hourly rollups retained 30 days on R4S SD card.
CREATE TABLE IF NOT EXISTS hour_rollups (
	source_name TEXT NOT NULL,
	source_kind TEXT NOT NULL,
	ifname TEXT NOT NULL,
	hour_utc_s INTEGER NOT NULL,
	valid_s REAL NOT NULL,
	coverage_pct REAL NOT NULL,
	down_bytes REAL,
	up_bytes REAL,
	down_kbps REAL,
	up_kbps REAL,
	up_peak_kbps REAL,
	down_peak_kbps REAL,
	is_synthetic INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY(source_name, source_kind, ifname, hour_utc_s, is_synthetic)
);
CREATE INDEX IF NOT EXISTS idx_hour_rollups_ifname ON hour_rollups(source_name, ifname, hour_utc_s);

-- Compact minute-level router health summary (mean & peak) committed every 5 min.
CREATE TABLE IF NOT EXISTS health_minute (
	source_name TEXT NOT NULL,
	minute_utc_s INTEGER NOT NULL,
	sample_count INTEGER NOT NULL,
	cpu_mean_pct REAL,
	cpu_max_pct REAL,
	mem_min_kib INTEGER,
	temp_max_millic INTEGER,
	ct_max INTEGER,
	is_synthetic INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY(source_name, minute_utc_s, is_synthetic)
);

-- Compact minute-level CAKE queue summary committed every 5 min.
CREATE TABLE IF NOT EXISTS queue_minute (
	source_name TEXT NOT NULL,
	ifname TEXT NOT NULL,
	minute_utc_s INTEGER NOT NULL,
	sample_count INTEGER NOT NULL,
	drops_delta INTEGER NOT NULL DEFAULT 0,
	overlimits_delta INTEGER NOT NULL DEFAULT 0,
	sent_bytes_delta INTEGER NOT NULL DEFAULT 0,
	max_backlog_pkts INTEGER NOT NULL DEFAULT 0,
	handle TEXT NOT NULL DEFAULT '',
	is_synthetic INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY(source_name, ifname, minute_utc_s, is_synthetic)
);
`,
	}, {version: 3, name: "observations", sql: `
CREATE TABLE IF NOT EXISTS device_intervals (
    stamp INTEGER NOT NULL, tag TEXT NOT NULL, zone TEXT NOT NULL, sec INTEGER NOT NULL, up INTEGER NOT NULL, down INTEGER NOT NULL, links INTEGER NOT NULL, PRIMARY KEY(stamp, tag, zone));
CREATE INDEX IF NOT EXISTS device_tag ON device_intervals(tag,zone,stamp);
CREATE TABLE IF NOT EXISTS path_results(stamp INTEGER NOT NULL, path TEXT NOT NULL,ms INTEGER NOT NULL,PRIMARY KEY(stamp,path));
CREATE TABLE IF NOT EXISTS device_names(tag TEXT PRIMARY KEY, label TEXT NOT NULL);
` + rebuildSQL + " WHERE source_name='r4s-live' " + groupSQL},
	{version: 4, name: "operations", sql: `
 CREATE TABLE IF NOT EXISTS audit(stamp INTEGER PRIMARY KEY,boot TEXT,run INTEGER,rss REAL,bytes INTEGER,free INTEGER,sectors INTEGER,core INTEGER,ap INTEGER,observer INTEGER,services INTEGER);
 ALTER TABLE path_results ADD COLUMN first_ms INTEGER NOT NULL DEFAULT -1;
 ALTER TABLE path_results ADD COLUMN result TEXT NOT NULL DEFAULT 'legacy';
 CREATE TABLE IF NOT EXISTS routines(tag TEXT, activity TEXT, until_s INTEGER, since_s INTEGER, PRIMARY KEY(tag,since_s));
 CREATE TABLE IF NOT EXISTS notification_queue(id TEXT PRIMARY KEY, due INTEGER, rule TEXT, severity TEXT, tries INTEGER DEFAULT 0);
 `},
	{version: 5, name: "gateway audit", sql: `
 ALTER TABLE audit ADD COLUMN dns INTEGER DEFAULT -1;
 ALTER TABLE audit ADD COLUMN fake INTEGER DEFAULT -1;
 ALTER TABLE audit ADD COLUMN ping REAL DEFAULT -1;
 ALTER TABLE audit ADD COLUMN heat INTEGER DEFAULT -1;
 ALTER TABLE audit ADD COLUMN oom INTEGER DEFAULT -1;
 `},
	{version: 6, name: "device_profiles_and_guards", sql: `
CREATE TABLE IF NOT EXISTS device_targets (
	tag TEXT NOT NULL,
	dst_key TEXT NOT NULL,
	dst_ip TEXT NOT NULL DEFAULT '',
	dst_port INTEGER NOT NULL DEFAULT 0,
	proto TEXT NOT NULL DEFAULT 'TCP',
	host TEXT NOT NULL DEFAULT '',
	service TEXT NOT NULL DEFAULT '',
	first_seen INTEGER NOT NULL,
	last_seen INTEGER NOT NULL,
	hit_count INTEGER NOT NULL DEFAULT 1,
	tx_bytes INTEGER NOT NULL DEFAULT 0,
	rx_bytes INTEGER NOT NULL DEFAULT 0,
	hours_mask INTEGER NOT NULL DEFAULT 0,
	periodic_buckets INTEGER NOT NULL DEFAULT 1,
	last_bucket INTEGER NOT NULL DEFAULT 0,
	threat_hits TEXT NOT NULL DEFAULT '',
	PRIMARY KEY(tag, dst_key, dst_port, proto)
);
CREATE INDEX IF NOT EXISTS idx_device_targets_tag ON device_targets(tag, last_seen);
CREATE INDEX IF NOT EXISTS idx_device_targets_first ON device_targets(tag, first_seen);

CREATE TABLE IF NOT EXISTS device_meta (
	tag TEXT PRIMARY KEY,
	zone TEXT NOT NULL DEFAULT '',
	first_seen INTEGER NOT NULL,
	last_seen INTEGER NOT NULL,
	online_sec INTEGER NOT NULL DEFAULT 0,
	total_up INTEGER NOT NULL DEFAULT 0,
	total_down INTEGER NOT NULL DEFAULT 0,
	active_days INTEGER NOT NULL DEFAULT 1,
	last_day TEXT NOT NULL DEFAULT '',
	hour_hist_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS device_guards (
	tag TEXT PRIMARY KEY,
	ip TEXT NOT NULL,
	zone TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '',
	incident_id TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	until_s INTEGER NOT NULL
);
`},
}

const rebuildSQL = `INSERT OR REPLACE INTO hour_rollups
SELECT source_name,source_kind,ifname,(minute_utc_s/3600)*3600,sum(valid_s),min(100.0,round(sum(valid_s)/36,2)),
sum(down_bytes),sum(up_bytes),sum(down_bytes)*0.008/nullif(sum(valid_s),0),sum(up_bytes)*0.008/nullif(sum(valid_s),0),
max(CASE WHEN eligible_for_peak THEN up_kbps END),max(CASE WHEN eligible_for_peak THEN down_kbps END),is_synthetic
FROM minute_rollups `
const groupSQL = ` GROUP BY source_name,source_kind,ifname,(minute_utc_s/3600),is_synthetic;`

func runMigrations(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL);`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	for _, m := range migrations {
		var exists int
		err := db.QueryRow(`SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, m.version).Scan(&exists)
		if err != nil {
			return fmt.Errorf("check migration %d: %w", m.version, err)
		}
		if exists > 0 {
			continue
		}
		tx, err := db.Begin()
		if err != nil {
			return fmt.Errorf("begin migration %d: %w", m.version, err)
		}
		if _, err := tx.Exec(m.sql); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("exec migration %d (%s): %w", m.version, m.name, err)
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO schema_migrations(version, name, applied_at) VALUES(?, ?, ?)`, m.version, m.name, time.Now().UTC().Unix()); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %d: %w", m.version, err)
		}
	}
	return nil
}
