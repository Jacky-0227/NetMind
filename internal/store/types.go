package store

// SampleRow represents a single row in the samples table.
type SampleRow struct {
	ID             int64    `json:"id,omitempty"`
	SourceName     string   `json:"source_name"`
	SourceKind     string   `json:"source_kind"` // "v2_cumulative" or "v1_rate"
	BootID         string   `json:"boot_id"`
	Ifname         string   `json:"ifname"`
	UnixS          int64    `json:"unix_s"`
	UptimeS        float64  `json:"uptime_s"`
	RxBytes        *int64   `json:"rx_bytes,omitempty"`
	TxBytes        *int64   `json:"tx_bytes,omitempty"`
	DownBytesDelta *int64   `json:"down_bytes_delta,omitempty"`
	UpBytesDelta   *int64   `json:"up_bytes_delta,omitempty"`
	DeltaUptimeS   *float64 `json:"delta_uptime_s,omitempty"`
	DownKbps       *float64 `json:"down_kbps,omitempty"`
	UpKbps         *float64 `json:"up_kbps,omitempty"`
	Valid          bool     `json:"valid"`
	InvalidReason  string   `json:"invalid_reason,omitempty"`
	IsSynthetic    bool     `json:"is_synthetic"`
	ImportedAt     int64    `json:"imported_at,omitempty"`
}

type HealthRow struct {
	ID              int64    `json:"id,omitempty"`
	SourceName      string   `json:"source_name"`
	BootID          string   `json:"boot_id"`
	UnixS           int64    `json:"unix_s"`
	UptimeS         float64  `json:"uptime_s"`
	CPUBusyPct      *float64 `json:"cpu_busy_pct"`
	MemAvailableKiB *int64   `json:"mem_available_kib"`
	MemTotalKiB     *int64   `json:"mem_total_kib,omitempty"`
	CPUMilliC       *int64   `json:"cpu_millic"`
	IsSynthetic     bool     `json:"is_synthetic"`
	ImportedAt      int64    `json:"imported_at,omitempty"`
}

type QueueRow struct {
	ID              int64   `json:"id,omitempty"`
	SourceName      string  `json:"source_name"`
	BootID          string  `json:"boot_id"`
	UnixS           int64   `json:"unix_s"`
	UptimeS         float64 `json:"uptime_s"`
	CTCount         *int64  `json:"ct_count"`
	Ifname          string  `json:"ifname"`
	Handle          string  `json:"handle"`
	SentBytes       int64   `json:"sent_bytes"`
	Dropped         int64   `json:"dropped"`
	Overlimits      int64   `json:"overlimits"`
	BacklogPkts     int64   `json:"backlog_pkts"`
	SentBytesDelta  *int64  `json:"sent_bytes_delta,omitempty"`
	DroppedDelta    *int64  `json:"dropped_delta,omitempty"`
	OverlimitsDelta *int64  `json:"overlimits_delta,omitempty"`
	Valid           bool    `json:"valid"`
	InvalidReason   string  `json:"invalid_reason,omitempty"`
	IsSynthetic     bool    `json:"is_synthetic"`
	ImportedAt      int64   `json:"imported_at,omitempty"`
}

type MinuteRollupRow struct {
	SourceName      string   `json:"source_name"`
	SourceKind      string   `json:"source_kind"`
	Ifname          string   `json:"ifname"`
	MinuteUTCS      int64    `json:"minute_utc_s"`
	ValidS          float64  `json:"valid_s"`
	CoveragePct     float64  `json:"coverage_pct"`
	DownBytes       *float64 `json:"down_bytes"`
	UpBytes         *float64 `json:"up_bytes"`
	DownKbps        *float64 `json:"down_kbps"`
	UpKbps          *float64 `json:"up_kbps"`
	IsEstimated     bool     `json:"is_estimated"`
	EligibleForPeak bool     `json:"eligible_for_peak"`
	IsSynthetic     bool     `json:"is_synthetic"`
}

type HourRollupRow struct {
	SourceName   string   `json:"source_name"`
	SourceKind   string   `json:"source_kind"`
	Ifname       string   `json:"ifname"`
	HourUTCS     int64    `json:"hour_utc_s"`
	ValidS       float64  `json:"valid_s"`
	CoveragePct  float64  `json:"coverage_pct"`
	DownBytes    *float64 `json:"down_bytes"`
	UpBytes      *float64 `json:"up_bytes"`
	DownKbps     *float64 `json:"down_kbps"`
	UpKbps       *float64 `json:"up_kbps"`
	UpPeakKbps   *float64 `json:"up_peak_kbps"`
	DownPeakKbps *float64 `json:"down_peak_kbps"`
	IsSynthetic  bool     `json:"is_synthetic"`
}

type HealthMinuteRow struct {
	SourceName    string   `json:"source_name"`
	MinuteUTCS    int64    `json:"minute_utc_s"`
	SampleCount   int      `json:"sample_count"`
	CPUMeanPct    *float64 `json:"cpu_mean_pct"`
	CPUMaxPct     *float64 `json:"cpu_max_pct"`
	MemMinKiB     *int64   `json:"mem_min_kib"`
	TempMaxMilliC *int64   `json:"temp_max_millic"`
	CTMax         *int64   `json:"ct_max"`
	IsSynthetic   bool     `json:"is_synthetic"`
}

type QueueMinuteRow struct {
	SourceName      string `json:"source_name"`
	Ifname          string `json:"ifname"`
	MinuteUTCS      int64  `json:"minute_utc_s"`
	SampleCount     int    `json:"sample_count"`
	DropsDelta      int64  `json:"drops_delta"`
	OverlimitsDelta int64  `json:"overlimits_delta"`
	SentBytesDelta  int64  `json:"sent_bytes_delta"`
	MaxBacklogPkts  int64  `json:"max_backlog_pkts"`
	Handle          string `json:"handle"`
	IsSynthetic     bool   `json:"is_synthetic"`
}

type PruneReport struct {
	MinutesDeleted   int64 `json:"minutes_deleted"`
	HoursDeleted     int64 `json:"hours_deleted"`
	HealthDeleted    int64 `json:"health_deleted"`
	QueuesDeleted    int64 `json:"queues_deleted"`
	IncidentsDeleted int64 `json:"incidents_deleted"`
	CacheDeleted     int64 `json:"cache_deleted"`
}

type IncidentRow struct {
	DeviceLabel       string   `json:"device_label,omitempty"`
	ID                string   `json:"id"`
	RuleID            string   `json:"rule_id"`
	RuleVersion       string   `json:"rule_version"`
	Title             string   `json:"title"`
	Severity          string   `json:"severity"`
	Status            string   `json:"status"`
	IsSynthetic       bool     `json:"is_synthetic"`
	StartUTCS         int64    `json:"start_utc_s"`
	EndUTCS           int64    `json:"end_utc_s"`
	SubjectAlias      string   `json:"subject_alias"`
	CoveragePct       *float64 `json:"coverage_pct,omitempty"`
	Confidence        string   `json:"confidence"`
	SummaryLocal      string   `json:"summary_local"`
	EvidenceJSON      string   `json:"evidence_json"`
	AlternativesJSON  string   `json:"alternatives_json"`
	NextCheckLocal    string   `json:"next_check_local"`
	LimitationsLocal  string   `json:"limitations_local"`
	DedupKey          string   `json:"dedup_key"`
	NotificationCount int      `json:"notification_count"`
	UserLabel         string   `json:"user_label"`
	CreatedAt         int64    `json:"created_at"`
	UpdatedAt         int64    `json:"updated_at"`
}

type AIUsageRow struct {
	ID               int64    `json:"id"`
	RequestID        string   `json:"request_id"`
	CreatedAtUTC     int64    `json:"created_at_utc"`
	HKDate           string   `json:"hk_date"`
	HKMonth          string   `json:"hk_month"`
	Endpoint         string   `json:"endpoint"`
	Provider         string   `json:"provider"`
	Model            string   `json:"model"`
	IsSynthetic      bool     `json:"is_synthetic"`
	Status           string   `json:"status"`
	ReservedCost     float64  `json:"reserved_cost"`
	SettledCost      *float64 `json:"settled_cost,omitempty"`
	Currency         string   `json:"currency"`
	PromptTokens     int      `json:"prompt_tokens"`
	CachedTokens     int      `json:"cached_tokens"`
	CompletionTokens int      `json:"completion_tokens"`
	ReasoningTokens  int      `json:"reasoning_tokens"`
	TotalTokens      int      `json:"total_tokens"`
	ErrorCategory    string   `json:"error_category"`
	EvidenceIDsJSON  string   `json:"evidence_ids_json"`
}

type DatasetInfo struct {
	SourceName  string `json:"source_name"`
	SourceKind  string `json:"source_kind"`
	IsSynthetic bool   `json:"is_synthetic"`
	RowCount    int    `json:"row_count"`
	StartUTCS   int64  `json:"start_utc_s"`
	EndUTCS     int64  `json:"end_utc_s"`
}

type BackupVerifyResult struct {
	BackupPath     string         `json:"backup_path"`
	RestorePath    string         `json:"restore_path"`
	IntegrityOK    bool           `json:"integrity_ok"`
	IntegrityMsg   string         `json:"integrity_msg"`
	TableRowCounts map[string]int `json:"table_row_counts"`
}
