package config

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
)

// Config holds runtime configuration for netmindd (standalone R4S daemon & dev CLI).
// Secret API keys are NEVER stored in UCI config or serialized into logs/JSON responses.
type Config struct {
	// Transport: on R4S production, netmindd listens ONLY on SocketPath (no TCP port).
	// ListenAddr is optional for local dev/preview (strictly loopback 127.0.0.1 only).
	SocketPath string
	ListenAddr string
	DBPath     string
	BackupDir  string
	Timezone   string
	Location   *time.Location

	Collector CollectorConfig
	AI        AIConfig
	Storage   StorageConfig
}

type CollectorConfig struct {
	Enabled         bool
	Ifaces          []string // default: eth0, eth1.20, eth1.50, eth1.60, br-lan
	QueueIfaces     []string // default: eth0, eth1
	SampleIntervalS int      // default 10s
	HealthIntervalS int      // default 30s
	QueueIntervalS  int      // default 30s (30-60s)
	RingMinutes     int      // default 60 min bounded RAM ring
	FlushIntervalS  int      // default 300s (5 minutes batch commit to SD card)
	ProcRoot         string   // default "/" (overridable in tests)
	TCBin            string   // default "tc"
	ClockMinUnixS    int64    // minimum plausible UTC unix timestamp for NTP sync check (2026-01-01)
	ProbeDomesticURL string   // primary/domestic HTTP 204 latency probe URL
	ProbeOverseasURL string   // secondary/overseas HTTP 204 latency probe URL
}

type AIConfig struct {
	Unlimited          bool    // explicit opt-in: no local daily, monthly or output token cap
	Provider           string  // "openai_compatible", "deepseek_chat", or "offline"
	BaseURL            string  // OpenAI-compatible chat completions endpoint (DeepSeek, OpenAI, OpenRouter, local Ollama, etc.)
	Model              string  // e.g. "deepseek-chat", "gpt-4o-mini", "qwen2.5:7b"
	KeyFile            string  // path to file containing API key only (e.g. /etc/netmind/secrets/ai.key)
	Mode               string  // "manual" or "off"
	TimeoutSeconds     int     // default 30
	MaxOutputTokens    int     // default 1200
	DailyRequests      int     // default 10
	MonthlyBudget      float64 // default 5.00
	Currency           string  // default "CNY"
	PriceInputUncached float64 // per 1M tokens
	PriceInputCached   float64 // per 1M tokens
	PriceOutput        float64 // per 1M tokens
	PriceEffectiveDate string  // e.g. "2026-12-19"
	AllowLiveSummaries bool    // default false
	CacheTTLMinutes    int     // default 10
	ThinkingMode       string  // "disabled" (default for JSON structured output) or "default"
	MaxConcurrency     int     // default 1 on R4S
}

type StorageConfig struct {
	// Expected independent mountpoint for DBPath on Linux (e.g. "/opt").
	// If empty on Windows/dev, skips Linux mountpoint separation check.
	ExpectedMountPoint    string
	ExpectedMountDevice   string // optional e.g. "/dev/sda1"
	RequireDistinctDev    bool   // true on Linux R4S so DB NEVER writes to root overlay!
	MaxDataBudgetMiB      int64  // default 512 MiB for DB + WAL + same-disk recovery copies
	MinFreeReserveMiB     int64  // default 2048 MiB (2 GiB) reserved for OpenClash & co-resident services
	WarnFreePct           float64
	StopFreePct           float64
	MinuteRetentionDays   int   // default 7 days on R4S SD card
	HourRetentionDays     int   // default 30 days
	IncidentRetentionDays int   // default 90 days
	WALMaxMiB             int64 // default 32 MiB WAL cap target
}

func Default() Config {
	loc := time.UTC

	isLinux := runtime.GOOS == "linux"
	dbPath := filepath.Join("data", "metrics.db")
	backupDir := filepath.Join("data", "backups")
	keyFile := filepath.Join("secrets", "ai.key")
	socketPath := ""
	listenAddr := "127.0.0.1:8787"
	mountPoint := ""
	requireDistinct := false

	if isLinux {
		dbPath = "/opt/netmind/data/metrics.db"
		backupDir = "/opt/netmind/data/backups"
		keyFile = "/etc/netmind/secrets/ai.key"
		socketPath = "/var/run/netmind/agent.sock"
		listenAddr = "" // OpenWrt production opens NO TCP port; only Unix domain socket!
		mountPoint = "/opt"
		requireDistinct = false
	}

	return Config{
		SocketPath: socketPath,
		ListenAddr: listenAddr,
		DBPath:     dbPath,
		BackupDir:  backupDir,
		Timezone:   "UTC",
		Location:   loc,
		Collector: CollectorConfig{
			Enabled:          isLinux,
			Ifaces:           []string{"eth0", "br-lan"},
			QueueIfaces:      []string{"eth0"},
			SampleIntervalS:  10,
			HealthIntervalS:  30,
			QueueIntervalS:   30,
			RingMinutes:      60,
			FlushIntervalS:   300,
			ProcRoot:         "/",
			TCBin:            "tc",
			ClockMinUnixS:    1767225600,
			ProbeDomesticURL: "https://cp.cloudflare.com/generate_204",
			ProbeOverseasURL: "https://www.gstatic.com/generate_204",
		},
		AI: AIConfig{
			Provider:           "openai_compatible",
			BaseURL:            "https://api.deepseek.com/chat/completions",
			Model:              "deepseek-chat",
			KeyFile:            keyFile,
			Mode:               "manual",
			TimeoutSeconds:     30,
			MaxOutputTokens:    1200,
			DailyRequests:      10,
			MonthlyBudget:      5.00,
			Currency:           "CNY",
			PriceInputUncached: 2.00,
			PriceInputCached:   0.04,
			PriceOutput:        8.00,
			PriceEffectiveDate: "2026-12-19",
			AllowLiveSummaries: false,
			CacheTTLMinutes:    10,
			ThinkingMode:       "disabled",
			MaxConcurrency:     1,
		},
		Storage: StorageConfig{
			ExpectedMountPoint:    mountPoint,
			ExpectedMountDevice:   "",
			RequireDistinctDev:    requireDistinct,
			MaxDataBudgetMiB:      512,
			MinFreeReserveMiB:     2048,
			WarnFreePct:           20.0,
			StopFreePct:           10.0,
			MinuteRetentionDays:   7,
			HourRetentionDays:     30,
			IncidentRetentionDays: 90,
			WALMaxMiB:             32,
		},
	}
}

// Load reads defaults, overlays optional UCI (/etc/config/netmind) or dotenv file,
// then overlays OS environment variables.
func Load(configFile string) (Config, error) {
	cfg := Default()
	vars := map[string]string{}

	if configFile != "" {
		if err := parseConfigFile(configFile, vars); err != nil {
			return cfg, err
		}
	} else {
		if runtime.GOOS == "linux" {
			if _, err := os.Stat("/etc/config/netmind"); err == nil {
				_ = parseUCIFile("/etc/config/netmind", vars)
			}
		}
		if _, err := os.Stat(".env"); err == nil {
			if err := parseEnvFile(".env", vars); err != nil {
				return cfg, err
			}
		}
	}

	get := func(key string) (string, bool) {
		if v, ok := os.LookupEnv(key); ok {
			return strings.TrimSpace(v), true
		}
		if v, ok := vars[key]; ok {
			return strings.TrimSpace(v), true
		}
		return "", false
	}

	if v, ok := get("NETMIND_SOCKET_PATH"); ok {
		cfg.SocketPath = v
	}
	if v, ok := get("NETMIND_LISTEN_ADDR"); ok {
		cfg.ListenAddr = v
	}
	if v, ok := get("NETMIND_DB_PATH"); ok && v != "" {
		cfg.DBPath = v
	}
	if v, ok := get("NETMIND_BACKUP_DIR"); ok && v != "" {
		cfg.BackupDir = v
	}
	if v, ok := get("NETMIND_TIMEZONE"); ok && v != "" {
		cfg.Timezone = v
		loc, err := time.LoadLocation(v)
		if err != nil {
			return cfg, fmt.Errorf("invalid timezone %q: %w", v, err)
		}
		cfg.Location = loc
	}

	// Collector settings
	if v, ok := get("NETMIND_COLLECT_ENABLED"); ok && v != "" {
		if b, err := parseBoolFlex(v); err == nil {
			cfg.Collector.Enabled = b
		}
	}
	if v, ok := get("NETMIND_IFACES"); ok && v != "" {
		cfg.Collector.Ifaces = splitList(v)
	}
	if v, ok := get("NETMIND_QUEUE_IFACES"); ok && v != "" {
		cfg.Collector.QueueIfaces = splitList(v)
	}
	if v, ok := get("NETMIND_SAMPLE_INTERVAL_SECONDS"); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Collector.SampleIntervalS = n
		}
	}
	if v, ok := get("NETMIND_HEALTH_INTERVAL_SECONDS"); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Collector.HealthIntervalS = n
		}
	}
	if v, ok := get("NETMIND_QUEUE_INTERVAL_SECONDS"); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Collector.QueueIntervalS = n
		}
	}
	if v, ok := get("NETMIND_RING_MINUTES"); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Collector.RingMinutes = n
		}
	}
	if v, ok := get("NETMIND_FLUSH_INTERVAL_SECONDS"); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 10 {
			cfg.Collector.FlushIntervalS = n
		}
	}
	if v, ok := get("NETMIND_TC_BIN"); ok && v != "" {
		cfg.Collector.TCBin = v
	}

	// AI settings
	if v, ok := get("NETMIND_AI_PROVIDER"); ok && v != "" {
		cfg.AI.Provider = strings.ToLower(v)
	}
	if v, ok := get("NETMIND_AI_BASE_URL"); ok && v != "" {
		cfg.AI.BaseURL = v
	}
	if v, ok := get("NETMIND_AI_MODEL"); ok && v != "" {
		cfg.AI.Model = v
	}
	if v, ok := get("NETMIND_AI_KEY_FILE"); ok {
		cfg.AI.KeyFile = v
	}
	if v, ok := get("NETMIND_AI_MODE"); ok && v != "" {
		cfg.AI.Mode = strings.ToLower(v)
	}
	if v, ok := get("NETMIND_AI_TIMEOUT_SECONDS"); ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return cfg, fmt.Errorf("invalid NETMIND_AI_TIMEOUT_SECONDS: %q", v)
		}
		cfg.AI.TimeoutSeconds = n
	}
	if v, ok := get("NETMIND_AI_MAX_OUTPUT_TOKENS"); ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return cfg, fmt.Errorf("invalid NETMIND_AI_MAX_OUTPUT_TOKENS: %q", v)
		}
		cfg.AI.MaxOutputTokens = n
	}
	if v, ok := get("NETMIND_AI_DAILY_REQUESTS"); ok && v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return cfg, fmt.Errorf("invalid NETMIND_AI_DAILY_REQUESTS: %q", v)
		}
		cfg.AI.DailyRequests = n
	}
	if v, ok := get("NETMIND_AI_MONTHLY_BUDGET"); ok && v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < 0 {
			return cfg, fmt.Errorf("invalid NETMIND_AI_MONTHLY_BUDGET: %q", v)
		}
		cfg.AI.MonthlyBudget = f
	}
	if v, ok := get("NETMIND_AI_UNLIMITED"); ok && v != "" {
		b, err := parseBoolFlex(v)
		if err != nil {
			return cfg, fmt.Errorf("invalid NETMIND_AI_UNLIMITED: %q", v)
		}
		cfg.AI.Unlimited = b
		if b {
			cfg.AI.DailyRequests = 0
			cfg.AI.MonthlyBudget = 0
			cfg.AI.MaxOutputTokens = 0
		}
	}
	if v, ok := get("NETMIND_AI_CURRENCY"); ok && v != "" {
		cfg.AI.Currency = strings.ToUpper(v)
	}
	if v, ok := get("NETMIND_AI_PRICE_INPUT_UNCACHED"); ok && v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < 0 {
			return cfg, fmt.Errorf("invalid NETMIND_AI_PRICE_INPUT_UNCACHED: %q", v)
		}
		cfg.AI.PriceInputUncached = f
	}
	if v, ok := get("NETMIND_AI_PRICE_INPUT_CACHED"); ok && v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < 0 {
			return cfg, fmt.Errorf("invalid NETMIND_AI_PRICE_INPUT_CACHED: %q", v)
		}
		cfg.AI.PriceInputCached = f
	}
	if v, ok := get("NETMIND_AI_PRICE_OUTPUT"); ok && v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < 0 {
			return cfg, fmt.Errorf("invalid NETMIND_AI_PRICE_OUTPUT: %q", v)
		}
		cfg.AI.PriceOutput = f
	}
	if v, ok := get("NETMIND_AI_PRICE_EFFECTIVE_DATE"); ok && v != "" {
		cfg.AI.PriceEffectiveDate = v
	}
	if v, ok := get("NETMIND_AI_ALLOW_LIVE_SUMMARIES"); ok && v != "" {
		b, err := parseBoolFlex(v)
		if err != nil {
			return cfg, fmt.Errorf("invalid NETMIND_AI_ALLOW_LIVE_SUMMARIES: %q", v)
		}
		cfg.AI.AllowLiveSummaries = b
	}
	if v, ok := get("NETMIND_AI_CACHE_TTL_MINUTES"); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			cfg.AI.CacheTTLMinutes = n
		}
	}
	if v, ok := get("NETMIND_AI_THINKING_MODE"); ok && v != "" {
		cfg.AI.ThinkingMode = strings.ToLower(v)
	}

	if v, ok := get("NETMIND_PROBE_DOMESTIC_URL"); ok && strings.HasPrefix(v, "https://") {
		cfg.Collector.ProbeDomesticURL = v
	}
	if v, ok := get("NETMIND_PROBE_OVERSEAS_URL"); ok && strings.HasPrefix(v, "https://") {
		cfg.Collector.ProbeOverseasURL = v
	}
	// Storage settings
	if v, ok := get("NETMIND_STORAGE_MOUNT_POINT"); ok {
		cfg.Storage.ExpectedMountPoint = v
	}
	if v, ok := get("NETMIND_STORAGE_MOUNT_DEVICE"); ok {
		cfg.Storage.ExpectedMountDevice = v
	}
	if v, ok := get("NETMIND_STORAGE_REQUIRE_DISTINCT_DEV"); ok && v != "" {
		if b, err := parseBoolFlex(v); err == nil {
			cfg.Storage.RequireDistinctDev = b
		}
	}
	if v, ok := get("NETMIND_STORAGE_MAX_BUDGET_MIB"); ok && v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			cfg.Storage.MaxDataBudgetMiB = n
		}
	}
	if v, ok := get("NETMIND_STORAGE_MIN_FREE_MIB"); ok && v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			cfg.Storage.MinFreeReserveMiB = n
		}
	}
	if v, ok := get("NETMIND_RETENTION_MINUTE_DAYS"); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Storage.MinuteRetentionDays = n
		}
	}
	if v, ok := get("NETMIND_RETENTION_HOUR_DAYS"); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Storage.HourRetentionDays = n
		}
	}
	if v, ok := get("NETMIND_RETENTION_INCIDENT_DAYS"); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Storage.IncidentRetentionDays = n
		}
	}
	if v, ok := get("NETMIND_STORAGE_WARN_FREE_PCT"); ok && v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 && f < 100 {
			cfg.Storage.WarnFreePct = f
		}
	}
	if v, ok := get("NETMIND_STORAGE_STOP_FREE_PCT"); ok && v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 && f < 100 {
			cfg.Storage.StopFreePct = f
		}
	}

	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func (c Config) Validate() error {
	if c.ListenAddr != "" {
		host, _, err := net.SplitHostPort(c.ListenAddr)
		if err != nil {
			return fmt.Errorf("invalid listen addr %q: %w", c.ListenAddr, err)
		}
		if !isLoopbackHost(host) {
			return fmt.Errorf("refusing non-loopback listen addr %q (R4S uses Unix socket + LuCI HTTPS)", c.ListenAddr)
		}
	}
	if c.AI.Mode != "manual" && c.AI.Mode != "off" {
		return fmt.Errorf("NETMIND_AI_MODE must be 'manual' or 'off', got %q", c.AI.Mode)
	}
	if c.AI.Provider != "openai_compatible" && c.AI.Provider != "deepseek_chat" && c.AI.Provider != "offline" {
		return fmt.Errorf("unsupported NETMIND_AI_PROVIDER %q (supported: openai_compatible, deepseek_chat, offline)", c.AI.Provider)
	}
	if c.AI.BaseURL != "" && !strings.HasPrefix(c.AI.BaseURL, "https://") && !strings.HasPrefix(c.AI.BaseURL, "http://127.0.0.1") && !strings.HasPrefix(c.AI.BaseURL, "http://localhost") {
		return fmt.Errorf("NETMIND_AI_BASE_URL must use https:// (or http://127.0.0.1 / http://localhost for local LLM), got %q", c.AI.BaseURL)
	}
	if c.Storage.StopFreePct >= c.Storage.WarnFreePct {
		return fmt.Errorf("storage stop threshold (%.1f%%) must be < warn threshold (%.1f%%)", c.Storage.StopFreePct, c.Storage.WarnFreePct)
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ReadAPIKey reads the secret API key from KeyFile without caching it in exported config.
// Never log the returned string.
func (a AIConfig) ReadAPIKey() (string, error) {
	if strings.TrimSpace(a.KeyFile) == "" {
		return "", errors.New("API key file path is not configured")
	}
	raw, err := os.ReadFile(filepath.Clean(a.KeyFile))
	if err != nil {
		return "", fmt.Errorf("unable to read API key file: %w", err)
	}
	key := strings.TrimSpace(string(raw))
	if key == "" {
		return "", errors.New("API key file is empty")
	}
	return key, nil
}

func (a AIConfig) PricingValid() bool {
	return a.Currency != "" && a.PriceInputUncached > 0 && a.PriceOutput > 0 && a.PriceEffectiveDate != ""
}

func parseConfigFile(path string, dst map[string]string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	text := string(raw)
	if strings.Contains(text, "\nconfig ") || strings.HasPrefix(strings.TrimSpace(text), "config ") {
		return parseUCIContent(text, dst)
	}
	return parseEnvContent(text, dst)
}

func parseEnvFile(path string, dst map[string]string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return parseEnvContent(string(raw), dst)
}

func parseEnvContent(text string, dst map[string]string) error {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if k != "" {
			dst[k] = v
		}
	}
	return sc.Err()
}

func parseUCIFile(path string, dst map[string]string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return parseUCIContent(string(raw), dst)
}

// parseUCIContent parses OpenWrt /etc/config/netmind (config / option / list syntax)
// into the unified NETMIND_* key map. Never reads secret keys from UCI.
func parseUCIContent(text string, dst map[string]string) error {
	uciMap := map[string]string{
		"main.socket_path":                "NETMIND_SOCKET_PATH",
		"main.listen_addr":                "NETMIND_LISTEN_ADDR",
		"main.db_path":                    "NETMIND_DB_PATH",
		"main.backup_dir":                 "NETMIND_BACKUP_DIR",
		"main.timezone":                   "NETMIND_TIMEZONE",
		"collector.enabled":               "NETMIND_COLLECT_ENABLED",
		"collector.ifaces":                "NETMIND_IFACES",
		"collector.queue_ifaces":          "NETMIND_QUEUE_IFACES",
		"collector.sample_interval":       "NETMIND_SAMPLE_INTERVAL_SECONDS",
		"collector.health_interval":       "NETMIND_HEALTH_INTERVAL_SECONDS",
		"collector.queue_interval":        "NETMIND_QUEUE_INTERVAL_SECONDS",
		"collector.ring_minutes":          "NETMIND_RING_MINUTES",
		"collector.flush_interval":        "NETMIND_FLUSH_INTERVAL_SECONDS",
		"collector.probe_domestic_url":    "NETMIND_PROBE_DOMESTIC_URL",
		"collector.probe_overseas_url":    "NETMIND_PROBE_OVERSEAS_URL",
		"storage.mount_point":             "NETMIND_STORAGE_MOUNT_POINT",
		"storage.mount_device":            "NETMIND_STORAGE_MOUNT_DEVICE",
		"storage.require_distinct_dev":    "NETMIND_STORAGE_REQUIRE_DISTINCT_DEV",
		"storage.max_budget_mib":          "NETMIND_STORAGE_MAX_BUDGET_MIB",
		"storage.min_free_mib":            "NETMIND_STORAGE_MIN_FREE_MIB",
		"storage.minute_retention_days":   "NETMIND_RETENTION_MINUTE_DAYS",
		"storage.hour_retention_days":     "NETMIND_RETENTION_HOUR_DAYS",
		"storage.incident_retention_days": "NETMIND_RETENTION_INCIDENT_DAYS",
		"ai.provider":                     "NETMIND_AI_PROVIDER",
		"ai.base_url":                     "NETMIND_AI_BASE_URL",
		"ai.model":                        "NETMIND_AI_MODEL",
		"ai.key_file":                     "NETMIND_AI_KEY_FILE",
		"ai.mode":                         "NETMIND_AI_MODE",
		"ai.timeout_seconds":              "NETMIND_AI_TIMEOUT_SECONDS",
		"ai.unlimited":                    "NETMIND_AI_UNLIMITED",
		"ai.max_output_tokens":            "NETMIND_AI_MAX_OUTPUT_TOKENS",
		"ai.daily_requests":               "NETMIND_AI_DAILY_REQUESTS",
		"ai.monthly_budget":               "NETMIND_AI_MONTHLY_BUDGET",
		"ai.currency":                     "NETMIND_AI_CURRENCY",
		"ai.price_input_uncached":         "NETMIND_AI_PRICE_INPUT_UNCACHED",
		"ai.price_input_cached":           "NETMIND_AI_PRICE_INPUT_CACHED",
		"ai.price_output":                 "NETMIND_AI_PRICE_OUTPUT",
		"ai.price_effective_date":         "NETMIND_AI_PRICE_EFFECTIVE_DATE",
		"ai.allow_live_summaries":         "NETMIND_AI_ALLOW_LIVE_SUMMARIES",
		"ai.cache_ttl_minutes":            "NETMIND_AI_CACHE_TTL_MINUTES",
		"ai.thinking_mode":                "NETMIND_AI_THINKING_MODE",
	}

	section := ""
	lists := map[string][]string{}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := tokenizeUCILine(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "config":
			if len(fields) >= 3 {
				section = fields[2]
			} else {
				section = fields[1]
			}
		case "option":
			if len(fields) >= 3 && section != "" {
				if envKey, ok := uciMap[section+"."+fields[1]]; ok {
					dst[envKey] = fields[2]
				}
			}
		case "list":
			if len(fields) >= 3 && section != "" {
				k := section + "." + fields[1]
				lists[k] = append(lists[k], fields[2])
			}
		}
	}
	for k, vals := range lists {
		if envKey, ok := uciMap[k]; ok {
			dst[envKey] = strings.Join(vals, ",")
		}
	}
	return sc.Err()
}

func tokenizeUCILine(line string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	hasTok := false
	for _, r := range line {
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			hasTok = true
			continue
		}
		if r == ' ' || r == '\t' {
			if hasTok {
				out = append(out, cur.String())
				cur.Reset()
				hasTok = false
			}
			continue
		}
		if r == '#' && !hasTok {
			break
		}
		cur.WriteRune(r)
		hasTok = true
	}
	if hasTok {
		out = append(out, cur.String())
	}
	return out
}

func parseBoolFlex(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return strconv.ParseBool(s)
	}
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
