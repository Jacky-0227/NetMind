package daemon

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"netmind/internal/assistant"
	"netmind/internal/config"
	"netmind/internal/metrics"
	"netmind/internal/rules"
	"netmind/internal/source"
	"netmind/internal/store"
	"netmind/internal/threat"
)

// Daemon coordinates R4S standalone collection, 60m RAM ring buffer, 5m batched SD persistence,
// storage/NTP guards, local incidents, and async AI jobs.
// Startup is strictly non-blocking: never waits on network, NTP, AP, or cloud AI.
type Daemon struct {
	obs       observation
	push      notifier
	intel     *threat.Engine
	cfg       config.Config
	startedAt time.Time
	ring      *metrics.RingBuffer
	clock     *metrics.ClockGuard
	collector *source.NativeCollector

	mu             sync.RWMutex
	st             *store.Store
	storageStatus  store.DiskHealth
	degradedErr    string
	memIncidents   []store.IncidentRow
	flushCount     int64
	lastPruneUTC   int64
	snapshotFailed bool

	aiSvc *assistant.Service
	jobs  *assistant.JobManager
}

func New(cfg config.Config, prov assistant.Provider) *Daemon {
	d := &Daemon{
		cfg:       cfg,
		startedAt: time.Now().UTC(),
		ring:      metrics.NewRingBuffer("r4s-live", cfg.Collector.RingMinutes, cfg.Collector.SampleIntervalS, cfg.Collector.QueueIntervalS),
		clock:     metrics.NewClockGuard(cfg.Collector.ClockMinUnixS, 0),
		collector: source.NewNativeCollector(cfg.Collector.ProcRoot, cfg.Collector.TCBin, cfg.Collector.Ifaces, cfg.Collector.QueueIfaces, "r4s-live"),
	}

	d.push.init()
	intelDir := ""
	if cfg.DBPath != "" && cfg.DBPath != ":memory:" {
		intelDir = filepath.Join(filepath.Dir(cfg.DBPath), "threat-intel")
	}
	d.intel = threat.NewEngine(intelDir, "/etc/netmind/threat-intel")
	d.tryOpenStore()

	d.mu.RLock()
	st := d.st
	d.mu.RUnlock()

	d.aiSvc = assistant.NewService(cfg, st, prov)
	d.aiSvc.SetRingBuffer(d.ring)
	d.aiSvc.DeviceLeader = d.DeviceLeader
	d.aiSvc.DeviceLabels = d.DeviceLabels
	d.aiSvc.PathLabel = d.PathLabel
	d.aiSvc.LiveSnapshot = d.LiveAssistantContext
	d.aiSvc.ForensicContext = d.ForensicContextForAI
	d.aiSvc.TargetMatches = func(ips []string) (int, bool) {
		if d.intel == nil || !d.intel.Status().Ready {
			return 0, false
		}
		n := 0
		for _, ip := range ips {
			if len(d.intel.Lookup(ip)) > 0 {
				n++
			}
		}
		return n, true
	}
	d.aiSvc.SetClockSyncedFunc(func() bool {
		return d.clock.Check(time.Now().UTC().Unix()).Synced
	})
	d.aiSvc.SetDBHealthyFunc(func() (bool, string) {
		return d.IsStorageHealthy()
	})
	d.jobs = assistant.NewJobManager(d.aiSvc, cfg.AI.MaxConcurrency, time.Duration(cfg.AI.TimeoutSeconds+5)*time.Second)

	return d
}

func (d *Daemon) storagePolicy() store.StoragePolicy {
	return store.StoragePolicy{
		ExpectedMountPoint:  d.cfg.Storage.ExpectedMountPoint,
		ExpectedMountDevice: d.cfg.Storage.ExpectedMountDevice,
		RequireDistinctDev:  d.cfg.Storage.RequireDistinctDev,
		MaxDataBudgetMiB:    d.cfg.Storage.MaxDataBudgetMiB,
		MinFreeReserveMiB:   d.cfg.Storage.MinFreeReserveMiB,
		WarnFreePct:         d.cfg.Storage.WarnFreePct,
		StopFreePct:         d.cfg.Storage.StopFreePct,
	}
}

func (d *Daemon) tryOpenStore() {
	pol := d.storagePolicy()
	dh := store.CheckDiskHealth(d.cfg.DBPath, pol)

	d.mu.Lock()
	d.storageStatus = dh
	if d.st != nil {
		d.mu.Unlock()
		return
	}
	d.mu.Unlock()

	if !dh.Mounted || !dh.ReadWrite || dh.Status == "budget_exceeded" || dh.Status == "unmounted" || dh.Status == "readonly" || dh.Status == "stopped" {
		d.mu.Lock()
		d.degradedErr = dh.Message
		d.mu.Unlock()
		if inc := rules.EvaluateH02(dh, time.Now().UTC().Unix()); inc != nil {
			d.recordIncident(context.Background(), *inc)
		}
		log.Printf("[netmindd] storage unavailable, running in RAM-only degraded mode (never writing root overlay): %s", dh.Message)
		return
	}

	st, err := store.Open(d.cfg.DBPath, store.Options{Policy: pol})
	if err != nil {
		d.mu.Lock()
		d.degradedErr = err.Error()
		d.mu.Unlock()
		log.Printf("[netmindd] sqlite open deferred (degraded RAM mode): %v", err)
		return
	}

	maxTS := st.MaxPersistedTimestamp(context.Background())
	probes := st.LastProbes(context.Background())
	_ = st.BackfillDeviceMeta(context.Background(), d.cfg.Location)
	d.clock.UpdatePersistedFloor(maxTS)

	d.mu.Lock()
	d.st = st
	if len(d.obs.probes) == 0 {
		d.obs.probes = probes
	}
	d.degradedErr = ""
	if d.aiSvc != nil {
		d.aiSvc.SetStore(st)
	}
	d.mu.Unlock()
	d.SyncGuardFile(context.Background())
	now := time.Now().Unix()
	if maxTS > 0 && now-maxTS > 90 && d.cfg.Collector.Enabled && d.clock.Check(now).Synced {
		d.alert(context.Background(), "H01", "gateway", "采集恢复", "启动时发现历史记录中断，期间的流量无法回补。", now, map[string]any{"missing_seconds_min": now - maxTS - 60})
	}
	log.Printf("[netmindd] sqlite ready at %s (max_persisted_utc=%d)", d.cfg.DBPath, maxTS)
}

func (d *Daemon) Config() config.Config         { return d.cfg }
func (d *Daemon) Ring() *metrics.RingBuffer     { return d.ring }
func (d *Daemon) Clock() *metrics.ClockGuard    { return d.clock }
func (d *Daemon) Assistant() *assistant.Service { return d.aiSvc }
func (d *Daemon) Jobs() *assistant.JobManager   { return d.jobs }

func (d *Daemon) Store() *store.Store {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.st
}

func (d *Daemon) IsStorageHealthy() (bool, string) {
	d.mu.RLock()
	st := d.st
	degraded := d.degradedErr
	d.mu.RUnlock()
	if st == nil {
		if degraded == "" {
			degraded = "数据库未挂载"
		}
		return false, degraded
	}
	dh := st.DiskHealth()
	d.mu.Lock()
	d.storageStatus = dh
	d.mu.Unlock()
	if !dh.Mounted || !dh.ReadWrite || dh.Status == "stopped" || dh.Status == "unmounted" || dh.Status == "readonly" || dh.Status == "budget_exceeded" {
		return false, dh.Message
	}
	return true, dh.Message
}

// StartLoops launches background 10s sampling, 30s health/queue, 5m SD batch flush,
// and hourly retention/budget maintenance. Non-blocking.
func (d *Daemon) StartLoops(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		if d.cfg.Collector.Enabled {
			// Initial sample immediately so UI shows data within 10-20s.
			d.sampleOnce(ctx, true, true)
			if d.intel != nil {
				st := d.intel.Status()
				if !st.Ready || time.Now().Unix()-st.UpdatedAt > 24*3600 {
					go func() {
						rctx, cancel := context.WithTimeout(ctx, 40*time.Second)
						defer cancel()
						d.intel.Refresh(rctx)
					}()
				}
			}
		}

		sampleDur := time.Duration(d.cfg.Collector.SampleIntervalS) * time.Second
		if sampleDur <= 0 {
			sampleDur = 10 * time.Second
		}
		healthEvery := d.cfg.Collector.HealthIntervalS / d.cfg.Collector.SampleIntervalS
		if healthEvery <= 0 {
			healthEvery = 3
		}
		queueEvery := d.cfg.Collector.QueueIntervalS / d.cfg.Collector.SampleIntervalS
		if queueEvery <= 0 {
			queueEvery = 3
		}
		flushDur := time.Duration(d.cfg.Collector.FlushIntervalS) * time.Second
		if flushDur <= 0 {
			flushDur = 5 * time.Minute
		}

		sampleTk := time.NewTicker(sampleDur)
		flushTk := time.NewTicker(flushDur)
		recheckTk := time.NewTicker(60 * time.Second)
		maintTk := time.NewTicker(1 * time.Hour)
		defer sampleTk.Stop()
		defer flushTk.Stop()
		defer recheckTk.Stop()
		defer maintTk.Stop()

		tick := 0
		for {
			select {
			case <-ctx.Done():
				// Graceful shutdown flush (procd SIGTERM).
				flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = d.FlushToStore(flushCtx)
				cancel()
				return
			case <-sampleTk.C:
				if d.cfg.Collector.Enabled {
					tick++
					d.sampleOnce(ctx, tick%healthEvery == 0, tick%queueEvery == 0)
				}
			case <-flushTk.C:
				if err := d.FlushToStore(ctx); err == nil {
					if st := d.Store(); st != nil && d.clock.Check(time.Now().Unix()).Synced {
						_ = d.audit(ctx, st, time.Now().Unix())
					}
				}
			case <-recheckTk.C:
				if st := d.Store(); st != nil {
					d.dispatch(ctx, st)
				}
				if scheduled() && d.cfg.Collector.Enabled && d.clock.Check(time.Now().Unix()).Synced {
					d.Probe(ctx)
				}
				if d.Store() == nil {
					d.tryOpenStore()
				}
			case <-maintTk.C:
				d.RunHourlyMaintenance(ctx)
			}
		}
	}()
	return done
}

func (d *Daemon) sampleOnce(ctx context.Context, doHealth, doQueue bool) {
	nowUTC := time.Now().UTC().Unix()
	clk := d.clock.Check(nowUTC)
	if clk.Synced {
		d.readDevices(ctx, nowUTC)
		if d.obs.snapshot.Stamp > 0 && nowUTC-d.obs.snapshot.Stamp > 95 && !d.obs.staleReported {
			d.obs.staleReported = true
			d.alert(ctx, "H01", "observer", "设备采集已中断", "设备快照超过三个采集周期未更新，暂停设备归属。请核查 netmind-observe。", nowUTC, map[string]any{"age_s": nowUTC - d.obs.snapshot.Stamp})
		}
	}

	if rows, _, _, err := d.collector.SampleInterfaces(); err == nil && len(rows) > 0 {
		gaps := d.ring.PushInterfaces(rows, clk.Synced)
		if len(gaps) > 0 {
			for _, inc := range rules.EvaluateH01("r4s-live", false, gaps, d.cfg.Location) {
				d.recordIncident(ctx, inc)
			}
		}
	}

	if doHealth {
		if hr, err := d.collector.SampleHealth(); err == nil {
			d.ring.PushHealth(hr, clk.Synced)
			if inc := rules.EvaluateH03(hr); inc != nil {
				d.recordIncident(ctx, *inc)
			}
		}
	}

	if doQueue {
		if qRows, _, _, err := d.collector.SampleQueues(ctx); err == nil && len(qRows) > 0 {
			computed := d.ring.PushQueues(qRows, clk.Synced)
			for _, q := range computed {
				if inc := rules.EvaluateQ01(q); inc != nil {
					d.recordIncident(ctx, *inc)
				}
			}
		}
	}
}

// FlushToStore commits pending 5-minute rollups to SQLite if clock is synced and storage is healthy.
func (d *Daemon) FlushToStore(ctx context.Context) error {
	nowUTC := time.Now().UTC().Unix()
	if !d.clock.Check(nowUTC).Synced {
		return nil
	}
	st := d.Store()
	if st == nil {
		return nil
	}
	ok, _ := d.IsStorageHealthy()
	if !ok {
		dh := st.DiskHealth()
		if dh.Status == "budget_exceeded" {
			// Attempt retention pruning first before stopping writes!
			_, _ = st.PruneExpired(ctx, nowUTC, d.cfg.Storage.MinuteRetentionDays, d.cfg.Storage.HourRetentionDays, d.cfg.Storage.IncidentRetentionDays)
			ok, _ = d.IsStorageHealthy()
		}
		if !ok {
			if inc := rules.EvaluateH02(st.DiskHealth(), nowUTC); inc != nil {
				d.recordIncident(ctx, *inc)
			}
			return store.ErrStorageStopped
		}
	}

	if err := d.flushDevices(ctx, st); err != nil {
		return err
	}
	batch := d.ring.SnapshotPendingBatch()
	if len(batch.Minutes) == 0 && len(batch.HealthMinutes) == 0 && len(batch.QueueMinutes) == 0 {
		return nil
	}

	if err := st.UpsertMinuteRollups(ctx, batch.Minutes); err != nil {
		return err
	}
	if err := st.RebuildLiveHours(ctx, batch.Hours); err != nil {
		return err
	}
	if err := st.UpsertHealthMinute(ctx, batch.HealthMinutes); err != nil {
		return err
	}
	if err := st.UpsertQueueMinute(ctx, batch.QueueMinutes); err != nil {
		return err
	}

	d.ring.MarkFlushed(batch, nowUTC)
	d.clock.UpdatePersistedFloor(nowUTC)
	d.mu.Lock()
	d.flushCount++
	d.mu.Unlock()
	return nil
}

func (d *Daemon) RunHourlyMaintenance(ctx context.Context) {
	st := d.Store()
	if st == nil {
		d.tryOpenStore()
		return
	}
	nowUTC := time.Now().UTC().Unix()
	if !d.clock.Check(nowUTC).Synced {
		return
	}
	_, _ = st.PruneExpired(ctx, nowUTC, d.cfg.Storage.MinuteRetentionDays, d.cfg.Storage.HourRetentionDays, d.cfg.Storage.IncidentRetentionDays)
	d.mu.Lock()
	d.lastPruneUTC = nowUTC
	d.mu.Unlock()
	d.SyncGuardFile(ctx)
	if d.intel != nil && d.cfg.Collector.Enabled {
		ist := d.intel.Status()
		if !ist.Ready || nowUTC-ist.UpdatedAt > 24*3600 {
			go func() {
				rctx, cancel := context.WithTimeout(ctx, 40*time.Second)
				defer cancel()
				d.intel.Refresh(rctx)
			}()
		}
	}

	if ok, _ := d.IsStorageHealthy(); !ok {
		if inc := rules.EvaluateH02(st.DiskHealth(), nowUTC); inc != nil {
			d.recordIncident(ctx, *inc)
		}
	}
}

func (d *Daemon) recordIncident(ctx context.Context, inc store.IncidentRow) {
	if !inc.IsSynthetic {
		inc.NotificationCount = 0
	}
	if st := d.Store(); st != nil {
		if err := st.UpsertIncident(ctx, inc); err == nil {
			if !inc.IsSynthetic && d.PushStatus().Ready {
				if st.QueueNotice(ctx, inc, time.Now().Unix()) == nil {
					d.dispatch(ctx, st)
				}
			}
			return
		}
	}
	d.push.incident(inc)
	// Fallback bounded in-memory incident box when DB is degraded.
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := range d.memIncidents {
		if d.memIncidents[i].DedupKey == inc.DedupKey {
			d.memIncidents[i] = inc
			return
		}
	}
	d.memIncidents = append(d.memIncidents, inc)
	if len(d.memIncidents) > 64 {
		d.memIncidents = d.memIncidents[len(d.memIncidents)-64:]
	}
}

func (d *Daemon) ListIncidents(ctx context.Context) (live []store.IncidentRow, synth []store.IncidentRow, err error) {
	seen := map[string]bool{}
	if st := d.Store(); st != nil {
		all, err := st.ListIncidents(ctx, nil)
		if err != nil {
			return nil, nil, err
		}
		for _, inc := range all {
			seen[inc.DedupKey] = true
			if inc.IsSynthetic {
				synth = append(synth, inc)
			} else {
				live = append(live, inc)
			}
		}
	}
	d.mu.RLock()
	for _, inc := range d.memIncidents {
		if !seen[inc.DedupKey] {
			if inc.IsSynthetic {
				synth = append(synth, inc)
			} else {
				live = append(live, inc)
			}
		}
	}
	d.mu.RUnlock()
	labels := d.DeviceLabels(ctx)
	for i := range live {
		tag := live[i].SubjectAlias
		if live[i].RuleID == "P02" {
			live[i].DeviceLabel = d.PathLabel(tag)
			continue
		}
		if live[i].RuleID == "P01" || live[i].RuleID == "Q01" || strings.HasPrefix(live[i].RuleID, "H") {
			live[i].DeviceLabel = "家中路由器"
			continue
		}
		live[i].DeviceLabel = labels[tag]
		if isHexDeviceTag(tag) && live[i].DeviceLabel == "" && (strings.HasPrefix(live[i].RuleID, "D") || strings.HasPrefix(live[i].RuleID, "S")) {
			live[i].DeviceLabel = "设备 " + tag[:5]
		}
	}
	return live, synth, nil
}

func isHexDeviceTag(s string) bool {
	if len(s) != 12 {
		return false
	}
	for i := 0; i < 12; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

type RuntimeStatus struct {
	Version        string              `json:"version"`
	GOOS           string              `json:"goos"`
	GOARCH         string              `json:"goarch"`
	UptimeSeconds  int64               `json:"uptime_seconds"`
	StartedAtUTC   int64               `json:"started_at_utc"`
	GoMaxProcs     int                 `json:"gomaxprocs"`
	AllocMiB       float64             `json:"alloc_mib"`
	SysMiB         float64             `json:"sys_mib"`
	ProcessRSSMiB  *float64            `json:"process_rss_mib,omitempty"`
	CollectorOn    bool                `json:"collector_enabled"`
	FlushCount     int64               `json:"flush_count"`
	LastPruneUTC   int64               `json:"last_prune_utc"`
	Clock          metrics.ClockStatus `json:"clock"`
	Storage        store.DiskHealth    `json:"storage"`
	StorageOK      bool                `json:"storage_ok"`
	DegradedReason string              `json:"degraded_reason,omitempty"`
	Ring           metrics.RingStats   `json:"ring"`
	DBFileBytes    int64               `json:"db_file_bytes"`
	TableCounts    map[string]int      `json:"table_counts"`
}

func (d *Daemon) RuntimeStatus(ctx context.Context) RuntimeStatus {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	ok, _ := d.IsStorageHealthy()

	d.mu.RLock()
	st := d.st
	dh := d.storageStatus
	degraded := d.degradedErr
	flushes := d.flushCount
	lastPrune := d.lastPruneUTC
	d.mu.RUnlock()

	var dbBytes int64
	counts := map[string]int{}
	if st != nil {
		dbBytes = st.FileSizeBytes()
		counts = st.TableCounts(ctx)
	}

	return RuntimeStatus{
		Version:        "1.0.0",
		GOOS:           runtime.GOOS,
		GOARCH:         runtime.GOARCH,
		UptimeSeconds:  int64(time.Since(d.startedAt).Seconds()),
		StartedAtUTC:   d.startedAt.Unix(),
		GoMaxProcs:     runtime.GOMAXPROCS(0),
		AllocMiB:       float64(ms.Alloc) / (1024 * 1024),
		SysMiB:         float64(ms.Sys) / (1024 * 1024),
		ProcessRSSMiB:  readSelfRSSMiB(),
		CollectorOn:    d.cfg.Collector.Enabled,
		FlushCount:     flushes,
		LastPruneUTC:   lastPrune,
		Clock:          d.clock.Check(time.Now().UTC().Unix()),
		Storage:        dh,
		StorageOK:      ok,
		DegradedReason: degraded,
		Ring:           d.ring.Stats(),
		DBFileBytes:    dbBytes,
		TableCounts:    counts,
	}
}

func (d *Daemon) Close() error {
	if st := d.Store(); st != nil {
		return st.Close()
	}
	return nil
}

// readSelfRSSMiB reads VmRSS from /proc/self/status on Linux to monitor the 96 MiB RSS target on R4S.
func readSelfRSSMiB() *float64 {
	if runtime.GOOS != "linux" {
		return nil
	}
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kib, err := strconv.ParseFloat(fields[1], 64); err == nil {
					mib := kib / 1024.0
					return &mib
				}
			}
		}
	}
	return nil
}

func FormatSummaryLine(r metrics.ReplayReport) string {
	var wan *metrics.InterfaceSummary
	for i := range r.Interfaces {
		if r.Interfaces[i].Meta.Ifname == "eth0" {
			wan = &r.Interfaces[i]
			break
		}
	}
	if wan == nil {
		return fmt.Sprintf("source=%s no eth0 data", r.SourceName)
	}
	return fmt.Sprintf("source=%s (%s) span=%s-%s wan_down=%dB(%.2fkbps) wan_up=%dB(%.2fkbps) peak_up=%.2fkbps",
		r.SourceName, r.SourceKind, r.StartHK, r.EndHK, wan.DownBytes, wan.DownAvgKbps, wan.UpBytes, wan.UpAvgKbps, wan.UpPeakKbps)
}
