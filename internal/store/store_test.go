package store_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"netmind/internal/config"
	"netmind/internal/store"
)

func i64p(v int64) *int64 { return &v }

// Verifies idempotent repeated imports, online backup, isolated restore integrity_check,
// T09 mount-loss & 512 MiB / 2 GiB storage protection, and retention pruning.
func TestStoreIdempotencyBackupPruneAndT09Guards(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "metrics.db")

	// T09: unmounted volume refuses to open or create DB on root overlay!
	unmountedPath := filepath.Join(tmp, "never-created", "metrics.db")
	_, err := store.Open(unmountedPath, store.Options{
		DiskChecker: func(string, store.StoragePolicy) store.DiskHealth {
			return store.DiskHealth{Mounted: false, ReadWrite: false, Status: "unmounted", Message: "/opt 未独立挂载"}
		},
	})
	if !errors.Is(err, store.ErrStorageStopped) {
		t.Fatalf("expected ErrStorageStopped on unmounted volume, got %v", err)
	}
	if _, statErr := os.Stat(unmountedPath); !os.IsNotExist(statErr) {
		t.Fatalf("DB file must NEVER be created when volume is unmounted!")
	}

	// Open with mutable mock disk checker so we can test live transition to readonly / budget_exceeded.
	curHealth := store.DiskHealth{Mounted: true, ReadWrite: true, DistinctFromRoot: true, FreePct: 80, Status: "ok"}
	st, err := store.Open(dbPath, store.Options{
		DiskChecker: func(string, store.StoragePolicy) store.DiskHealth { return curHealth },
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	rows := []store.SampleRow{
		{SourceName: "s1", SourceKind: "v2_cumulative", BootID: "b1", Ifname: "eth0", UnixS: 1797681238, UptimeS: 100.0, RxBytes: i64p(100), TxBytes: i64p(50)},
		{SourceName: "s1", SourceKind: "v2_cumulative", BootID: "b1", Ifname: "eth0", UnixS: 1797681248, UptimeS: 110.0, RxBytes: i64p(200), TxBytes: i64p(60), Valid: true},
	}
	ins1, skp1, err := st.UpsertSamples(ctx, rows)
	if err != nil || ins1 != 2 || skp1 != 0 {
		t.Fatalf("first import got ins=%d skp=%d err=%v", ins1, skp1, err)
	}
	// Repeat import must be idempotent!
	ins2, skp2, err := st.UpsertSamples(ctx, rows)
	if err != nil || ins2 != 0 || skp2 != 2 {
		t.Fatalf("repeat import not idempotent: ins=%d skp=%d err=%v", ins2, skp2, err)
	}

	// Online backup + isolated restore + PRAGMA integrity_check
	backupPath := filepath.Join(tmp, "backups", "snap.db")
	if err := st.BackupTo(ctx, backupPath); err != nil {
		t.Fatalf("BackupTo: %v", err)
	}
	ver, err := store.VerifyBackup(ctx, backupPath, filepath.Join(tmp, "restore-verify"))
	if err != nil || !ver.IntegrityOK || ver.TableRowCounts["samples"] != 2 {
		t.Fatalf("VerifyBackup failed: %+v err=%v", ver, err)
	}

	// Retention pruning: insert 10-day-old minute + fresh minute
	nowUTC := int64(1798000000)
	oldMin := nowUTC - 10*86400
	newMin := nowUTC - 3600
	if err := st.UpsertMinuteRollups(ctx, []store.MinuteRollupRow{
		{SourceName: "r4s-live", SourceKind: "v2_cumulative", Ifname: "eth0", MinuteUTCS: oldMin, ValidS: 60, CoveragePct: 100},
		{SourceName: "r4s-live", SourceKind: "v2_cumulative", Ifname: "eth0", MinuteUTCS: newMin, ValidS: 60, CoveragePct: 100},
	}); err != nil {
		t.Fatalf("UpsertMinuteRollups: %v", err)
	}
	pr, err := st.PruneExpired(ctx, nowUTC, 7, 30, 90)
	if err != nil || pr.MinutesDeleted != 1 {
		t.Fatalf("expected 1 old minute pruned, got %+v err=%v", pr, err)
	}

	// T09: transition to budget_exceeded (>=512 MiB) or readonly -> stops writes cleanly!
	curHealth = store.DiskHealth{Mounted: true, ReadWrite: true, Status: "budget_exceeded", Message: "over 512 MiB"}
	if err := st.UpsertMinuteRollups(ctx, []store.MinuteRollupRow{
		{SourceName: "r4s-live", SourceKind: "v2_cumulative", Ifname: "eth0", MinuteUTCS: nowUTC, ValidS: 60, CoveragePct: 100},
	}); !errors.Is(err, store.ErrStorageStopped) {
		t.Fatalf("expected ErrStorageStopped when budget_exceeded, got %v", err)
	}
	curHealth = store.DiskHealth{Mounted: true, ReadWrite: false, Status: "readonly", Message: "/opt remounted ro"}
	if _, err := st.PruneExpired(ctx, time.Now().Unix(), 7, 30, 90); !errors.Is(err, store.ErrStorageStopped) {
		t.Fatal("readonly prune", err)
	}
	if err := st.DailySnapshot(ctx, filepath.Join(tmp, "backups"), time.Now().Unix()); !errors.Is(err, store.ErrStorageStopped) {
		t.Fatal("readonly backup", err)
	}
	if err := st.UpsertIncident(ctx, store.IncidentRow{ID: "i1", DedupKey: "k1"}); !errors.Is(err, store.ErrStorageStopped) {
		t.Fatalf("expected ErrStorageStopped when readonly, got %v", err)
	}
}

func TestUCIConfigLoad(t *testing.T) {
	uciPath := filepath.Join("..", "..", "deploy", "openwrt", "etc", "config", "netmind")
	cfg, err := config.Load(uciPath)
	if err != nil {
		t.Fatalf("config.Load UCI failed: %v", err)
	}
	if cfg.SocketPath != "/var/run/netmind/agent.sock" || cfg.ListenAddr != "" {
		t.Fatalf("unexpected socket/listen: %q / %q", cfg.SocketPath, cfg.ListenAddr)
	}
	if cfg.Storage.MaxDataBudgetMiB != 512 || cfg.Storage.MinFreeReserveMiB != 512 || cfg.Storage.MinuteRetentionDays != 7 {
		t.Fatalf("unexpected storage policy: %+v", cfg.Storage)
	}
	if cfg.AI.Provider != "openai_compatible" || cfg.AI.Model != "deepseek-chat" || cfg.AI.AllowLiveSummaries {
		t.Fatalf("unexpected AI config: %+v", cfg.AI)
	}
	if len(cfg.Collector.Ifaces) != 2 || cfg.Collector.Ifaces[0] != "eth0" || cfg.Collector.Ifaces[1] != "br-lan" {
		t.Fatalf("expected standard OpenWrt interfaces [eth0 br-lan] in UCI, got %v", cfg.Collector.Ifaces)
	}
}
