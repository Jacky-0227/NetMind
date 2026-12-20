package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"netmind/internal/config"
	"netmind/internal/daemon"
	"netmind/internal/metrics"
	"netmind/internal/rules"
	"netmind/internal/source"
	"netmind/internal/store"
	"netmind/internal/web"
)

const appVersion = "1.0.0"

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("netmindd ")

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	sub := os.Args[1]
	args := os.Args[2:]
	switch sub {
	case "run", "serve":
		runDaemon(args)
	case "import":
		runImport(args)
	case "replay":
		runReplay(args)
	case "backup":
		runBackup(args)
	case "verify-backup":
		runVerifyBackup(args)
	case "version":
		fmt.Printf("netmindd %s (%s/%s, %s, pure-go sqlite)\n", appVersion, runtime.GOOS, runtime.GOARCH, runtime.Version())
	case "-h", "--help", "help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", sub)
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Println(`NetMind (OpenWrt Standalone Daemon & Replay CLI)

Usage:
  netmindd run [flags]            Run daemon (Unix socket on OpenWrt, optional 127.0.0.1 preview on dev)
  netmindd import [flags]         Import NetMind-samples.zip, v2/v1/health/queues CSV, or T06 fixture
  netmindd replay [flags]         Recompute & print replay metrics summary from SQLite
  netmindd backup [flags]         Online SQLite backup (VACUUM INTO)
  netmindd verify-backup [flags]  Restore backup to isolated dir and run PRAGMA integrity_check
  netmindd version                Print version and build target`)
}

func runDaemon(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgFile := fs.String("config", "", "Path to UCI /etc/config/netmind or .env file")
	dbPath := fs.String("db", "", "Override SQLite DB path")
	socketPath := fs.String("socket", "", "Override Unix domain socket path (e.g. /var/run/netmind/agent.sock)")
	listenAddr := fs.String("listen", "", "Optional loopback preview HTTP addr (e.g. 127.0.0.1:8787)")
	collectFlag := fs.String("collect", "", "Override native Linux collector (true/false)")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgFile)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	if *dbPath != "" {
		cfg.DBPath = *dbPath
	}
	if *socketPath != "" {
		cfg.SocketPath = *socketPath
	}
	if *listenAddr != "" {
		cfg.ListenAddr = *listenAddr
	}
	if *collectFlag == "true" || *collectFlag == "1" {
		cfg.Collector.Enabled = true
	} else if *collectFlag == "false" || *collectFlag == "0" {
		cfg.Collector.Enabled = false
	}
	if err := cfg.Validate(); err != nil {
		log.Fatalf("invalid config: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	d := daemon.New(cfg, nil)
	defer d.Close()

	srv := web.NewServer(d)
	if cfg.SocketPath != "" {
		if _, err := srv.ListenUnix(ctx, cfg.SocketPath); err != nil {
			log.Fatalf("listen unix socket %s: %v", cfg.SocketPath, err)
		}
		log.Printf("listening on Unix socket %s (mode 0660)", cfg.SocketPath)
	}
	if cfg.ListenAddr != "" {
		if _, _, err := srv.ListenLoopback(ctx, cfg.ListenAddr); err != nil {
			log.Fatalf("listen loopback %s: %v", cfg.ListenAddr, err)
		}
		log.Printf("preview Web UI listening on http://%s (loopback only)", cfg.ListenAddr)
	}

	loopsDone := d.StartLoops(ctx)
	log.Printf("netmindd %s started (collector=%v, ai_mode=%s, live_summaries=%v)", appVersion, cfg.Collector.Enabled, cfg.AI.Mode, cfg.AI.AllowLiveSummaries)

	<-ctx.Done()
	log.Printf("shutting down gracefully, flushing pending rollups...")
	<-loopsDone
	log.Printf("shutdown complete")
}

func runImport(args []string) {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	cfgFile := fs.String("config", "", "Optional config/.env path")
	dbPath := fs.String("db", "", "SQLite DB path")
	sourceName := fs.String("source", "sample-2026-12-19", "Dataset source name")
	zipFile := fs.String("zip", "", "Path to NetMind-samples.zip")
	v2File := fs.String("v2", "", "Path to NetMind-interfaces-v2.csv")
	v1File := fs.String("v1", "", "Path to NetMind-WAN-v1.csv")
	healthFile := fs.String("health", "", "Path to NetMind-health.csv")
	queuesFile := fs.String("queues", "", "Path to NetMind-queues.csv")
	t06File := fs.String("t06", "", "Path to synthetic T06 upload.json fixture")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgFile)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	if *dbPath != "" {
		cfg.DBPath = *dbPath
	}

	st, err := store.Open(cfg.DBPath, store.Options{
		Policy: store.StoragePolicy{
			ExpectedMountPoint:  cfg.Storage.ExpectedMountPoint,
			ExpectedMountDevice: cfg.Storage.ExpectedMountDevice,
			RequireDistinctDev:  cfg.Storage.RequireDistinctDev,
			MaxDataBudgetMiB:    cfg.Storage.MaxDataBudgetMiB,
			MinFreeReserveMiB:   cfg.Storage.MinFreeReserveMiB,
			WarnFreePct:         cfg.Storage.WarnFreePct,
			StopFreePct:         cfg.Storage.StopFreePct,
		},
	})
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer st.Close()

	ctx := context.Background()

	importV2 := func(rows []store.SampleRow) {
		computed, gaps := metrics.ComputeInterfaceDeltas(rows, metrics.DefaultInterfacePeriodS)
		ins, skp, err := st.UpsertSamples(ctx, computed)
		if err != nil {
			log.Fatalf("upsert v2 samples: %v", err)
		}
		rollups := metrics.ComputeMinuteRollups(computed)
		if err := st.ReplaceMinuteRollups(ctx, *sourceName, source.KindV2Cumulative, false, rollups); err != nil {
			log.Fatalf("replace v2 minute rollups: %v", err)
		}
		hours := metrics.ComputeHourRollups(rollups)
		if err := st.UpsertHourRollups(ctx, hours); err != nil {
			log.Fatalf("upsert v2 hour rollups: %v", err)
		}
		for _, inc := range rules.EvaluateH01(*sourceName, false, gaps, cfg.Location) {
			_ = st.UpsertIncident(ctx, inc)
		}
		fmt.Printf("[v2] source=%s inserted=%d skipped=%d rollups=%d hours=%d gaps=%d\n", *sourceName, ins, skp, len(rollups), len(hours), len(gaps))
	}

	importV1 := func(rows []store.SampleRow) {
		computed, _ := metrics.ComputeInterfaceDeltas(rows, metrics.DefaultInterfacePeriodS)
		ins, skp, err := st.UpsertSamples(ctx, computed)
		if err != nil {
			log.Fatalf("upsert v1 samples: %v", err)
		}
		rollups := metrics.ComputeMinuteRollups(computed)
		if err := st.ReplaceMinuteRollups(ctx, *sourceName, source.KindV1Rate, false, rollups); err != nil {
			log.Fatalf("replace v1 minute rollups: %v", err)
		}
		fmt.Printf("[v1] source=%s inserted=%d skipped=%d rollups=%d (isolated from v2)\n", *sourceName, ins, skp, len(rollups))
	}

	var healthAll []store.HealthRow
	var queuesAll []store.QueueRow

	if *zipFile != "" {
		b, err := source.ParseSamplesZip(*zipFile, *sourceName, false)
		if err != nil {
			log.Fatalf("parse zip: %v", err)
		}
		if len(b.V2Samples) > 0 {
			importV2(b.V2Samples)
		}
		if len(b.V1Samples) > 0 {
			importV1(b.V1Samples)
		}
		healthAll = append(healthAll, b.Health...)
		queuesAll = append(queuesAll, b.Queues...)
	}

	if *v2File != "" {
		f, err := os.Open(*v2File)
		if err != nil {
			log.Fatalf("open v2: %v", err)
		}
		rows, err := source.ParseV2InterfacesCSV(f, *sourceName, false)
		_ = f.Close()
		if err != nil {
			log.Fatalf("parse v2: %v", err)
		}
		importV2(rows)
	}
	if *v1File != "" {
		f, err := os.Open(*v1File)
		if err != nil {
			log.Fatalf("open v1: %v", err)
		}
		rows, err := source.ParseV1WANCSV(f, *sourceName, false)
		_ = f.Close()
		if err != nil {
			log.Fatalf("parse v1: %v", err)
		}
		importV1(rows)
	}
	if *healthFile != "" {
		f, err := os.Open(*healthFile)
		if err != nil {
			log.Fatalf("open health: %v", err)
		}
		rows, err := source.ParseHealthCSV(f, *sourceName, "session-01", false)
		_ = f.Close()
		if err != nil {
			log.Fatalf("parse health: %v", err)
		}
		healthAll = append(healthAll, rows...)
	}
	if *queuesFile != "" {
		f, err := os.Open(*queuesFile)
		if err != nil {
			log.Fatalf("open queues: %v", err)
		}
		rows, err := source.ParseQueuesCSV(f, *sourceName, "session-01", false)
		_ = f.Close()
		if err != nil {
			log.Fatalf("parse queues: %v", err)
		}
		queuesAll = append(queuesAll, rows...)
	}

	if len(healthAll) > 0 {
		ins, skp, err := st.UpsertHealth(ctx, healthAll)
		if err != nil {
			log.Fatalf("upsert health: %v", err)
		}
		fmt.Printf("[health] source=%s inserted=%d skipped=%d\n", *sourceName, ins, skp)
	}
	if len(queuesAll) > 0 {
		computedQ := metrics.ComputeQueueDeltas(queuesAll, metrics.DefaultQueuePeriodS)
		ins, skp, err := st.UpsertQueues(ctx, computedQ)
		if err != nil {
			log.Fatalf("upsert queues: %v", err)
		}
		fmt.Printf("[queues] source=%s inserted=%d skipped=%d\n", *sourceName, ins, skp)
		_ = st.UpsertQueueMinute(ctx, metrics.ComputeQueueMinutes(computedQ))
	}
	if len(healthAll) > 0 || len(queuesAll) > 0 {
		_ = st.UpsertHealthMinute(ctx, metrics.ComputeHealthMinutes(healthAll, queuesAll))
	}

	if *t06File != "" {
		raw, err := source.ParseT06FixtureFile(*t06File)
		if err != nil {
			log.Fatalf("parse T06: %v", err)
		}
		// Strip expected_* fields before evaluating with the real rule engine!
		obs := raw.StripExpected()
		eval := rules.EvaluateUploadObservation(obs, true, time.Now().UTC().Unix())
		if eval.Incident == nil {
			log.Fatalf("T06 evaluation produced no incident")
		}
		if err := st.UpsertIncident(ctx, *eval.Incident); err != nil {
			log.Fatalf("upsert T06 incident: %v", err)
		}
		fmt.Printf("[T06 synthetic] id=%s rules=%v ratio=%.1fx notifications=%d malware_confirmed=%v\n",
			eval.Incident.ID, eval.TriggeredRules, eval.Ratio, eval.NotificationCount, eval.MalwareConfirmed)
	}
}

func runReplay(args []string) {
	fs := flag.NewFlagSet("replay", flag.ExitOnError)
	cfgFile := fs.String("config", "", "Optional config path")
	dbPath := fs.String("db", "", "SQLite DB path")
	sourceName := fs.String("source", "sample-2026-12-19", "Source name")
	sourceKind := fs.String("kind", source.KindV2Cumulative, "Source kind (v2_cumulative or v1_rate)")
	jsonOut := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgFile)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	if *dbPath != "" {
		cfg.DBPath = *dbPath
	}
	st, err := store.Open(cfg.DBPath, store.Options{})
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	samples, err := st.ListSamples(ctx, *sourceName, *sourceKind, "", false)
	if err != nil {
		log.Fatalf("list samples: %v", err)
	}
	health, _ := st.ListHealth(ctx, *sourceName, false)
	queues, _ := st.ListQueues(ctx, *sourceName, false)
	rollups, _ := st.ListMinuteRollups(ctx, *sourceName, *sourceKind, "", false)
	rep := metrics.BuildReplayReport(*sourceName, *sourceKind, false, samples, health, queues, rollups, cfg.Location)

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}

	fmt.Printf("NetMind Replay (%s / %s) %s–%s (%s)\n", rep.SourceName, rep.SourceKind, rep.StartHK, rep.EndHK, rep.Timezone)
	fmt.Printf("%-8s %-8s %12s %12s %10s %10s %10s\n", "Code", "Ifname", "Down(B)", "Up(B)", "Down(kbps)", "Up(kbps)", "UpPeak")
	for _, is := range rep.Interfaces {
		fmt.Printf("%-8s %-8s %12d %12d %10.2f %10.2f %10.2f\n",
			is.Meta.Code, is.Meta.Ifname, is.DownBytes, is.UpBytes, is.DownAvgKbps, is.UpAvgKbps, is.UpPeakKbps)
	}
	if rep.PeakSixUpWAN != nil {
		fmt.Printf("\nWAN 6-interval peak up: %s–%s (%.2f s) = %.2f kbit/s\n",
			rep.PeakSixUpWAN.StartHK, rep.PeakSixUpWAN.EndHK, rep.PeakSixUpWAN.DurationS, rep.PeakSixUpWAN.UpKbps)
	}
	if rep.PeakMinuteUpWAN != nil && rep.PeakMinuteUpWAN.UpKbps != nil {
		fmt.Printf("WAN calendar-minute (>=90%% cov) peak up: %s = %.2f kbit/s (cov=%.1f%%, est=%v)\n",
			rep.PeakMinuteUpWAN.MinuteHK, *rep.PeakMinuteUpWAN.UpKbps, rep.PeakMinuteUpWAN.CoveragePct, rep.PeakMinuteUpWAN.IsEstimated)
	}
	if rep.Health.CPUMeanPct != nil {
		fmt.Printf("Health: CPU mean=%.2f%% P95=%.2f%% maxTemp=%.2f°C minAvailMem=%.2f GiB\n",
			*rep.Health.CPUMeanPct, *rep.Health.CPUP95Pct, *rep.Health.MaxTempC, *rep.Health.MinMemAvailGiB)
	}
	for _, qi := range rep.Queues.Interfaces {
		fmt.Printf("Queue %s (%s–%s, n=%d): drops=+%d overlimits=+%d maxBacklog=%d\n",
			qi.Ifname, qi.FromHK, qi.ToHK, qi.SampleCount, qi.DropsDelta, qi.OverlimitsDelta, qi.MaxBacklogPkts)
	}
	if rep.Queues.CTMin != nil && rep.Queues.CTMax != nil {
		fmt.Printf("Conntrack: %d–%d / %d\n", *rep.Queues.CTMin, *rep.Queues.CTMax, rep.Queues.CTLimit)
	}
}

func runBackup(args []string) {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	cfgFile := fs.String("config", "", "Optional config path")
	dbPath := fs.String("db", "", "Source SQLite DB path")
	outPath := fs.String("out", "", "Destination backup file path")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgFile)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	if *dbPath != "" {
		cfg.DBPath = *dbPath
	}
	dst := *outPath
	if dst == "" {
		dst = filepath.Join(cfg.BackupDir, fmt.Sprintf("netmind-backup-%s.db", time.Now().Format("20060102-150405")))
	}
	st, err := store.Open(cfg.DBPath, store.Options{})
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer st.Close()
	if err := st.BackupTo(context.Background(), dst); err != nil {
		log.Fatalf("backup failed: %v", err)
	}
	fmt.Printf("Backup created: %s\n", dst)
}

func runVerifyBackup(args []string) {
	fs := flag.NewFlagSet("verify-backup", flag.ExitOnError)
	backupPath := fs.String("backup", "", "Path to backup .db file")
	restoreDir := fs.String("restore-dir", "", "Isolated restore directory")
	_ = fs.Parse(args)
	if *backupPath == "" {
		log.Fatal("--backup is required")
	}
	dir := *restoreDir
	if dir == "" {
		var err error
		dir, err = os.MkdirTemp("", "netmind-restore-verify-*")
		if err != nil {
			log.Fatal(err)
		}
		defer os.RemoveAll(dir)
	}
	res, err := store.VerifyBackup(context.Background(), *backupPath, dir)
	if err != nil {
		log.Fatalf("verify backup failed: %v", err)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
	if !res.IntegrityOK {
		os.Exit(1)
	}
}
