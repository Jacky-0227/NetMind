package daemon

import (
	"context"
	"netmind/internal/store"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func (d *Daemon) audit(ctx context.Context, st *store.Store, now int64) error {
	if !d.cfg.Collector.Enabled {
		return nil
	}
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	d.mu.RLock()
	snap := d.obs.snapshot
	d.mu.RUnlock()
	fresh := snap.Stamp <= now && snap.Stamp > now-90
	a := store.AuditPoint{Stamp: now, Run: d.startedAt.Unix(), Sectors: -1, Boot: strings.TrimSpace(string(boot)), Core: fresh && snap.Core, AP: fresh && snap.AP, Observer: fresh, Services: fresh && snap.Services}
	a.DNS, a.Fake, a.Cooling, a.OOM, a.Ping = -1, -1, -1, -1, -1
	if fresh {
		a.Cooling = snap.Cooling
		a.OOM = snap.OOM
		if snap.Reference > now-360 && snap.Reference <= now {
			a.DNS = snap.DNS
			a.Fake = snap.FakeDNS
			a.Ping = snap.GatewayMS
		}
	}
	if rss := readSelfRSSMiB(); rss != nil {
		a.RSS = *rss
	}
	data, _ := os.ReadFile("/proc/diskstats")
	dev := filepath.Base(st.DiskHealth().MountDevice)
	for _, l := range strings.Split(string(data), "\n") {
		f := strings.Fields(l)
		if len(f) > 9 && f[2] == dev {
			if n, e := strconv.ParseInt(f[9], 10, 64); e == nil {
				a.Sectors = n
			}
			break
		}
	}
	if err := st.SaveAudit(ctx, a); err != nil {
		return err
	}
	if ctx.Err() == nil && d.cfg.BackupDir != "" {
		// Never wait indefinitely on an SD card during maintenance.
		bounded, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		err := st.DailySnapshot(bounded, d.cfg.BackupDir, now)
		d.mu.Lock()
		d.snapshotFailed = err != nil
		d.mu.Unlock()
	}
	return nil
}
func (d *Daemon) backupStatus() map[string]any {
	d.mu.RLock()
	failed := d.snapshotFailed
	d.mu.RUnlock()
	v := map[string]any{"failed": failed}
	if st, e := os.Stat(filepath.Join(d.cfg.BackupDir, "daily.db")); e == nil {
		v["stamp"] = st.ModTime().Unix()
		v["bytes"] = st.Size()
	}
	return v
}
