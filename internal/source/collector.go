package source

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"netmind/internal/store"
)

// CollectOptions configures a manual, read-only, single-session SSH collection run.
// Web service NEVER invokes this or holds admin SSH credentials.
type CollectOptions struct {
	Host        string // SSH target, e.g. "192.168.1.1" or SSH config alias
	User        string // e.g. "root" (or restricted netmind collector user)
	Port        int    // default 22
	Identity    string // optional explicit private key path (only passed to ssh CLI, never logged)
	SourceName  string // dataset name, e.g. "live-20261219-2030"
	IntervalSec int    // default 10
	QueueEvery  int    // collect queue/ct every N ticks, default 3 (30s)
	Count       int    // number of samples (0 = until Ctrl+C / Duration)
	Duration    time.Duration
	Ifaces      []string // default: eth0, eth1.50, eth1.20, eth1.60, br-lan
	OutDir      string   // optional CSV output directory
	SSHBin      string   // default "ssh"
}

func (o *CollectOptions) normalize() {
	if o.Port <= 0 {
		o.Port = 22
	}
	if o.IntervalSec <= 0 {
		o.IntervalSec = 10
	}
	if o.QueueEvery <= 0 {
		o.QueueEvery = 3
	}
	if len(o.Ifaces) == 0 {
		o.Ifaces = []string{"eth0", "eth1.50", "eth1.20", "eth1.60", "br-lan"}
	}
	if o.SSHBin == "" {
		o.SSHBin = "ssh"
	}
	if o.SourceName == "" {
		o.SourceName = "live-" + time.Now().Format("20060102-150405")
	}
}

// RemoteReadOnlyScript builds the single-session POSIX sh script executed read-only on R4S.
// Never writes to router storage, never modifies config/sysctl/nft, uses `cat` (not BusyBox `read`)
// for nf_conntrack_count per NetMind-R4S-plan.md Section 3.2.
func RemoteReadOnlyScript(opts CollectOptions) string {
	opts.normalize()
	// Validate interface names strictly against allowlist charset before embedding.
	var safeIfaces []string
	for _, ifc := range opts.Ifaces {
		clean := strings.TrimSpace(ifc)
		if isSafeIfaceName(clean) {
			safeIfaces = append(safeIfaces, clean)
		}
	}
	ifaceList := strings.Join(safeIfaces, " ")
	maxCount := opts.Count
	if maxCount < 0 {
		maxCount = 0
	}

	return fmt.Sprintf(`sh -c '
set -u
BID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)
echo "BOOT|$BID"
I=0
MAX=%d
INTERVAL=%d
QEVERY=%d
IFACES="%s"
while [ "$MAX" -eq 0 ] || [ "$I" -lt "$MAX" ]; do
  NOW=$(date +%%s)
  UP=$(awk "{print \$1}" /proc/uptime)
  CPU=$(awk "NR==1 {print \$2,\$3,\$4,\$5,\$6,\$7,\$8,\$9}" /proc/stat)
  MEM=$(awk "/^MemAvailable:/ {print \$2; exit}" /proc/meminfo)
  TEMP=$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo "")
  echo "HEALTH|$NOW|$UP|$CPU|$MEM|$TEMP"
  awk -v now="$NOW" -v up="$UP" -v list="$IFACES" "
    BEGIN { n=split(list, a, \" \"); for(i=1;i<=n;i++) want[a[i]]=1 }
    NR>2 {
      gsub(/:/, \"\", \$1)
      if (\$1 in want) printf \"IFACE|%%s|%%s|%%s|%%s|%%s\n\", now, up, \$1, \$2, \$10
    }
  " /proc/net/dev
  if [ $((I %% QEVERY)) -eq 0 ]; then
    CT=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo "")
    tc -s qdisc show 2>/dev/null | awk -v now="$NOW" -v up="$UP" -v ct="$CT" "
      /^qdisc cake / {
        if (dev != \"\") printf \"QUEUE|%%s|%%s|%%s|%%s|%%s|%%s|%%s|%%s|%%s\n\", now, up, ct, dev, hdl, sent, drop, over, back
        hdl=\$3; dev=\$5; sent=0; drop=0; over=0; back=0; next
      }
      /^qdisc / {
        if (dev != \"\") { printf \"QUEUE|%%s|%%s|%%s|%%s|%%s|%%s|%%s|%%s|%%s\n\", now, up, ct, dev, hdl, sent, drop, over, back; dev=\"\" }
        next
      }
      dev != \"\" && /Sent / {
        for(i=1;i<=NF;i++) {
          if (\$i==\"Sent\") sent=\$(i+1)
          if (\$i==\"dropped\") { v=\$(i+1); gsub(/,/,\"\",v); drop=v }
          if (\$i==\"overlimits\") over=\$(i+1)
        }
      }
      dev != \"\" && /backlog / {
        for(i=1;i<=NF;i++) {
          if (\$i==\"backlog\") {
            v=\$(i+2); gsub(/p/,\"\",v); back=v
          }
        }
      }
      END {
        if (dev != \"\") printf \"QUEUE|%%s|%%s|%%s|%%s|%%s|%%s|%%s|%%s|%%s\n\", now, up, ct, dev, hdl, sent, drop, over, back
      }
    "
  fi
  I=$((I+1))
  if [ "$MAX" -eq 0 ] || [ "$I" -lt "$MAX" ]; then
    sleep "$INTERVAL"
  fi
done
'`, maxCount, opts.IntervalSec, opts.QueueEvery, ifaceList)
}

func isSafeIfaceName(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

type CollectCallbacks struct {
	OnSample func(store.SampleRow)
	OnHealth func(store.HealthRow)
	OnQueue  func(store.QueueRow)
}

type CollectStats struct {
	BootSession string `json:"boot_session"`
	Samples     int    `json:"samples"`
	HealthRows  int    `json:"health_rows"`
	QueueRows   int    `json:"queue_rows"`
}

// ParseCollectStream parses tagged lines emitted by RemoteReadOnlyScript.
// Computes /proc/stat CPU busy percentage across the first 8 CPU fields (idle + iowait = non-busy).
func ParseCollectStream(ctx context.Context, r io.Reader, sourceName string, cb CollectCallbacks) (CollectStats, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)

	stats := CollectStats{BootSession: "session-live"}
	var prevCPU []int64

	for sc.Scan() {
		if ctx.Err() != nil {
			break
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		parts := strings.Split(line, "|")
		switch parts[0] {
		case "BOOT":
			if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
				// Replace raw boot UUID with short deterministic session code (never expose raw boot_id).
				sum := sha256.Sum256([]byte(strings.TrimSpace(parts[1])))
				stats.BootSession = "boot-" + hex.EncodeToString(sum[:4])
			}
		case "IFACE":
			if len(parts) < 6 {
				continue
			}
			unixS, err1 := strconv.ParseInt(parts[1], 10, 64)
			uptimeS, err2 := strconv.ParseFloat(parts[2], 64)
			ifname := strings.TrimSpace(parts[3])
			rx, err3 := strconv.ParseInt(parts[4], 10, 64)
			tx, err4 := strconv.ParseInt(parts[5], 10, 64)
			if err1 != nil || err2 != nil || err3 != nil || err4 != nil || ifname == "" {
				continue
			}
			rxC, txC := rx, tx
			row := store.SampleRow{
				SourceName:  sourceName,
				SourceKind:  KindV2Cumulative,
				BootID:      stats.BootSession,
				Ifname:      ifname,
				UnixS:       unixS,
				UptimeS:     uptimeS,
				RxBytes:     &rxC,
				TxBytes:     &txC,
				IsSynthetic: false,
			}
			stats.Samples++
			if cb.OnSample != nil {
				cb.OnSample(row)
			}
		case "HEALTH":
			if len(parts) < 6 {
				continue
			}
			unixS, err1 := strconv.ParseInt(parts[1], 10, 64)
			uptimeS, err2 := strconv.ParseFloat(parts[2], 64)
			if err1 != nil || err2 != nil {
				continue
			}
			var cpuPct *float64
			cpuFields := strings.Fields(parts[3])
			if len(cpuFields) >= 8 {
				cur := make([]int64, 8)
				ok := true
				for i := 0; i < 8; i++ {
					v, err := strconv.ParseInt(cpuFields[i], 10, 64)
					if err != nil {
						ok = false
						break
					}
					cur[i] = v
				}
				if ok {
					if len(prevCPU) == 8 {
						var total int64
						for i := 0; i < 8; i++ {
							d := cur[i] - prevCPU[i]
							if d < 0 {
								total = 0
								break
							}
							total += d
						}
						if total > 0 {
							idleIO := (cur[3] - prevCPU[3]) + (cur[4] - prevCPU[4])
							busy := math.Round((100.0*(1.0-float64(idleIO)/float64(total)))*10000) / 10000
							cpuPct = &busy
						}
					}
					prevCPU = cur
				}
			}
			var memPtr, tempPtr *int64
			if v, err := strconv.ParseInt(strings.TrimSpace(parts[4]), 10, 64); err == nil {
				memPtr = &v
			}
			if v, err := strconv.ParseInt(strings.TrimSpace(parts[5]), 10, 64); err == nil {
				tempPtr = &v
			}
			row := store.HealthRow{
				SourceName:      sourceName,
				BootID:          stats.BootSession,
				UnixS:           unixS,
				UptimeS:         uptimeS,
				CPUBusyPct:      cpuPct,
				MemAvailableKiB: memPtr,
				CPUMilliC:       tempPtr,
				IsSynthetic:     false,
			}
			stats.HealthRows++
			if cb.OnHealth != nil {
				cb.OnHealth(row)
			}
		case "QUEUE":
			if len(parts) < 10 {
				continue
			}
			unixS, err1 := strconv.ParseInt(parts[1], 10, 64)
			uptimeS, err2 := strconv.ParseFloat(parts[2], 64)
			if err1 != nil || err2 != nil {
				continue
			}
			var ctPtr *int64
			if v, err := strconv.ParseInt(strings.TrimSpace(parts[3]), 10, 64); err == nil {
				ctPtr = &v
			}
			ifname := strings.TrimSpace(parts[4])
			handle := strings.TrimSpace(parts[5])
			sent, err3 := strconv.ParseInt(strings.TrimSpace(parts[6]), 10, 64)
			drop, err4 := strconv.ParseInt(strings.TrimSpace(parts[7]), 10, 64)
			over, err5 := strconv.ParseInt(strings.TrimSpace(parts[8]), 10, 64)
			back, err6 := strconv.ParseInt(strings.TrimSpace(parts[9]), 10, 64)
			if err3 != nil || err4 != nil || err5 != nil || err6 != nil || ifname == "" {
				continue
			}
			row := store.QueueRow{
				SourceName:  sourceName,
				BootID:      stats.BootSession,
				UnixS:       unixS,
				UptimeS:     uptimeS,
				CTCount:     ctPtr,
				Ifname:      ifname,
				Handle:      handle,
				SentBytes:   sent,
				Dropped:     drop,
				Overlimits:  over,
				BacklogPkts: back,
				IsSynthetic: false,
			}
			stats.QueueRows++
			if cb.OnQueue != nil {
				cb.OnQueue(row)
			}
		}
	}
	return stats, sc.Err()
}

// RunSSHCollect executes a single stoppable read-only SSH collection session.
func RunSSHCollect(ctx context.Context, opts CollectOptions, cb CollectCallbacks) (CollectStats, error) {
	opts.normalize()
	if opts.Host == "" {
		return CollectStats{}, fmt.Errorf("missing SSH host")
	}
	if opts.Duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Duration)
		defer cancel()
	}

	target := opts.Host
	if opts.User != "" {
		target = opts.User + "@" + opts.Host
	}
	args := []string{
		"-T",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "ForwardAgent=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "ConnectTimeout=10",
		"-p", strconv.Itoa(opts.Port),
	}
	if opts.Identity != "" {
		args = append(args, "-i", opts.Identity)
	}
	args = append(args, target, RemoteReadOnlyScript(opts))

	cmd := exec.CommandContext(ctx, opts.SSHBin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return CollectStats{}, err
	}
	var stderrBuf strings.Builder
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return CollectStats{}, fmt.Errorf("start ssh: %w", err)
	}

	var csvOut *csvSink
	if opts.OutDir != "" {
		csvOut, err = newCSVSink(opts.OutDir, opts.SourceName)
		if err != nil {
			_ = cmd.Process.Kill()
			return CollectStats{}, err
		}
		defer csvOut.Close()
	}

	wrapped := CollectCallbacks{
		OnSample: func(r store.SampleRow) {
			if csvOut != nil {
				csvOut.WriteSample(r)
			}
			if cb.OnSample != nil {
				cb.OnSample(r)
			}
		},
		OnHealth: func(r store.HealthRow) {
			if csvOut != nil {
				csvOut.WriteHealth(r)
			}
			if cb.OnHealth != nil {
				cb.OnHealth(r)
			}
		},
		OnQueue: func(r store.QueueRow) {
			if csvOut != nil {
				csvOut.WriteQueue(r)
			}
			if cb.OnQueue != nil {
				cb.OnQueue(r)
			}
		},
	}

	stats, parseErr := ParseCollectStream(ctx, stdout, opts.SourceName, wrapped)
	waitErr := cmd.Wait()
	if parseErr != nil {
		return stats, parseErr
	}
	if waitErr != nil && ctx.Err() == nil {
		errMsg := strings.TrimSpace(stderrBuf.String())
		if errMsg != "" {
			return stats, fmt.Errorf("ssh exited: %w (%s)", waitErr, errMsg)
		}
		return stats, fmt.Errorf("ssh exited: %w", waitErr)
	}
	return stats, nil
}

type csvSink struct {
	ifFile, hFile, qFile *os.File
	ifW, hW, qW          *csv.Writer
}

func newCSVSink(dir, prefix string) (*csvSink, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	open := func(name string, header []string) (*os.File, *csv.Writer, error) {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			return nil, nil, err
		}
		w := csv.NewWriter(f)
		if err := w.Write(header); err != nil {
			_ = f.Close()
			return nil, nil, err
		}
		w.Flush()
		return f, w, nil
	}
	f1, w1, err := open(prefix+"-interfaces-v2.csv", []string{"unix_s", "uptime_s", "boot_id", "ifname", "rx_bytes", "tx_bytes"})
	if err != nil {
		return nil, err
	}
	f2, w2, err := open(prefix+"-health.csv", []string{"unix_s", "uptime_s", "cpu_busy_pct", "mem_available_kib", "cpu_millic"})
	if err != nil {
		_ = f1.Close()
		return nil, err
	}
	f3, w3, err := open(prefix+"-queues.csv", []string{"unix_s", "uptime_s", "ct", "ifname", "handle", "sent_bytes", "dropped", "overlimits", "backlog_pkts"})
	if err != nil {
		_ = f1.Close()
		_ = f2.Close()
		return nil, err
	}
	return &csvSink{ifFile: f1, hFile: f2, qFile: f3, ifW: w1, hW: w2, qW: w3}, nil
}

func (c *csvSink) WriteSample(r store.SampleRow) {
	if r.RxBytes == nil || r.TxBytes == nil {
		return
	}
	_ = c.ifW.Write([]string{
		strconv.FormatInt(r.UnixS, 10),
		fmt.Sprintf("%.2f", r.UptimeS),
		r.BootID,
		r.Ifname,
		strconv.FormatInt(*r.RxBytes, 10),
		strconv.FormatInt(*r.TxBytes, 10),
	})
	c.ifW.Flush()
}

func (c *csvSink) WriteHealth(r store.HealthRow) {
	cpu := ""
	if r.CPUBusyPct != nil {
		cpu = fmt.Sprintf("%.4f", *r.CPUBusyPct)
	}
	mem := ""
	if r.MemAvailableKiB != nil {
		mem = strconv.FormatInt(*r.MemAvailableKiB, 10)
	}
	temp := ""
	if r.CPUMilliC != nil {
		temp = strconv.FormatInt(*r.CPUMilliC, 10)
	}
	_ = c.hW.Write([]string{
		strconv.FormatInt(r.UnixS, 10),
		fmt.Sprintf("%.2f", r.UptimeS),
		cpu, mem, temp,
	})
	c.hW.Flush()
}

func (c *csvSink) WriteQueue(r store.QueueRow) {
	ct := ""
	if r.CTCount != nil {
		ct = strconv.FormatInt(*r.CTCount, 10)
	}
	_ = c.qW.Write([]string{
		strconv.FormatInt(r.UnixS, 10),
		fmt.Sprintf("%.2f", r.UptimeS),
		ct,
		r.Ifname,
		r.Handle,
		strconv.FormatInt(r.SentBytes, 10),
		strconv.FormatInt(r.Dropped, 10),
		strconv.FormatInt(r.Overlimits, 10),
		strconv.FormatInt(r.BacklogPkts, 10),
	})
	c.qW.Flush()
}

func (c *csvSink) Close() {
	if c == nil {
		return
	}
	c.ifW.Flush()
	c.hW.Flush()
	c.qW.Flush()
	_ = c.ifFile.Close()
	_ = c.hFile.Close()
	_ = c.qFile.Close()
}
