package source

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"netmind/internal/store"
)

// NativeCollector reads Linux kernel counters directly on R4S under an unprivileged account
// (no SSH, no root required for /proc, /sys thermal, nf_conntrack_count, or `tc -s qdisc show`).
type NativeCollector struct {
	ProcRoot    string // default "/" (mockable in unit tests)
	TCBin       string // default "tc"
	Ifaces      []string
	QueueIfaces []string
	SourceName  string

	// Optional test override for `tc -s qdisc show` output.
	TCOutputFn func(ctx context.Context) (string, error)
	NowFn      func() time.Time

	prevCPU []int64
}

func NewNativeCollector(procRoot, tcBin string, ifaces, queueIfaces []string, sourceName string) *NativeCollector {
	if procRoot == "" {
		procRoot = "/"
	}
	if tcBin == "" {
		if p, err := exec.LookPath("tc"); err == nil {
			tcBin = p
		} else if _, err := os.Stat("/sbin/tc"); err == nil {
			tcBin = "/sbin/tc"
		} else {
			tcBin = "tc"
		}
	}
	if len(ifaces) == 0 {
		ifaces = []string{"eth0", "eth1.20", "eth1.50", "eth1.60", "br-lan"}
	}
	if len(queueIfaces) == 0 {
		queueIfaces = []string{"eth0", "eth1"}
	}
	if sourceName == "" {
		sourceName = "r4s-live"
	}
	return &NativeCollector{
		ProcRoot:    procRoot,
		TCBin:       tcBin,
		Ifaces:      ifaces,
		QueueIfaces: queueIfaces,
		SourceName:  sourceName,
		NowFn:       time.Now,
	}
}

func (c *NativeCollector) path(elem ...string) string {
	all := append([]string{c.ProcRoot}, elem...)
	return filepath.Join(all...)
}

// ReadBootSession hashes /proc/sys/kernel/random/boot_id to a short deterministic session code.
func (c *NativeCollector) ReadBootSession() string {
	raw, err := os.ReadFile(c.path("proc", "sys", "kernel", "random", "boot_id"))
	if err != nil {
		return "boot-unknown"
	}
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return "boot-unknown"
	}
	sum := sha256.Sum256([]byte(s))
	return "boot-" + hex.EncodeToString(sum[:4])
}

func (c *NativeCollector) ReadUptime() (float64, error) {
	raw, err := os.ReadFile(c.path("proc", "uptime"))
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0, fmt.Errorf("empty /proc/uptime")
	}
	return strconv.ParseFloat(fields[0], 64)
}

// SampleInterfaces reads /proc/net/dev once for all configured interfaces.
func (c *NativeCollector) SampleInterfaces() ([]store.SampleRow, int64, float64, error) {
	nowS := c.NowFn().UTC().Unix()
	uptimeS, err := c.ReadUptime()
	if err != nil {
		return nil, nowS, 0, fmt.Errorf("read uptime: %w", err)
	}
	bootID := c.ReadBootSession()

	raw, err := os.ReadFile(c.path("proc", "net", "dev"))
	if err != nil {
		return nil, nowS, uptimeS, fmt.Errorf("read /proc/net/dev: %w", err)
	}
	want := make(map[string]bool, len(c.Ifaces))
	for _, ifc := range c.Ifaces {
		want[ifc] = true
	}

	var rows []store.SampleRow
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if lineNo <= 2 {
			continue
		}
		line := strings.TrimSpace(sc.Text())
		ifacePart, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		ifname := strings.TrimSpace(ifacePart)
		if !want[ifname] {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 10 {
			continue
		}
		rx, err1 := strconv.ParseInt(fields[0], 10, 64)
		tx, err2 := strconv.ParseInt(fields[8], 10, 64)
		if err1 != nil || err2 != nil || rx < 0 || tx < 0 {
			continue
		}
		rxC, txC := rx, tx
		rows = append(rows, store.SampleRow{
			SourceName:  c.SourceName,
			SourceKind:  KindV2Cumulative,
			BootID:      bootID,
			Ifname:      ifname,
			UnixS:       nowS,
			UptimeS:     uptimeS,
			RxBytes:     &rxC,
			TxBytes:     &txC,
			IsSynthetic: false,
		})
	}
	return rows, nowS, uptimeS, nil
}

// SampleHealth reads /proc/stat (first 8 CPU jiffies), /proc/meminfo (MemAvailable),
// and /sys/class/thermal/thermal_zone*/temp (millidegree C).
func (c *NativeCollector) SampleHealth() (store.HealthRow, error) {
	nowS := c.NowFn().UTC().Unix()
	uptimeS, err := c.ReadUptime()
	if err != nil {
		return store.HealthRow{}, err
	}
	row := store.HealthRow{
		SourceName:  c.SourceName,
		BootID:      c.ReadBootSession(),
		UnixS:       nowS,
		UptimeS:     uptimeS,
		IsSynthetic: false,
	}

	// /proc/stat CPU busy %
	if raw, err := os.ReadFile(c.path("proc", "stat")); err == nil {
		if firstLine, _, _ := strings.Cut(string(raw), "\n"); strings.HasPrefix(firstLine, "cpu ") {
			fields := strings.Fields(firstLine)
			if len(fields) >= 9 {
				cur := make([]int64, 8)
				ok := true
				for i := 0; i < 8; i++ {
					v, err := strconv.ParseInt(fields[i+1], 10, 64)
					if err != nil {
						ok = false
						break
					}
					cur[i] = v
				}
				if ok {
					if len(c.prevCPU) == 8 {
						var total int64
						for i := 0; i < 8; i++ {
							d := cur[i] - c.prevCPU[i]
							if d < 0 {
								total = 0
								break
							}
							total += d
						}
						if total > 0 {
							idleIO := (cur[3] - c.prevCPU[3]) + (cur[4] - c.prevCPU[4])
							busy := math.Round((100.0*(1.0-float64(idleIO)/float64(total)))*10000) / 10000
							row.CPUBusyPct = &busy
						}
					}
					c.prevCPU = cur
				}
			}
		}
	}

	// /proc/meminfo MemTotal & MemAvailable
	if raw, err := os.ReadFile(c.path("proc", "meminfo")); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(raw)))
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "MemTotal:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil && v > 0 {
						row.MemTotalKiB = &v
					}
				}
			} else if strings.HasPrefix(line, "MemAvailable:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil && v >= 0 {
						row.MemAvailableKiB = &v
					}
				}
			}
			if row.MemTotalKiB != nil && row.MemAvailableKiB != nil {
				break
			}
		}
	}

	// /sys/class/thermal/thermal_zone*/temp (choose cpu-thermal or max valid zone)
	if temp, ok := c.readMaxThermalMilliC(); ok {
		row.CPUMilliC = &temp
	}
	return row, nil
}

func (c *NativeCollector) readMaxThermalMilliC() (int64, bool) {
	matches, err := filepath.Glob(c.path("sys", "class", "thermal", "thermal_zone*", "temp"))
	if err != nil || len(matches) == 0 {
		return 0, false
	}
	var best int64
	found := false
	for _, p := range matches {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil || v <= 0 {
			continue
		}
		if !found || v > best {
			best = v
			found = true
		}
	}
	return best, found
}

// ReadConntrack reads nf_conntrack_count & nf_conntrack_max via full-file read
// (never BusyBox `read` which truncated to 1 digit!).
func (c *NativeCollector) ReadConntrack() (count *int64, maxVal int64) {
	maxVal = 65535
	if raw, err := os.ReadFile(c.path("proc", "sys", "net", "netfilter", "nf_conntrack_count")); err == nil {
		if v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); err == nil && v >= 0 {
			count = &v
		}
	}
	if raw, err := os.ReadFile(c.path("proc", "sys", "net", "netfilter", "nf_conntrack_max")); err == nil {
		if v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); err == nil && v > 0 {
			maxVal = v
		}
	}
	return count, maxVal
}

// SampleQueues reads `tc -s qdisc show` and conntrack count for configured CAKE interfaces (eth0, eth1).
func (c *NativeCollector) SampleQueues(ctx context.Context) ([]store.QueueRow, *int64, int64, error) {
	nowS := c.NowFn().UTC().Unix()
	uptimeS, err := c.ReadUptime()
	if err != nil {
		return nil, nil, 65535, err
	}
	bootID := c.ReadBootSession()
	ctCount, ctMax := c.ReadConntrack()

	var tcText string
	if c.TCOutputFn != nil {
		tcText, err = c.TCOutputFn(ctx)
	} else {
		tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		out, runErr := exec.CommandContext(tctx, c.TCBin, "-s", "qdisc", "show").Output()
		tcText, err = string(out), runErr
	}
	if err != nil {
		return nil, ctCount, ctMax, fmt.Errorf("tc -s qdisc show: %w", err)
	}

	rows := ParseTCQdiscOutput(tcText, c.SourceName, bootID, nowS, uptimeS, ctCount, c.QueueIfaces)
	return rows, ctCount, ctMax, nil
}

// ParseTCQdiscOutput extracts CAKE qdisc handle, sent_bytes, dropped, overlimits, and backlog_pkts.
func ParseTCQdiscOutput(output, sourceName, bootID string, unixS int64, uptimeS float64, ctCount *int64, wantIfaces []string) []store.QueueRow {
	want := map[string]bool{}
	for _, ifc := range wantIfaces {
		want[ifc] = true
	}

	var out []store.QueueRow
	var cur *store.QueueRow
	flush := func() {
		if cur != nil && (len(want) == 0 || want[cur.Ifname]) {
			out = append(out, *cur)
		}
		cur = nil
	}

	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "qdisc ") {
			flush()
			fields := strings.Fields(line)
			// Example: qdisc cake 8001: dev eth0 root refcnt 9 bandwidth 58Mbit ...
			if len(fields) >= 5 && fields[1] == "cake" && fields[3] == "dev" {
				cur = &store.QueueRow{
					SourceName:  sourceName,
					BootID:      bootID,
					UnixS:       unixS,
					UptimeS:     uptimeS,
					CTCount:     ctCount,
					Ifname:      fields[4],
					Handle:      fields[2],
					IsSynthetic: false,
				}
			}
			continue
		}
		if cur == nil {
			continue
		}
		if strings.HasPrefix(line, "Sent ") {
			// Example: Sent 1877870700 bytes 3123456 pkt (dropped 265, overlimits 2138780 requeues 0)
			fields := strings.Fields(line)
			for i := 0; i < len(fields)-1; i++ {
				tok := strings.Trim(fields[i], "(),")
				valStr := strings.Trim(fields[i+1], "(),")
				switch tok {
				case "Sent":
					if v, err := strconv.ParseInt(valStr, 10, 64); err == nil {
						cur.SentBytes = v
					}
				case "dropped":
					if v, err := strconv.ParseInt(valStr, 10, 64); err == nil {
						cur.Dropped = v
					}
				case "overlimits":
					if v, err := strconv.ParseInt(valStr, 10, 64); err == nil {
						cur.Overlimits = v
					}
				}
			}
		} else if strings.HasPrefix(line, "backlog ") {
			// Example: backlog 0b 0p requeues 0
			fields := strings.Fields(line)
			for i := 0; i < len(fields); i++ {
				if strings.HasSuffix(fields[i], "p") && i > 0 {
					numStr := strings.TrimSuffix(fields[i], "p")
					if v, err := strconv.ParseInt(numStr, 10, 64); err == nil {
						cur.BacklogPkts = v
						break
					}
				}
			}
		}
	}
	flush()
	return out
}
