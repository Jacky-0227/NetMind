package source_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"netmind/internal/source"
)

func TestNativeCollectorProcAndTC(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("proc/sys/kernel/random/boot_id", "12345678-1234-1234-1234-123456789abc\n")
	mustWrite("proc/uptime", "316407.49 1872253.00\n")
	mustWrite("proc/net/dev", `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0
  eth0: 16407435462 100 0 0 0 0 0 0 1877667736 100 0 0 0 0 0 0
eth1.50: 1784385504 100 0 0 0 0 0 0 15673742613 100 0 0 0 0 0 0
`)
	mustWrite("proc/stat", "cpu  100 0 50 1000 50 0 0 0 0 0\n")
	mustWrite("proc/meminfo", "MemTotal:        3924324 kB\nMemAvailable:    3679912 kB\n")
	mustWrite("sys/class/thermal/thermal_zone0/temp", "35625\n")
	mustWrite("sys/class/thermal/thermal_zone1/temp", "36250\n")
	mustWrite("proc/sys/net/netfilter/nf_conntrack_count", "591\n")
	mustWrite("proc/sys/net/netfilter/nf_conntrack_max", "65535\n")

	c := source.NewNativeCollector(root, "tc", []string{"eth0", "eth1.50"}, []string{"eth0", "eth1"}, "r4s-live")
	c.TCOutputFn = func(ctx context.Context) (string, error) {
		return `qdisc cake 8001: dev eth0 root refcnt 9 bandwidth 58Mbit diffserv4 dual-srchost nat
 Sent 1877870700 bytes 100 pkt (dropped 265, overlimits 2138780 requeues 0)
 backlog 0b 0p requeues 0
qdisc cake 8002: dev eth1 root refcnt 2 bandwidth 750Mbit diffserv4 dual-dsthost nat
 Sent 16595989074 bytes 100 pkt (dropped 0, overlimits 6084586 requeues 0)
 backlog 1500b 2p requeues 0
`, nil
	}

	ifaces, _, up, err := c.SampleInterfaces()
	if err != nil || len(ifaces) != 2 || up != 316407.49 {
		t.Fatalf("SampleInterfaces got len=%d up=%.2f err=%v", len(ifaces), up, err)
	}

	// First health reading has nil CPU (baseline), second computes delta
	h1, err := c.SampleHealth()
	if err != nil || h1.CPUBusyPct != nil || *h1.MemAvailableKiB != 3679912 || *h1.CPUMilliC != 36250 {
		t.Fatalf("h1 mismatch: %+v err=%v", h1, err)
	}
	mustWrite("proc/stat", "cpu  120 0 60 1160 60 0 0 0 0 0\n") // delta total=200, busy=30 -> 15.0%
	h2, err := c.SampleHealth()
	if err != nil || h2.CPUBusyPct == nil || *h2.CPUBusyPct != 15.0 {
		t.Fatalf("h2 CPU delta expected 15.0, got %+v err=%v", h2.CPUBusyPct, err)
	}

	qRows, ct, ctMax, err := c.SampleQueues(context.Background())
	if err != nil || len(qRows) != 2 || ct == nil || *ct != 591 || ctMax != 65535 {
		t.Fatalf("SampleQueues mismatch: len=%d ct=%v max=%d err=%v", len(qRows), ct, ctMax, err)
	}
	if qRows[0].Handle != "8001:" || qRows[0].Dropped != 265 || qRows[0].Overlimits != 2138780 {
		t.Fatalf("eth0 cake parse mismatch: %+v", qRows[0])
	}
	if qRows[1].Handle != "8002:" || qRows[1].BacklogPkts != 2 {
		t.Fatalf("eth1 cake parse mismatch: %+v", qRows[1])
	}
}
