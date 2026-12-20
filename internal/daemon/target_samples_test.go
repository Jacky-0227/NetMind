package daemon

import (
	"context"
	"fmt"
	"netmind/internal/config"
	"netmind/internal/identity"
	"netmind/internal/store"
	"netmind/internal/threat"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCounterAndTiming(t *testing.T) {
	var m targetSample
	flow := identity.TargetFlow{Hits: 1, TxBytes: 10000, RxBytes: 20}
	for i := int64(1); i <= 1500; i++ {
		m.observe(flow, 1000+i*10, false)
	}
	if m.starts != 1 || m.tx != 10000 || m.periodic() {
		t.Fatal("long-lived connection miscounted", m)
	}
	flow.TxBytes += 77
	if v := m.observe(flow, 16010, false); v.TxBytes != 77 || v.Hits != 0 {
		t.Fatal("delta", v)
	}
	for i := int64(1); i <= 7; i++ {
		m.observe(flow, 16010+i*1000, false)
	}
	if !m.periodic() {
		t.Fatal("missed periodic reconnection")
	}
	m.times[2] += 400
	if m.periodic() {
		t.Fatal("irregular classified as regular")
	}
}
func TestBurstAndProxy(t *testing.T) {
	var list []burstAddress
	for i := 0; i < 50; i++ {
		var fire bool
		list, fire = trackBurst(list, store.DeviceTarget{DstIP: "8.8.8.8", DstPort: i + 1}, 100, "DIRECT")
		if fire || len(list) > 1 {
			t.Fatal("ports were counted as servers")
		}
	}
	list = nil
	for i := 0; i < 20; i++ {
		var fire bool
		list, fire = trackBurst(list, store.DeviceTarget{DstIP: fmt.Sprintf("9.9.9.%d", i), DstPort: 443}, 101, "DIRECT")
		if fire {
			t.Fatal("web burst alone shouldn't page")
		}
	}
	for i := 1; i <= 3; i++ {
		var fire bool
		list, fire = trackBurst(list, store.DeviceTarget{DstIP: fmt.Sprintf("8.8.8.%d", i), DstPort: 2345}, 101, "DIRECT")
		if (i == 3) != fire {
			t.Fatal("corroboration threshold", i)
		}
	}
	if burstNeedsConfirmation("Proxy", list) {
		t.Fatal("direct traffic classified as proxy")
	}
	for _, route := range []string{"", "PROXY", "MIXED"} {
		list[1].Route = route
		if !burstNeedsConfirmation("Proxy", list) {
			t.Fatal("insufficient proxy evidence")
		}
	}
}

func TestProxyBurstNeedsEvidenceButThreatMatchStillAlerts(t *testing.T) {
	ctx := context.Background()
	for _, route := range []string{"DIRECT", "PROXY", ""} {
		t.Run("route_"+route, func(t *testing.T) {
			st, err := store.Open(":memory:", store.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "feodotracker.txt"), []byte("203.0.113.99\n"), 0600); err != nil {
				t.Fatal(err)
			}
			d := &Daemon{st: st, cfg: config.Default(), intel: threat.NewEngine(dir)}
			now := time.Now().Unix()
			d.processDeviceTargets(ctx, identity.Snapshot{}, now-30)
			dev := identity.Device{Known: true, ID: "aabbccddeeff", Zone: "Proxy"}
			for i := 1; i <= 17; i++ {
				dev.Targets = append(dev.Targets, identity.TargetFlow{DstIP: fmt.Sprintf("203.0.113.%d", i), DstPort: 9800, Hits: 1, Route: route, Proto: "TCP"})
			}
			d.processDeviceTargets(ctx, identity.Snapshot{Devices: []identity.Device{dev}}, now)
			events, e := st.ListIncidents(ctx, nil)
			if e != nil {
				t.Fatal(e)
			}
			if route == "DIRECT" {
				if len(events) != 1 || events[0].RuleID != "D04" {
					t.Fatal("expected burst")
				}
			} else if len(events) != 0 {
				t.Fatal("unconfirmed proxy burst")
			}
			dev.Targets = []identity.TargetFlow{{DstIP: "203.0.113.99", Host: "example.dewu.com", DstPort: 443, Hits: 1, Route: route, Proto: "TCP"}}
			d.processDeviceTargets(ctx, identity.Snapshot{Devices: []identity.Device{dev}}, now+30)
			events, e = st.ListIncidents(ctx, nil)
			if e != nil {
				t.Fatal(e)
			}
			for _, row := range events {
				if row.RuleID == "S01" || row.RuleID == "S02" {
					return
				}
			}
			t.Fatal("threat match suppressed")
		})
	}
}
