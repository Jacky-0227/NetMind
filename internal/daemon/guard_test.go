package daemon

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"netmind/internal/assistant"
	"netmind/internal/config"
	"netmind/internal/store"
	"netmind/internal/threat"
)

func TestDeviceProfileAndInvestigationAndA03Sanitization(t *testing.T) {
	st, err := store.Open(":memory:", store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	intelDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(intelDir, "feodotracker.txt"), []byte("203.0.113.24\n"), 0640)
	_ = os.WriteFile(filepath.Join(intelDir, "spamhaus_drop.txt"), []byte("203.0.113.0/24\n"), 0640)

	ctx := context.Background()
	now := time.Now().Unix()
	tag := "aabbccddeeff"
	loc := time.FixedZone("UTC+8", 8*3600)

	if err := st.UpdateDeviceMeta(ctx, []store.Interval{
		{Stamp: now - 3600, Tag: tag, Zone: "Proxy", Sec: 1800, Up: 10 * 1048576, Down: 200 * 1048576, Links: 12},
		{Stamp: now - 1800, Tag: tag, Zone: "Proxy", Sec: 1800, Up: 20 * 1048576, Down: 300 * 1048576, Links: 15},
	}, loc); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertDeviceTargets(ctx, []store.DeviceTarget{
		{
			Tag: tag, DstKey: "203.0.113.24", DstIP: "203.0.113.24", DstPort: 18883, Proto: "TCP",
			Host: "evil.example.net", Service: "", FirstSeen: now - 600, LastSeen: now,
			HitCount: 327, TxBytes: 186 * 1048576, RxBytes: 47 * 102400, HoursMask: 1 << 3,
			PeriodicBuckets: 6, LastBucket: now / 600, ThreatHits: "FeodoTracker,SpamhausDROP",
		},
		{
			Tag: tag, DstKey: "14.22.66.9", DstIP: "14.22.66.9", DstPort: 443, Proto: "TCP",
			Host: "szlong.weixin.qq.com", Service: "腾讯", FirstSeen: now - 7200, LastSeen: now,
			HitCount: 40, TxBytes: 102400, RxBytes: 204800, HoursMask: 1 << 10,
		},
	}, now); err != nil {
		t.Fatal(err)
	}

	profiles := st.QueryDeviceProfiles(ctx, now, loc)
	p, ok := profiles[tag]
	if !ok {
		t.Fatal("missing device profile")
	}
	if p.NewTargets30d != 2 || p.OnlineHours < 0.9 || p.DailyDownBytes <= 0 || len(p.TopServices) == 0 || p.TopServices[0] != "腾讯" {
		t.Fatalf("unexpected profile: %+v", p)
	}

	d := &Daemon{
		st:    st,
		intel: threat.NewEngine(intelDir),
		cfg:   config.Config{Location: loc},
	}
	inc := store.IncidentRow{
		ID:           "S01-test-1",
		RuleID:       "S01",
		Severity:     "high",
		SubjectAlias: tag,
		StartUTCS:    now - 300,
		EvidenceJSON: `[{"id":"E1","kind":"S01","fields":{"dst_ip":"203.0.113.24","dst_port":18883,"proto":"TCP","hit_count":327,"tx_bytes":195035136,"rx_bytes":4928307,"first_seen_utc_s":` + jsonInt(now-600) + `}}]`,
	}
	inv := d.BuildIncidentInvestigation(ctx, inc, 27)
	if inv.IncidentNo != "#0027" || inv.DstIP != "203.0.113.24" || inv.DstPort != 18883 || inv.Proto != "TCP" || inv.HitCount != 327 || len(inv.ThreatSources) != 2 || inv.RiskLevel != "高" {
		t.Fatalf("unexpected investigation: %+v", inv)
	}

	// Verify ForensicContextForAI strictly passes A03 privacy gate (ZERO IPv4 / domain leak!)
	fMap := d.ForensicContextForAI(ctx, inc)
	raw, err := json.Marshal(fMap)
	if err != nil {
		t.Fatal(err)
	}
	if err := assistant.AuditOutboundJSON(raw); err != nil {
		t.Fatalf("ForensicContextForAI violated A03 privacy gate: %v | raw=%s", err, string(raw))
	}

	// Verify gateway protection on restrictable LAN IP
	if isRestrictableLANIP("192.168.1.1") || isRestrictableLANIP("10.0.0.1") || isRestrictableLANIP("8.8.8.8") {
		t.Fatal("gateway or external IP must never be restrictable")
	}
	if !isRestrictableLANIP("192.168.1.100") || !isRestrictableLANIP("10.0.0.15") {
		t.Fatal("valid LAN client IP should be restrictable")
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
