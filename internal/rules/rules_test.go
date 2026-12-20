package rules_test

import (
	"path/filepath"
	"testing"

	"netmind/internal/rules"
	"netmind/internal/source"
	"netmind/internal/store"
)

// T03: Client-to-proxy 100 MiB and WAN proxy 103 MiB are displayed as two perspectives, NEVER 203 MiB.
func TestT03_ProxyDualPerspectiveNeverDoubleCounted(t *testing.T) {
	rep := rules.BuildDualPerspective(100*1048576, 103*1048576)
	if rep.CombinedSummed {
		t.Fatal("CombinedSummed must be false")
	}
	if rep.ClientUploadMiB != 100 || rep.WANUploadMiB != 103 {
		t.Fatalf("unexpected perspective values: client=%.2f wan=%.2f", rep.ClientUploadMiB, rep.WANUploadMiB)
	}
}

// T05: Registered backup uploading 600 MiB suppresses security alert.
func TestT05_KnownBackupSuppressed(t *testing.T) {
	obs := source.UploadObservation{
		DeviceAlias:             "device-B",
		WindowMin:               15,
		UploadMiB:               600,
		BaselineMedianMiB:       20,
		ValidHistoryWindows:     10,
		Coverage:                0.96,
		KnownBackup:             true,
		ConfirmedNewDestination: false,
	}
	res := rules.EvaluateUploadObservation(obs, true, 1797681600)
	if !res.SuppressedBackup || len(res.TriggeredRules) != 0 || res.NotificationCount != 0 {
		t.Fatalf("expected backup suppression, got %+v", res)
	}
}

// T06: Load upload.json, STRIP expected_* fields, compute D02+S02 merged into 1 notification, malware_confirmed=false.
func TestT06_StrippedFixtureEvaluation(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "testdata", "upload.json")
	raw, err := source.ParseT06FixtureFile(fixturePath)
	if err != nil {
		t.Fatalf("parse T06 fixture: %v", err)
	}
	obs := raw.StripExpected()
	res := rules.EvaluateUploadObservation(obs, true, 1797681600)

	if res.Ratio != 22.5 {
		t.Fatalf("expected ratio 22.5, got %.2f", res.Ratio)
	}
	if len(res.TriggeredRules) != 2 || res.TriggeredRules[0] != "D02" || res.TriggeredRules[1] != "S02" {
		t.Fatalf("expected [D02 S02], got %v", res.TriggeredRules)
	}
	if res.NotificationCount != raw.ExpectedNotifications || res.NotificationCount != 1 {
		t.Fatalf("expected 1 merged notification, got %d", res.NotificationCount)
	}
	if res.MalwareConfirmed != raw.MalwareConfirmed || res.MalwareConfirmed {
		t.Fatalf("malware_confirmed MUST be false")
	}
	if res.Incident == nil || !res.Incident.IsSynthetic || res.Incident.RuleID != "D02+S02" {
		t.Fatalf("unexpected incident: %+v", res.Incident)
	}
}

func TestStandaloneLocalRulesAndDisabledRegistry(t *testing.T) {
	// H02 storage stop
	incH02 := rules.EvaluateH02(store.DiskHealth{Status: "unmounted", Message: "/opt 未挂载"}, 1797681600)
	if incH02 == nil || incH02.RuleID != "H02" {
		t.Fatalf("expected H02 incident, got %+v", incH02)
	}

	// H03 resource pressure
	cpu := 91.2
	temp := int64(78000)
	incH03 := rules.EvaluateH03(store.HealthRow{UnixS: 1797681600, CPUBusyPct: &cpu, CPUMilliC: &temp})
	if incH03 == nil || incH03.RuleID != "H03" {
		t.Fatalf("expected H03 incident, got %+v", incH03)
	}

	// Q01 queue drops change (overlimits alone must NOT trigger Q01!)
	d0, over := int64(0), int64(5000)
	if inc := rules.EvaluateQ01(store.QueueRow{UnixS: 1797681600, Ifname: "eth0", Valid: true, DroppedDelta: &d0, OverlimitsDelta: &over, BacklogPkts: 0}); inc != nil {
		t.Fatalf("overlimits alone must NOT trigger Q01, got %+v", inc)
	}
	d25 := int64(25)
	if inc := rules.EvaluateQ01(store.QueueRow{UnixS: 1797681600, Ifname: "eth0", Valid: true, DroppedDelta: &d25, OverlimitsDelta: &over, BacklogPkts: 4}); inc == nil || inc.RuleID != "Q01" {
		t.Fatalf("expected Q01 incident on drops=25, got %+v", inc)
	}

	// Registry check: disabled P2/P3 rules must explicitly carry reason strings
	reg := rules.Registry()
	seen := map[string]rules.RuleMeta{}
	for _, r := range reg {
		seen[r.ID] = r
		if r.Reason == "" {
			t.Errorf("rule %s missing reason", r.ID)
		}
	}
	for _, id := range []string{"H01", "H02", "H03", "Q01"} {
		if !seen[id].EnabledLive {
			t.Errorf("expected %s enabled in P1 standalone", id)
		}
	}
	for _, id := range []string{"D01", "D02", "D03", "P01", "P02", "S01", "S02"} {
		if seen[id].EnabledLive {
			t.Errorf("expected %s disabled for live in P1", id)
		}
	}
}
