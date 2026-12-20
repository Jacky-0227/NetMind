package main

import (
	"encoding/json"
	"netmind/internal/rules"
	"strings"
	"testing"
)

const testList = `{"source":"test-local","updated":900,"expires":1100,"addresses":["1.1.1.1","198.18.1.5"]}`
const item = `{"stamp":975,"device":"abcde1234567","address":"1.1.1.1","origin_verified":true,"relay":false,"action":"blocked_dns"}`

func TestLocalMatch(t *testing.T) {
	for _, tc := range []struct {
		action string
		linked bool
	}{{"blocked_dns", false}, {"attempt", false}, {"established", true}} {
		b, e := match(strings.NewReader(testList), strings.NewReader("["+strings.Replace(item, "blocked_dns", tc.action, 1)+"]"), 1000)
		var frames []rules.EvidenceWindow
		if e != nil || json.Unmarshal(b, &frames) != nil || len(frames) != 1 || !strings.Contains(string(b), `"updated":900`) {
			t.Fatal(string(b), e)
		}
		_, hit, linked := frames[0].Signals(1000)
		if !hit || linked != tc.linked || frames[0].Action != tc.action {
			t.Fatal(hit, linked)
		}
	}
}
func TestNoUnverifiedReputation(t *testing.T) {
	for _, s := range []string{strings.Replace(item, "1.1.1.1", "198.18.1.5", 1), strings.Replace(item, "1.1.1.1", "8.8.8.8", 1), strings.Replace(item, "false", "true", 1), strings.Replace(item, `"relay":false,`, "", 1), strings.Replace(item, "975", "850", 1), strings.Replace(item, "true", "false", 1)} {
		b, e := match(strings.NewReader(testList), strings.NewReader("["+s+"]"), 1000)
		if e != nil || string(b) != "[]" {
			t.Fatal(string(b), e)
		}
	}
	for _, s := range []string{strings.Replace(testList, "1100", "999", 1), strings.Replace(testList, "900", "1001", 1), strings.Replace(testList, "1.1.1.1", "bad", 1)} {
		if _, e := match(strings.NewReader(s), strings.NewReader("["+item+"]"), 1000); e == nil {
			t.Fatal("invalid list")
		}
	}
	if _, e := match(nil, strings.NewReader("["+strings.Replace(item, `"stamp":975`, `"stamp":975,"listed_until":1100`, 1)+"]"), 1000); e == nil {
		t.Fatal("self-asserted hit")
	}
}
func TestBurstOnly(t *testing.T) {
	row := `[{"stamp":960,"device":"abcde1234567","new_targets":61,"complete_5m":true,"valid_history_5m":[1,2,4,3,5,20,10],"address":"198.18.0.1"}]`
	b, e := match(nil, strings.NewReader(row), 1000)
	if e != nil || !strings.Contains(string(b), `"p95":20`) || strings.Contains(string(b), "198.18.") {
		t.Fatal(string(b), e)
	}
	b, e = match(nil, strings.NewReader(strings.Replace(row, "true", "false", 1)), 1000)
	if e != nil || string(b) != "[]" {
		t.Fatal(string(b), e)
	}
}
