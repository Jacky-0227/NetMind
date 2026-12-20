package threat

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEngineLookupAndMultiSource(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "feodotracker.txt"), []byte("# comment\n203.0.113.24\n198.51.100.7\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "spamhaus_drop.txt"), []byte("; Spamhaus DROP\n203.0.113.0/24 ; SBL123\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "custom.json"), []byte(`{"source":"LocalIOC","updated":1700000000,"expires":4102444800,"addresses":["203.0.113.24"]}`), 0640); err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(dir)
	st := eng.Status()
	if !st.Ready || st.SourceCount != 3 || st.IPCount != 2 || st.CIDRCount != 1 {
		t.Fatalf("unexpected status: %+v", st)
	}
	hits := eng.Lookup("203.0.113.24")
	if len(hits) != 3 {
		t.Fatalf("expected 3 threat sources for 203.0.113.24, got %v", hits)
	}
	cidrHits := eng.Lookup("203.0.113.99")
	if len(cidrHits) != 1 || cidrHits[0] != "SpamhausDROP" {
		t.Fatalf("expected SpamhausDROP CIDR match, got %v", cidrHits)
	}
	if len(eng.Lookup("8.8.8.8")) != 0 {
		t.Fatalf("expected clean IP to have 0 hits")
	}
}

func TestClassifyHostAndPublicIPv4(t *testing.T) {
	cases := map[string]string{
		"szlong.weixin.qq.com": "腾讯",
		"push.heytapmobi.com":  "OPPO",
		"api.snssdk.com":       "字节跳动",
		"mtalk.google.com":     "Google",
		"unknown-c2.example":   "",
	}
	for host, want := range cases {
		if got := ClassifyHost(host); got != want {
			t.Errorf("ClassifyHost(%q) = %q, want %q", host, got, want)
		}
	}
	if IsPublicIPv4("192.168.1.10") || IsPublicIPv4("198.18.0.5") || IsPublicIPv4("10.0.0.1") {
		t.Fatal("private/fake IPv4 should not be treated as public")
	}
	if !IsPublicIPv4("203.0.113.24") {
		t.Fatal("public IPv4 should be accepted")
	}
}
