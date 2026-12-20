package identity

import (
	"fmt"
	"testing"
)

func sample(ts, up int, mac string) Snapshot {
	return Parse(fmt.Sprintf("time %d\nzone br-lan 192.168.1.0/24 LAN\nlease 192.168.1.12 %s Test\nwifi %s phy0-ap0\nap phy0-ap0\nbyte up_LAN 192.168.1.12 %d\nbyte dn_LAN 192.168.1.12 400\nlink 192.168.1.12 Redir AI PROXY\n", ts, mac, mac, up), "fixture")
}
func TestT02Bindings(t *testing.T) {
	old := sample(100, 100, "aa")
	v := sample(130, 200, "aa")
	got := Diff(old, &v)
	if len(got) != 1 || got[0].Up != 100 || got[0].Links != 1 || v.Devices[0].State != "无线关联" {
		t.Fatal(got)
	}
	for _, x := range []Snapshot{sample(130, 200, "bb"), sample(140, 1, "aa"), sample(300, 200, "aa")} {
		if rows := Diff(old, &x); len(rows) != 0 {
			t.Fatal(rows)
		}
	}
	bad := Parse("time 140\nzone br-lan 192.168.1.0/24 LAN\nlease 192.168.1.12 aa host\nneigh 192.168.1.12 bb REACHABLE\nbyte up_LAN 192.168.1.12 500", "fixture")
	if len(bad.Devices) > 0 || bad.Unmatched != 1 {
		t.Fatal(bad)
	}
}
func TestT08IPv6Unmapped(t *testing.T) {
	s := Parse("time 140\nlease fe80::1 aa host\nbyte up50 fe80::1 123", "salt")
	if len(s.Devices) != 0 {
		t.Fatal(s)
	}
}
func TestAPRecoveryNoLease(t *testing.T) {
	data := "zone br-lan 192.168.1.0/24 LAN\nneigh 192.168.1.2 aa REACHABLE\nwifi aa phy0-ap0\nbyte up_LAN 192.168.1.2 42\n"
	s := Parse(data, "fixture")
	if len(s.Devices) != 1 || !s.Devices[0].Known {
		t.Fatal(s)
	}
}
func TestOpenClashNodesWithSpacesAndEmoji(t *testing.T) {
	data := "time 140\ncore ok\nzone br-lan 192.168.1.0/24 LAN\nlease 192.168.1.100 aa Phone\nbyte up_LAN 192.168.1.100 500\n" +
		"link\t192.168.1.100\tRedir\tStreaming\tPROXY\t🇭🇰 HK Node 02\n" +
		"link\t192.168.1.100\tRedir\tFinal\tPROXY\tUS West 01\n" +
		"link\t192.168.1.100\tRedir\tDomestic\tDIRECT\tDIRECT\n" +
		"proxy\tStreaming\tSelector\t🇭🇰 HK Node 02\t42\n" +
		"proxy\tFinal\tSelector\tUS West 01\t138\n"
	s := Parse(data, "fixture")
	if !s.Core || len(s.Devices) != 1 || len(s.Proxies) != 2 {
		t.Fatalf("unexpected snapshot: %+v", s)
	}
	d := s.Devices[0]
	if d.Nodes["🇭🇰 HK Node 02"] != 1 || d.Nodes["US West 01"] != 1 || d.Nodes["DIRECT"] != 1 {
		t.Fatalf("unexpected device nodes: %+v", d.Nodes)
	}
	if s.Proxies[0].Now != "🇭🇰 HK Node 02" || s.Proxies[0].Delay != 42 {
		t.Fatalf("unexpected proxy group: %+v", s.Proxies[0])
	}
}

func TestProxyDestinationJoin(t *testing.T) {
	base := "time 100\nlease 192.168.52.12 aa phone\nbyte up50 192.168.52.12 100\n"
	flow := "flow\t192.168.52.12\t8.8.8.8\t443\ttcp\t100\t500\t1\t31900\n"
	link := "link\t192.168.52.12\tTCP\tgroup\tPROXY\tnode\t90\t400\t\t443\tnews.example.com\ttcp\t31900\n"
	for _, data := range []string{flow + link, link + flow} {
		rows := Parse(base+data, "t").Devices[0].Targets
		if len(rows) != 1 || rows[0].Hits != 1 || rows[0].TxBytes != 100 || rows[0].RxBytes != 500 || rows[0].Route != "PROXY" || rows[0].Host != "news.example.com" {
			t.Fatalf("double count %+v", rows)
		}
	}
	ambiguous := flow + "flow\t192.168.52.12\t1.1.1.1\t443\ttcp\t100\t500\t1\t31900\n" + link
	rows := Parse(base+ambiguous, "t").Devices[0].Targets
	if len(rows) != 3 {
		t.Fatal("ambiguous source port falsely joined", rows)
	}
}
