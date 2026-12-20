package rules

import "testing"

func TestT04T07(t *testing.T) {
	v := EvidenceWindow{Stamp: 100, Address: "1.1.1.1", Action: "blocked_dns", Origin: true, ListedUntil: 200, New: true}
	if _, h, l := v.Signals(110); !h || l {
		t.Fatal("blocked query is not established")
	}
	v.Action = "established"
	if _, h, l := v.Signals(110); !h || !l {
		t.Fatal("verified hit missing")
	}
	v.Relay = true
	if _, h, l := v.Signals(110); h || l {
		t.Fatal("relay accepted")
	}
	v.Relay = false
	for _, a := range []string{"198.18.0.7", "::ffff:198.19.0.1", "10.0.0.1", "fd00::1"} {
		v.Address = a
		if _, h, l := v.Signals(110); h || l {
			t.Fatal(a)
		}
	}
}
func TestCoverageGates(t *testing.T) {
	w := EvidenceWindow{Stamp: 10, History: 10, P95: 9, NewTargets: 34}
	if burst, _, _ := w.Signals(20); burst {
		t.Fatal("partial source")
	}
	w.Complete = true
	if burst, _, _ := w.Signals(20); !burst {
		t.Fatal("burst")
	}
	up := make([]float64, 12)
	for i := range up {
		up[i] = 50000
	}
	if !Congested(55, 10, 44, up) || Congested(0, 10, 44, up) || Congested(55, 10, 30, up) {
		t.Fatal("capacity or delay gate")
	}
}
