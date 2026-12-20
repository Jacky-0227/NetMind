package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"netmind/internal/store"
	"testing"
	"time"
)

type intercept func(*http.Request) (*http.Response, error)

func (i intercept) RoundTrip(r *http.Request) (*http.Response, error) { return i(r) }
func TestPush(t *testing.T) {
	if channel, endpoint, err := parsePush("https://api.day.app/example-device/test/hello"); err != nil || channel != "Bark" || endpoint != "https://api.day.app/example-device" {
		t.Fatal("Bark example link")
	}

	for _, bad := range []string{"http://api.day.app/abcdefghi", "https://127.0.0.1/topic", "https://ntfy.sh/x/y", "https://x@api.day.app/secretttt"} {
		if _, _, err := parsePush(bad); err == nil {
			t.Fatal(bad)
		}
	}
	for _, dest := range []string{"secret-fake-id", "https://ntfy.sh/test-private-name"} {
		channel, url, e := parsePush(dest)
		if e != nil {
			t.Fatal(e)
		}
		ok := deliverPush(&http.Client{Transport: intercept(func(req *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(req.Body)
			if req.Method != "POST" {
				t.Fatal(req.Method)
			}
			if channel == "Bark" {
				var p map[string]string
				if json.Unmarshal(b, &p) != nil || p["device_key"] != dest || p["body"] != "H01" || req.URL.Path != "/push" {
					t.Fatal(string(b))
				}
			} else if string(b) != "H01" {
				t.Fatal(string(b))
			}
			r := httptest.NewRecorder()
			r.WriteString("{\"code\":200}")
			return r.Result(), nil
		})}, channel, url, "H01")
		if !ok {
			t.Fatal(channel)
		}
	}
}
func TestBaseline(t *testing.T) {
	if !anomaly(450, []float64{20, 19, 21, 20, 20, 23, 20}) || anomaly(450, []float64{1}) || anomaly(200, []float64{1, 1, 1, 1, 1, 1, 1}) {
		t.Fatal("threshold")
	}
}

func TestPath(t *testing.T) {
	loc := time.FixedZone("UTC+8", 28800)
	t1 := time.Date(2026, 12, 19, 23, 45, 0, 0, loc)
	var p []store.Probe
	for j := 0; j < 40; j++ {
		ms := int64(100)
		if j >= 35 {
			ms = 230
		}
		p = append(p, store.Probe{Stamp: t1.Unix() + int64(j*60), Path: "cn", MS: ms})
	}
	if slow, base, recovered := evaluatePath(p, p[39]); !slow || base != 100 || recovered {
		t.Fatal(slow, base, recovered)
	}
	for j := 37; j < 40; j++ {
		p[j].MS = 100
	}
	if slow, _, ok := evaluatePath(p, p[39]); slow || !ok {
		t.Fatal(slow, ok)
	}
}

func TestImmediateNotices(t *testing.T) {
	st, e := store.Open(":memory:", store.Options{})
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	ctx := context.Background()
	d := &Daemon{st: st}
	n := &d.push
	got := make(chan string, 4)
	hold := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
		<-hold
	}))
	defer server.Close()
	n.endpoint = server.URL
	n.status = PushStatus{Channel: "ntfy", Ready: true}
	for _, code := range []string{"D01", "D02", "P02", "D01"} {
		now := time.Now().Unix()
		d.recordIncident(ctx, store.IncidentRow{ID: code, DedupKey: code, RuleID: code, SubjectAlias: "myprivatephone", StartUTCS: now, EndUTCS: now, Status: "open"})
	}
	close(hold)
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		select {
		case msg := <-got:
			seen[msg] = true
		case <-time.After(3 * time.Second):
			t.Fatal("notification delayed", seen)
		}
	}
	for _, code := range []string{"D01", "D02", "P02"} {
		if !seen[noticeText(code)] {
			t.Fatal(seen)
		}
	}
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) {
		n.mu.Lock()
		busy := n.busy
		n.mu.Unlock()
		if !busy && len(st.Due(ctx, time.Now().Unix())) == 0 && len(got) == 0 {
			return
		}
		time.Sleep(time.Millisecond * 5)
	}
	t.Fatal("queue did not drain or duplicate")
}
