// netmind-evidence performs local exact address matching. It never queries a network.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"time"

	"netmind/internal/evidence"
)

type feed struct {
	Source    string   `json:"source"`
	Updated   int64    `json:"updated"`
	Expires   int64    `json:"expires"`
	Addresses []string `json:"addresses"`
}
type observation struct {
	Stamp      int64  `json:"stamp"`
	Device     string `json:"device"`
	Address    string `json:"address"`
	Origin     bool   `json:"origin_verified"`
	Relay      *bool  `json:"relay"`
	Action     string `json:"action"`
	New        bool   `json:"confirmed_new"`
	Complete   bool   `json:"complete_5m"`
	NewTargets int    `json:"new_targets"`
	History    []int  `json:"valid_history_5m"`
}
type result struct {
	evidence.Window
	Source  string `json:"source,omitempty"`
	Updated int64  `json:"updated,omitempty"`
}

var deviceID = regexp.MustCompile("^[a-f0-9]{12}$")
var sourceID = regexp.MustCompile("^[a-zA-Z0-9._-]{1,48}$")

func decode(r io.Reader, limit int64, value any) error {
	b, e := io.ReadAll(io.LimitReader(r, limit+1))
	if e != nil || int64(len(b)) > limit {
		return errors.New("invalid input size")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid input format")
	}
	return nil
}

func match(list, events io.Reader, now int64) ([]byte, error) {
	var f feed
	index := make(map[netip.Addr]struct{})
	if list != nil {
		if err := decode(list, 2<<20, &f); err != nil {
			return nil, err
		}
		if !sourceID.MatchString(f.Source) || f.Updated <= 0 || f.Updated > now || f.Expires <= now || len(f.Addresses) == 0 || len(f.Addresses) > 50000 {
			return nil, errors.New("list not valid at current time")
		}
		for _, v := range f.Addresses {
			a, e := netip.ParseAddr(v)
			if e != nil || a.Zone() != "" {
				return nil, errors.New("invalid address list")
			}
			index[a.Unmap()] = struct{}{}
		}
	}
	var rows []observation
	if err := decode(events, 512<<10, &rows); err != nil {
		return nil, err
	}
	if rows == nil || len(rows) > 512 {
		return nil, errors.New("expected bounded event array")
	}
	out := make([]result, 0)
	for _, r := range rows {
		if !deviceID.MatchString(r.Device) || r.Stamp > now || r.Stamp < now-90 {
			continue
		}
		w := evidence.Window{Device: r.Device, Stamp: r.Stamp}
		if r.Complete && r.NewTargets >= 0 && r.NewTargets <= 1000000 && len(r.History) >= 7 && len(r.History) <= 4032 {
			slices.Sort(r.History)
			if r.History[0] < 0 || r.History[len(r.History)-1] > 1000000 {
				return nil, errors.New("invalid baseline")
			}
			w.Complete = true
			w.NewTargets = r.NewTargets
			w.History = len(r.History)
			w.P95 = r.History[(95*len(r.History)-1)/100]
		}
		if a, e := netip.ParseAddr(r.Address); e == nil && a.Zone() == "" && r.Origin && r.Relay != nil && !*r.Relay {
			w.Address = a.Unmap().String()
			w.Origin = true
			w.Action = r.Action
			w.New = r.New
			if _, ok := index[a.Unmap()]; ok {
				w.ListedUntil = f.Expires
			}
		}
		burst, hit, linked := w.Signals(now)
		if !burst && !hit && !linked {
			continue
		}
		if !hit && !linked {
			w.Address = ""
			w.Origin = false
			w.New = false
			w.ListedUntil = 0
			w.Action = ""
		}
		v := result{Window: w}
		if hit {
			v.Source = f.Source
			v.Updated = f.Updated
		}
		out = append(out, v)
	}
	b, e := json.Marshal(out)
	if e != nil || len(b) >= 128<<10 {
		return nil, errors.New("evidence exceeds receiver capacity")
	}
	return b, nil
}

func main() {
	path := flag.String("list", "", "optional local JSON list")
	flag.Parse()
	var list io.Reader
	if *path != "" {
		f, e := os.Open(*path)
		if e != nil {
			fmt.Fprintln(os.Stderr, "list unavailable")
			os.Exit(1)
		}
		defer f.Close()
		list = f
	}
	b, e := match(list, os.Stdin, time.Now().Unix())
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if _, e = os.Stdout.Write(append(b, '\n')); e != nil {
		os.Exit(1)
	}
}
