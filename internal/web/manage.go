package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"netmind/internal/daemon"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	h, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	v := s.d.Devices(r.Context(), h)
	if st := s.d.Store(); st != nil {
		v["day"] = st.Coverage(r.Context(), 24)
		v["trial"] = st.Coverage(r.Context(), 72)
	}
	writeJSON(w, 200, v)
}

var tagPattern = regexp.MustCompile("^[a-f0-9]{12}$")

func (s *Server) manage(w http.ResponseWriter, r *http.Request) {
	var a struct{ Action, ID, Value string }
	bad := errors.New("操作或参数无效")
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&a)
	if err == nil {
		st := s.d.Store()
		switch a.Action {
		case "schedule":
			if a.Value != "on" && a.Value != "off" {
				err = bad
			} else {
				err = daemon.SetScheduled(a.Value == "on")
			}
		case "routine":
			if st == nil || !tagPattern.MatchString(a.ID) || !(a.Value == "备份" || a.Value == "游戏更新" || a.Value == "摄像头" || a.Value == "") {
				err = bad
			} else {
				err = st.SetRoutine(r.Context(), a.ID, a.Value, time.Now().Unix())
			}
		case "rename":
			if !tagPattern.MatchString(a.ID) || len([]rune(a.Value)) > 24 || st == nil {
				err = bad
			} else {
				err = st.Rename(r.Context(), a.ID, strings.TrimSpace(a.Value))
			}
		case "review":
			if st == nil || len(a.ID) > 100 || !(a.Value == "正常" || a.Value == "排查中" || a.Value == "") {
				err = bad
			} else {
				err = st.SetLabel(r.Context(), a.ID, a.Value)
			}
		case "probe":
			if !s.d.Probe(context.Background()) {
				err = errors.New("探测已启动，请稍后刷新")
			}
		case "restrict":
			if st == nil || !tagPattern.MatchString(a.ID) {
				err = bad
			} else {
				mins := 30
				incID := ""
				if parts := strings.SplitN(strings.TrimSpace(a.Value), "|", 2); len(parts) > 0 {
					if m, e := strconv.Atoi(parts[0]); e == nil && m > 0 {
						mins = m
					}
					if len(parts) == 2 {
						incID = strings.TrimSpace(parts[1])
					}
				}
				_, err = s.d.RestrictDevice(r.Context(), a.ID, mins, "人工确认临时限制联网", incID)
			}
		case "unrestrict":
			if st == nil || !tagPattern.MatchString(a.ID) {
				err = bad
			} else {
				err = s.d.UnrestrictDevice(r.Context(), a.ID)
			}
		case "refresh_intel":
			rctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
			defer cancel()
			s.d.RefreshThreatIntel(rctx)
		case "save", "test", "disable":
			err = s.d.ConfigurePush(a.Action, a.Value)
		default:
			err = bad
		}
	}
	if err != nil {
		writeJSONError(w, 400, "operation_failed", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "push": s.d.PushStatus(), "threat": s.d.ThreatStatus()})
}
