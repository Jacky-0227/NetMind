package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"netmind/internal/assistant"
	"netmind/internal/daemon"
	"netmind/internal/metrics"
	"netmind/internal/store"
)

//go:embed static/*
var staticFS embed.FS

type Server struct {
	d          *daemon.Daemon
	isUnixOnly bool // when true, request arrived over protected Unix domain socket (LuCI/rpcd handles HTTPS auth + ACL)

	mu       sync.RWMutex
	sessions map[string]string // sessionCookie -> csrfToken
}

func NewServer(d *daemon.Daemon) *Server {
	return &Server{
		d:        d,
		sessions: map[string]string{},
	}
}

// Handler returns the HTTP handler for either Unix socket mode (unixSocket=true)
// or local loopback preview mode (unixSocket=false, enforces Session+CSRF+Origin+Host).
func (s *Server) Handler(unixSocket bool) http.Handler {
	mux := http.NewServeMux()

	// Static dev UI (served only in loopback preview mode; R4S uses LuCI static assets).
	if !unixSocket {
		sub, _ := fs.Sub(staticFS, "static")
		fileSrv := http.FileServer(http.FS(sub))
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" || r.URL.Path == "/index.html" {
				s.serveIndex(w, r, sub)
				return
			}
			s.setSecurityHeaders(w)
			fileSrv.ServeHTTP(w, r)
		})
	}

	mux.HandleFunc("/api/v1/devices", s.wrapRead(unixSocket, s.handleDevices))
	if unixSocket {
		mux.HandleFunc("/api/v1/manage", s.wrapPost(true, s.manage))
	}
	// Read-only API endpoints
	mux.HandleFunc("/api/v1/overview", s.wrapRead(unixSocket, s.handleOverview))
	mux.HandleFunc("/api/v1/history", s.wrapRead(unixSocket, s.handleHistory))
	mux.HandleFunc("/api/v1/incidents", s.wrapRead(unixSocket, s.handleIncidents))
	mux.HandleFunc("/api/v1/report", s.wrapRead(unixSocket, s.handleReport))
	mux.HandleFunc("/api/v1/status", s.wrapRead(unixSocket, s.handleStatus))
	mux.HandleFunc("/api/v1/assistant/status", s.wrapRead(unixSocket, s.handleAssistantStatus))
	mux.HandleFunc("/api/v1/assistant/jobs/", s.wrapRead(unixSocket, s.handleAssistantJob))

	// Mutating / manual AI trigger endpoints (CSRF + Origin + Session protected in TCP mode; separate ACL in LuCI/rpcd)
	mux.HandleFunc("/api/v1/assistant/ask", s.wrapPost(unixSocket, s.handleAssistantAsk))
	mux.HandleFunc("/api/v1/incidents/", s.wrapPost(unixSocket, s.handleIncidentAction))

	return mux
}

// ListenUnix starts the production R4S HTTP-over-Unix-socket listener at socketPath (0660).
func (s *Server) ListenUnix(ctx context.Context, socketPath string) (*http.Server, error) {
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o750); err != nil {
		return nil, err
	}
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	// Restrict socket strictly to service user + group (rpcd adapter). No world access!
	_ = os.Chmod(socketPath, 0o660)

	srv := &http.Server{
		Handler:           s.Handler(true),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		_ = os.Remove(socketPath)
	}()
	go func() {
		_ = srv.Serve(ln)
	}()
	return srv, nil
}

// ListenLoopback starts the optional local dev/preview HTTP server on 127.0.0.1.
func (s *Server) ListenLoopback(ctx context.Context, addr string) (*http.Server, net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	srv := &http.Server{
		Handler:           s.Handler(false),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	go func() {
		_ = srv.Serve(ln)
	}()
	return srv, ln, nil
}

func (s *Server) setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
}

func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request, sub fs.FS) {
	if !isAllowedHost(r.Host) {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return
	}
	s.setSecurityHeaders(w)
	sid, csrf := s.ensureSession(w, r)
	_ = sid
	raw, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		http.Error(w, "UI missing", http.StatusInternalServerError)
		return
	}
	html := strings.Replace(string(raw), "__CSRF_TOKEN__", csrf, 1)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(html))
}

func (s *Server) ensureSession(w http.ResponseWriter, r *http.Request) (string, string) {
	if c, err := r.Cookie("netmind_session"); err == nil && c.Value != "" {
		s.mu.RLock()
		csrf, ok := s.sessions[c.Value]
		s.mu.RUnlock()
		if ok {
			return c.Value, csrf
		}
	}
	sid := randomHex(24)
	csrf := randomHex(24)
	s.mu.Lock()
	if len(s.sessions) > 64 {
		s.sessions = map[string]string{}
	}
	s.sessions[sid] = csrf
	s.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     "netmind_session",
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	return sid, csrf
}

func (s *Server) wrapRead(unixSocket bool, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅允许 GET 只读查询")
			return
		}
		if !unixSocket && !isAllowedHost(r.Host) {
			writeJSONError(w, http.StatusForbidden, "forbidden_host", "拒绝非本机 Host 访问")
			return
		}
		s.setSecurityHeaders(w)
		w.Header().Set("Cache-Control", "no-store")
		h(w, r)
	}
}

func (s *Server) wrapPost(unixSocket bool, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅允许 POST 请求")
			return
		}
		if !unixSocket {
			if !isAllowedHost(r.Host) {
				writeJSONError(w, http.StatusForbidden, "forbidden_host", "拒绝非本机 Host 访问")
				return
			}
			origin := r.Header.Get("Origin")
			if origin != "" && !isAllowedOrigin(origin, r.Host) {
				writeJSONError(w, http.StatusForbidden, "forbidden_origin", "请求来源校验失败")
				return
			}
			c, err := r.Cookie("netmind_session")
			if err != nil || c.Value == "" {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized", "缺少本地认证会话，请刷新页面")
				return
			}
			s.mu.RLock()
			expectedCSRF, ok := s.sessions[c.Value]
			s.mu.RUnlock()
			gotCSRF := r.Header.Get("X-NetMind-CSRF")
			if !ok || subtle.ConstantTimeCompare([]byte(expectedCSRF), []byte(gotCSRF)) != 1 {
				writeJSONError(w, http.StatusForbidden, "invalid_csrf", "CSRF 校验失败")
				return
			}
		}
		s.setSecurityHeaders(w)
		w.Header().Set("Cache-Control", "no-store")
		h(w, r)
	}
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sourceName := strings.TrimSpace(r.URL.Query().Get("source"))
	sourceKind := strings.TrimSpace(r.URL.Query().Get("kind"))

	var datasets []store.DatasetInfo
	if st := s.d.Store(); st != nil {
		datasets, _ = st.ListDatasets(ctx)
	}

	// If live RAM ring has data and caller didn't pick another specific dataset, serve directly from RAM (ZERO SD I/O!).
	var report *metrics.ReplayReport
	servedFrom := "sqlite"
	if s.d.Ring().HasData() && (sourceName == "" || sourceName == "r4s-live") {
		rep := s.d.Ring().BuildLiveReport(s.d.Config().Location)
		report = &rep
		servedFrom = "memory_ring"
	} else if st := s.d.Store(); st != nil && len(datasets) > 0 {
		chosen := pickDataset(datasets, sourceName, sourceKind)
		if chosen != nil {
			samples, err := st.ListSamples(ctx, chosen.SourceName, chosen.SourceKind, "", chosen.IsSynthetic)
			if err == nil {
				health, _ := st.ListHealth(ctx, chosen.SourceName, chosen.IsSynthetic)
				queues, _ := st.ListQueues(ctx, chosen.SourceName, chosen.IsSynthetic)
				rollups, _ := st.ListMinuteRollups(ctx, chosen.SourceName, chosen.SourceKind, "", chosen.IsSynthetic)
				rep := metrics.BuildReplayReport(chosen.SourceName, chosen.SourceKind, chosen.IsSynthetic, samples, health, queues, rollups, s.d.Config().Location)
				report = &rep
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"served_from": servedFrom,
		"datasets":    datasets,
		"report":      report,
		"summary":     s.d.OverviewSummary(ctx),
		"openclash":   s.d.OpenClashOverview(ctx),
		"identity":    s.d.IdentityStatus(),
		"runtime":     s.d.RuntimeStatus(ctx),
	})
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st := s.d.Store()
	if st == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"available": false,
			"reason":    "数据库处于降级保护状态，当前仅提供 60 分钟内存实时数据。",
			"minutes":   []any{},
			"hours":     []any{},
		})
		return
	}
	gran := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("granularity")))
	if gran == "" {
		gran = "minute"
	}
	ifname := strings.TrimSpace(r.URL.Query().Get("ifname"))
	sourceName := strings.TrimSpace(r.URL.Query().Get("source"))
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if hours <= 0 {
		hours = 24
	}
	if hours > 31*24 {
		hours = 31 * 24
	}
	endUTC := int64(0)
	startUTC := int64(0)
	if r.URL.Query().Get("recent") == "1" {
		endUTC = time.Now().UTC().Unix()
		startUTC = endUTC - int64(hours*3600)
	}

	if gran == "hour" {
		rows, err := st.QueryHourRollupsRange(ctx, sourceName, ifname, startUTC, endUTC, 720)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "query_error", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"available": true, "granularity": "hour", "ifname": ifname, "rows": rows})
		return
	}
	rows, err := st.QueryMinuteRollupsRange(ctx, sourceName, ifname, startUTC, endUTC, 2000)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "query_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"available": true, "granularity": "minute", "ifname": ifname, "rows": rows})
}

func (s *Server) handleIncidents(w http.ResponseWriter, r *http.Request) {
	live, _, err := s.d.ListIncidents(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "query_error", err.Error())
		return
	}
	if live == nil {
		live = []store.IncidentRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"live_incidents":      live,
		"synthetic_incidents": []store.IncidentRow{},
		"investigations":      s.d.BuildInvestigationsMap(r.Context(), live),
		"correlated_groups":   s.d.BuildCorrelatedTimelines(live),
		"risk_trend":          s.d.BuildRiskTrend(live, 7),
		"threat":              s.d.ThreatStatus(),
		"rules":               s.d.Registry(),
		"identity":            s.d.IdentityStatus(),
	})
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	period := strings.TrimSpace(r.URL.Query().Get("period"))
	writeJSON(w, http.StatusOK, s.d.BuildPeriodReport(r.Context(), period))
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	aiSt, err := s.d.Assistant().Status(ctx)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "status_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"runtime":  s.d.RuntimeStatus(ctx),
		"ai":       aiSt,
		"identity": s.d.IdentityStatus(),
		"push":     s.d.PushStatus(),
		"threat":   s.d.ThreatStatus(),
	})
}

func (s *Server) handleAssistantStatus(w http.ResponseWriter, r *http.Request) {
	st, err := s.d.Assistant().Status(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "status_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleAssistantJob(w http.ResponseWriter, r *http.Request) {
	jobID := strings.TrimPrefix(r.URL.Path, "/api/v1/assistant/jobs/")
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_job_id", "缺少 job_id")
		return
	}
	snap, err := s.d.Jobs().Get(jobID)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "job_not_found", "任务不存在或已过期")
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

type askHTTPBody struct {
	Question    string `json:"question"`
	Language    string `json:"lang,omitempty"`
	SourceName  string `json:"source_name,omitempty"`
	SourceKind  string `json:"source_kind,omitempty"`
	StartUTCS   int64  `json:"start_utc_s,omitempty"`
	EndUTCS     int64  `json:"end_utc_s,omitempty"`
	UseCloud    bool   `json:"use_cloud"`
	PreviewOnly bool   `json:"preview_only"`
	Async       bool   `json:"async"`
}

func (s *Server) handleAssistantAsk(w http.ResponseWriter, r *http.Request) {
	var body askHTTPBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "bad_json", "请求 JSON 格式错误")
		return
	}
	req := assistant.AskRequest{
		Question:    body.Question,
		Language:    body.Language,
		SourceName:  body.SourceName,
		SourceKind:  body.SourceKind,
		StartUTCS:   body.StartUTCS,
		EndUTCS:     body.EndUTCS,
		UseCloud:    body.UseCloud,
		PreviewOnly: body.PreviewOnly,
	}
	if body.Async && body.UseCloud && !body.PreviewOnly {
		snap := s.d.Jobs().StartAsk(req)
		writeJSON(w, http.StatusAccepted, snap)
		return
	}
	res, err := s.d.Assistant().Ask(r.Context(), req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "ask_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type explainHTTPBody struct {
	Question    string `json:"question,omitempty"`
	Language    string `json:"lang,omitempty"`
	UseCloud    bool   `json:"use_cloud"`
	PreviewOnly bool   `json:"preview_only"`
	Async       bool   `json:"async"`
}

func (s *Server) handleIncidentAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/incidents/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) != 2 || parts[0] == "" {
		writeJSONError(w, http.StatusNotFound, "not_found", "未知事件操作路径")
		return
	}
	incID, action := parts[0], parts[1]
	switch action {
	case "explain":
		var body explainHTTPBody
		if r.Body != nil {
			_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8*1024)).Decode(&body)
		}
		req := assistant.ExplainRequest{
			IncidentID:  incID,
			Question:    strings.TrimSpace(body.Question),
			Language:    strings.TrimSpace(body.Language),
			UseCloud:    body.UseCloud,
			PreviewOnly: body.PreviewOnly,
		}
		if body.Async && body.UseCloud && !body.PreviewOnly {
			snap := s.d.Jobs().StartExplain(req)
			writeJSON(w, http.StatusAccepted, snap)
			return
		}
		res, err := s.d.Assistant().ExplainIncident(r.Context(), req)
		if err != nil {
			code := http.StatusBadRequest
			if strings.Contains(err.Error(), "not found") {
				code = http.StatusNotFound
			}
			writeJSONError(w, code, "explain_error", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	default:
		writeJSONError(w, http.StatusNotFound, "not_found", "不支持的操作")
	}
}

func pickDataset(list []store.DatasetInfo, name, kind string) *store.DatasetInfo {
	for i := range list {
		if name != "" && list[i].SourceName != name {
			continue
		}
		if kind != "" && list[i].SourceKind != kind {
			continue
		}
		return &list[i]
	}
	for i := range list {
		if !list[i].IsSynthetic && list[i].SourceKind == "v2_cumulative" {
			return &list[i]
		}
	}
	return &list[0]
}

func isAllowedHost(host string) bool {
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func isAllowedOrigin(origin, reqHost string) bool {
	clean := strings.TrimPrefix(origin, "http://")
	clean = strings.TrimPrefix(clean, "https://")
	return strings.EqualFold(clean, reqHost) && isAllowedHost(clean)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"error":   code,
		"message": msg,
	})
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

var ErrNotFound = errors.New("not found")
