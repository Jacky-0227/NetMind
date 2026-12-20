package web_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"netmind/internal/assistant"
	"netmind/internal/config"
	"netmind/internal/daemon"
	"netmind/internal/web"
)

func TestWebSecurityCSRFAndUnixSocketHandler(t *testing.T) {
	cfg := config.Default()
	cfg.DBPath = filepath.Join(t.TempDir(), "web.db")
	cfg.Collector.Enabled = false
	cfg.AI.Provider = "offline"
	cfg.AI.Mode = "off"

	d := daemon.New(cfg, assistant.OfflineProvider{})
	defer d.Close()
	srv := web.NewServer(d)

	// 1. Loopback TCP handler enforces Host + Session + CSRF + Origin on POST
	tcpH := srv.Handler(false)

	// Reject POST without session/CSRF
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/assistant/ask", bytes.NewBufferString(`{"question":"上行最高"}`))
	req.Host = "127.0.0.1:8787"
	rec := httptest.NewRecorder()
	tcpH.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session cookie, got %d", rec.Code)
	}

	// GET / issues session cookie + CSRF meta tag
	greq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/", nil)
	greq.Host = "127.0.0.1:8787"
	grec := httptest.NewRecorder()
	tcpH.ServeHTTP(grec, greq)
	if grec.Code != http.StatusOK {
		t.Fatalf("GET / expected 200, got %d", grec.Code)
	}
	cookies := grec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected netmind_session cookie")
	}
	html := grec.Body.String()
	marker := `<meta name="netmind-csrf" content="`
	idx := strings.Index(html, marker)
	if idx < 0 {
		t.Fatal("missing CSRF meta tag")
	}
	csrf := html[idx+len(marker) : idx+len(marker)+48]

	// Reject evil cross-site Origin even with cookie+CSRF
	badOrig := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/assistant/ask", bytes.NewBufferString(`{"question":"上行最高"}`))
	badOrig.Host = "127.0.0.1:8787"
	badOrig.Header.Set("Origin", "https://evil.example")
	badOrig.Header.Set("X-NetMind-CSRF", csrf)
	badOrig.AddCookie(cookies[0])
	rec2 := httptest.NewRecorder()
	tcpH.ServeHTTP(rec2, badOrig)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site Origin, got %d", rec2.Code)
	}

	// Valid loopback session + CSRF succeeds
	okReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/assistant/ask", bytes.NewBufferString(`{"question":"上行最高"}`))
	okReq.Host = "127.0.0.1:8787"
	okReq.Header.Set("Origin", "http://127.0.0.1:8787")
	okReq.Header.Set("X-NetMind-CSRF", csrf)
	okReq.AddCookie(cookies[0])
	rec3 := httptest.NewRecorder()
	tcpH.ServeHTTP(rec3, okReq)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid CSRF POST, got %d: %s", rec3.Code, rec3.Body.String())
	}

	// 2. Unix socket handler (used by rpcd-mod-ucode) serves status & incidents directly
	unixH := srv.Handler(true)
	stReq := httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/status", nil)
	stRec := httptest.NewRecorder()
	unixH.ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusOK || !strings.Contains(stRec.Body.String(), `"runtime"`) {
		t.Fatalf("unix socket /api/v1/status failed: %d %s", stRec.Code, stRec.Body.String())
	}
}
