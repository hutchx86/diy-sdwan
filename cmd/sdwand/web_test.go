package main

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/passwordauth"
	"github.com/hutchx86/diy-sdwan/internal/websession"
	"github.com/hutchx86/diy-sdwan/internal/webui"
)

var testSessionVersion string

func newWebHandler(t *testing.T) (http.Handler, []byte) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("random session key: %v", err)
	}
	passwordFile := filepath.Join(t.TempDir(), "passwd.json")
	if err := passwordauth.SetPassword(passwordFile, "admin", "hunter2"); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	creds, err := passwordauth.LoadCredentials(passwordFile)
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	testSessionVersion = creds.SessionVersion()
	w := webConfig{
		AuthMode:      "password",
		PasswordFile:  passwordFile,
		SessionKeyHex: hex.EncodeToString(key),
	}
	handler, err := w.buildHandler(&webui.Server{InvPath: filepath.Join(t.TempDir(), "sites.json")})
	if err != nil {
		t.Fatalf("buildHandler: %v", err)
	}
	return handler, key
}

func sessionRequest(t *testing.T, key []byte, method, path string) *http.Request {
	t.Helper()
	cookie, err := websession.Sign(key, websession.Session{
		Subject: "admin",
		CSRF:    "csrf-token",
		Expiry:  time.Now().Add(time.Hour),
		Version: testSessionVersion,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	r := httptest.NewRequest(method, path, nil)
	r.AddCookie(&http.Cookie{Name: websession.DefaultCookieName, Value: cookie})
	return r
}

func TestWebHandler_HealthAndMetricsRequireAuth(t *testing.T) {
	handler, _ := newWebHandler(t)

	for _, path := range []string{"/healthz", "/metrics"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without a session = %d, want 401", path, rec.Code)
		}
	}
}

func TestWebHandler_HealthAndMetricsWorkWithSession(t *testing.T) {
	handler, key := newWebHandler(t)

	for _, path := range []string{"/healthz", "/metrics"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, sessionRequest(t, key, http.MethodGet, path))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s with a session = %d, want 200", path, rec.Code)
		}
	}
}

func TestWebHandler_PageRedirectsToLogin(t *testing.T) {
	handler, _ := newWebHandler(t)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/auth/login" {
		t.Fatalf("GET /sites = %d location %q, want a redirect to /auth/login", rec.Code, rec.Header().Get("Location"))
	}
}

func TestWebHandler_InvalidSessionIsDenied(t *testing.T) {
	handler, _ := newWebHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	r.AddCookie(&http.Cookie{Name: websession.DefaultCookieName, Value: "forged"})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, r)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:8080":  true,
		"[::1]:8080":      true,
		"localhost:8080":  true,
		"0.0.0.0:8080":    false,
		":8080":           false,
		"192.0.2.10:8080": false,
	}
	for addr, want := range cases {
		if got := isLoopbackAddr(addr); got != want {
			t.Errorf("isLoopbackAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestIsSecureURL(t *testing.T) {
	cases := map[string]bool{
		"https://authentik.example.com/application/o/sdwand/": true,
		"http://127.0.0.1:9000/":                              true,
		"http://localhost:9000/":                              true,
		"http://authentik.example.com/":                       false,
		"ftp://authentik.example.com/":                        false,
		"not a url":                                           false,
	}
	for raw, want := range cases {
		if got := isSecureURL(raw); got != want {
			t.Errorf("isSecureURL(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestWebHandler_SecurityHeaders(t *testing.T) {
	handler, _ := newWebHandler(t)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	for name, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
	} {
		if got := rec.Header().Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Error("missing Content-Security-Policy")
	}
}

func TestWebHandler_LogoutRequiresCSRF(t *testing.T) {
	handler, key := newWebHandler(t)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, sessionRequest(t, key, http.MethodPost, "/auth/logout"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("logout without CSRF = %d, want 403", rec.Code)
	}

	req := sessionRequest(t, key, http.MethodPost, "/auth/logout")
	req.Header.Set("X-CSRF-Token", "csrf-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("logout with CSRF = %d, want 302", rec.Code)
	}
	if cookies := rec.Result().Cookies(); len(cookies) == 0 || cookies[0].MaxAge >= 0 {
		t.Fatalf("expected a clearing cookie, got %+v", cookies)
	}
}

func TestWebHandler_NoRouteReturnsDataWithoutSession(t *testing.T) {
	handler, _ := newWebHandler(t)
	paths := []string{
		"/", "/sites", "/sites/new", "/sites/x/edit", "/sites/x/wgconf",
		"/sites/x/wgconf/download", "/settings", "/topology", "/export",
		"/import", "/throughput", "/metrics", "/healthz", "/auth/logout",
	}
	for _, path := range paths {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code == http.StatusOK {
			t.Errorf("GET %s without a session returned 200; want a redirect or 401", path)
		}
	}
}
