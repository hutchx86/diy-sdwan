package passwordauth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFailureLimiter_BlocksAfterMaxFailuresUntilWindowEnds(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := newFailureLimiter()
	l.now = func() time.Time { return now }

	for i := 0; i < maxFailures; i++ {
		if !l.allowed("192.0.2.1") {
			t.Fatalf("attempt %d blocked before the limit", i+1)
		}
		l.fail("192.0.2.1")
	}
	if l.allowed("192.0.2.1") {
		t.Fatal("client allowed after reaching maxFailures")
	}
	if !l.allowed("192.0.2.2") {
		t.Fatal("an unrelated client was blocked")
	}

	now = now.Add(failureWindow)
	if !l.allowed("192.0.2.1") {
		t.Fatal("client still blocked after the window ended")
	}
}

func TestFailureLimiter_SuccessClearsFailures(t *testing.T) {
	l := newFailureLimiter()
	for i := 0; i < maxFailures-1; i++ {
		l.fail("192.0.2.1")
	}
	l.succeed("192.0.2.1")
	l.fail("192.0.2.1")
	if !l.allowed("192.0.2.1") {
		t.Fatal("failures before a successful login still counted")
	}
}

func TestFailureLimiter_BoundsTrackedClients(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := newFailureLimiter()
	l.now = func() time.Time { return now }
	for i := 0; i < maxTrackedClients+10; i++ {
		l.fail(fmt.Sprintf("client-%d", i))
	}
	if len(l.clients) > maxTrackedClients {
		t.Fatalf("tracking %d clients, want at most %d", len(l.clients), maxTrackedClients)
	}
	if l.allowed("one-more") {
		t.Error("a new client was allowed while the table is full of live entries")
	}
	now = now.Add(failureWindow)
	if !l.allowed("one-more") {
		t.Error("a new client was refused after every entry expired")
	}
}

func TestLoginHandler_RateLimitsFailedAttempts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.json")
	if err := SetPassword(path, "admin", "hunter2"); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	a := newTestAuthenticator(t, path)
	login := func(password string) *httptest.ResponseRecorder {
		form := url.Values{"username": {"admin"}, "password": {password}}
		req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "192.0.2.7:51000"
		rec := httptest.NewRecorder()
		a.LoginHandler(rec, req)
		return rec
	}

	for i := 0; i < maxFailures; i++ {
		if loc := login("wrong").Header().Get("Location"); loc != "/auth/login?err=1" {
			t.Fatalf("attempt %d: Location = %q, want /auth/login?err=1", i+1, loc)
		}
	}
	// Once blocked, even the right password is refused, or the limit would
	// still leak which guess was correct.
	rec := login("hunter2")
	if loc := rec.Header().Get("Location"); loc != "/auth/login?err=limit" {
		t.Fatalf("Location = %q, want /auth/login?err=limit", loc)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Error("a blocked client was given a session cookie")
	}
}

func TestLoginFormHandler_ShowsRateLimitMessage(t *testing.T) {
	a := newTestAuthenticator(t, filepath.Join(t.TempDir(), "passwd.json"))
	rec := httptest.NewRecorder()
	a.LoginFormHandler(rec, httptest.NewRequest(http.MethodGet, "/auth/login?err=limit", nil))
	if !strings.Contains(rec.Body.String(), "Too many failed attempts") {
		t.Error("expected the rate-limit banner with ?err=limit")
	}
}
