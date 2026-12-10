package oidcauth

import (
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/websession"
)

var testKey = randomTestKey()

func randomTestKey() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	return key
}

// fakeAuthenticator exercises Middleware without needing New (which
// requires a real, reachable OIDC issuer for discovery).
func fakeAuthenticator() *Authenticator {
	return &Authenticator{cfg: Config{SessionKey: testKey, CookieName: websession.DefaultCookieName}}
}

func TestMiddleware_RedirectsWithoutCookie(t *testing.T) {
	a := fakeAuthenticator()
	called := false
	handler := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if called {
		t.Fatal("handler should not run without a valid session cookie")
	}
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/auth/login" {
		t.Fatalf("expected a redirect to /auth/login, got status %d location %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestMiddleware_AllowsValidSession(t *testing.T) {
	a := fakeAuthenticator()
	var gotSession websession.Session
	handler := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSession, _ = SessionFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	cookieValue, _ := websession.Sign(testKey, websession.Session{Subject: "user-1", Email: "u@example.com", CSRF: "csrf-token", Expiry: time.Now().Add(time.Hour), Version: a.authVersion()})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: websession.DefaultCookieName, Value: cookieValue})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected the handler to run (200), got %d", rec.Code)
	}
	if gotSession.Subject != "user-1" {
		t.Errorf("SessionFromContext subject = %q, want user-1", gotSession.Subject)
	}
}

func TestMiddleware_RejectsPostWithoutCSRF(t *testing.T) {
	a := fakeAuthenticator()
	handler := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler should not run without a CSRF token")
	}))

	cookieValue, _ := websession.Sign(testKey, websession.Session{Subject: "user-1", CSRF: "csrf-token", Expiry: time.Now().Add(time.Hour), Version: a.authVersion()})
	req := httptest.NewRequest(http.MethodPost, "/sites/new", nil)
	req.AddCookie(&http.Cookie{Name: websession.DefaultCookieName, Value: cookieValue})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestMiddleware_AllowsPostWithCSRF(t *testing.T) {
	a := fakeAuthenticator()
	handler := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	cookieValue, _ := websession.Sign(testKey, websession.Session{Subject: "user-1", CSRF: "csrf-token", Expiry: time.Now().Add(time.Hour), Version: a.authVersion()})
	req := httptest.NewRequest(http.MethodPost, "/sites/new", nil)
	req.AddCookie(&http.Cookie{Name: websession.DefaultCookieName, Value: cookieValue})
	req.Header.Set("X-CSRF-Token", "csrf-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
}

func TestSecureEqual(t *testing.T) {
	if secureEqual("", "") || secureEqual("a", "") || secureEqual("", "a") || secureEqual("a", "b") {
		t.Error("empty or different values must not compare equal")
	}
	if !secureEqual("same", "same") {
		t.Error("identical non-empty values should compare equal")
	}
}

func TestMiddleware_RejectsExpiredSession(t *testing.T) {
	a := fakeAuthenticator()
	handler := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler should not run with an expired session")
	}))

	cookieValue, _ := websession.Sign(testKey, websession.Session{Subject: "user-1", CSRF: "csrf-token", Expiry: time.Now().Add(-time.Hour)})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: websession.DefaultCookieName, Value: cookieValue})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("expected a redirect for an expired session, got %d", rec.Code)
	}
}

func TestAuthenticator_Allowlist(t *testing.T) {
	open := &Authenticator{}
	if allowed, viaEmail := open.allowed("subject-1", "user@example.com"); !allowed || viaEmail {
		t.Error("an empty allowlist should allow any authenticated account by subject")
	}

	restricted := &Authenticator{cfg: Config{
		AllowedSubjects: []string{"subject-1"},
		AllowedEmails:   []string{"admin@example.com"},
	}}
	cases := []struct {
		subject, email string
		want, viaEmail bool
	}{
		{"subject-1", "other@example.com", true, false},
		{"subject-2", "ADMIN@example.com", true, true},
		{"subject-2", "other@example.com", false, false},
		{"", "", false, false},
	}
	for _, tc := range cases {
		got, viaEmail := restricted.allowed(tc.subject, tc.email)
		if got != tc.want || viaEmail != tc.viaEmail {
			t.Errorf("allowed(%q, %q) = (%v, %v), want (%v, %v)", tc.subject, tc.email, got, viaEmail, tc.want, tc.viaEmail)
		}
	}
}

func TestMiddleware_RejectsOldAllowlistVersion(t *testing.T) {
	a := fakeAuthenticator()
	cookieValue, _ := websession.Sign(testKey, websession.Session{
		Subject: "user-1", CSRF: "csrf-token", Expiry: time.Now().Add(time.Hour), Version: "old-allowlist",
	})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: websession.DefaultCookieName, Value: cookieValue})
	rec := httptest.NewRecorder()
	a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("an old allowlist version must not reach the handler")
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("old session status = %d, want a login redirect", rec.Code)
	}
}
