package websession

import (
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

var testKey = randomTestKey()

func randomTestKey() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	return key
}

func newSession() Session {
	return Session{Subject: "user-1", Email: "user@example.com", CSRF: "csrf-token", Expiry: time.Now().Add(time.Hour)}
}

func TestSignParse_RoundTrip(t *testing.T) {
	want := newSession()
	cookie, err := Sign(testKey, want)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	got, err := Parse(testKey, cookie)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got.Subject != want.Subject || got.Email != want.Email || got.CSRF != want.CSRF {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestParse_RejectsTamperedCookie(t *testing.T) {
	cookie, _ := Sign(testKey, newSession())
	parts := strings.SplitN(cookie, ".", 2)
	if len(parts) != 2 || parts[1] == "" {
		t.Fatalf("unexpected cookie shape %q", cookie)
	}
	// Change the first signature character, which always changes a real
	// byte. Flipping the last character can land in unused base64 bits.
	repl := byte('A')
	if parts[1][0] == 'A' {
		repl = 'B'
	}
	tampered := parts[0] + "." + string(repl) + parts[1][1:]
	if _, err := Parse(testKey, tampered); err == nil {
		t.Fatal("expected an error for a tampered signature, got nil")
	}
}

func TestParse_RejectsWrongKey(t *testing.T) {
	cookie, _ := Sign(testKey, newSession())
	if _, err := Parse([]byte("a-completely-different-key-here"), cookie); err == nil {
		t.Fatal("expected an error verifying with the wrong key, got nil")
	}
}

func TestParse_RejectsExpired(t *testing.T) {
	s := newSession()
	s.Expiry = time.Now().Add(-time.Minute)
	cookie, _ := Sign(testKey, s)
	if _, err := Parse(testKey, cookie); err == nil {
		t.Fatal("expected an error for an expired session, got nil")
	}
}

func TestParse_RejectsMissingCSRF(t *testing.T) {
	s := newSession()
	s.CSRF = ""
	cookie, _ := Sign(testKey, s)
	if _, err := Parse(testKey, cookie); err == nil {
		t.Fatal("expected an error for a session without a CSRF token")
	}
}

func TestParse_RejectsMissingSubject(t *testing.T) {
	s := newSession()
	s.Subject = ""
	cookie, _ := Sign(testKey, s)
	if _, err := Parse(testKey, cookie); err == nil {
		t.Fatal("expected an error for a session without a subject")
	}
}

func TestParse_RejectsGarbage(t *testing.T) {
	for _, bad := range []string{"", "not-a-cookie", "a.b.c", "onlyonepart"} {
		if _, err := Parse(testKey, bad); err == nil {
			t.Errorf("expected an error parsing %q, got nil", bad)
		}
	}
}

func TestNewCSRFToken_IsRandom(t *testing.T) {
	a, err := NewCSRFToken()
	if err != nil {
		t.Fatalf("NewCSRFToken: %v", err)
	}
	b, err := NewCSRFToken()
	if err != nil {
		t.Fatalf("NewCSRFToken: %v", err)
	}
	if a == "" || a == b {
		t.Fatalf("tokens should be non-empty and distinct, got %q and %q", a, b)
	}
}

func TestValidateCSRF_SafeMethodsPass(t *testing.T) {
	s := newSession()
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
		if !ValidateCSRF(httptest.NewRequest(method, "/", nil), s) {
			t.Errorf("%s should not require a CSRF token", method)
		}
	}
}

func TestValidateCSRF_AcceptsHeaderToken(t *testing.T) {
	s := newSession()
	r := httptest.NewRequest(http.MethodPost, "/sites/new", nil)
	r.Header.Set("X-CSRF-Token", s.CSRF)
	if !ValidateCSRF(r, s) {
		t.Fatal("expected the header token to validate")
	}
}

func TestValidateCSRF_AcceptsFormToken(t *testing.T) {
	s := newSession()
	form := url.Values{"csrf_token": {s.CSRF}}
	r := httptest.NewRequest(http.MethodPost, "/sites/new", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if !ValidateCSRF(r, s) {
		t.Fatal("expected the form token to validate")
	}
}

func TestValidateCSRF_AcceptsQueryTokenForMultipart(t *testing.T) {
	s := newSession()
	r := httptest.NewRequest(http.MethodPost, "/import?csrf_token="+url.QueryEscape(s.CSRF), nil)
	r.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	if !ValidateCSRF(r, s) {
		t.Fatal("expected the query token to validate without reading the multipart body")
	}
}

// A query token is only for multipart uploads; anywhere else it would put
// the token in URLs that proxies log.
func TestValidateCSRF_RejectsQueryTokenOutsideMultipart(t *testing.T) {
	s := newSession()
	for _, ct := range []string{"", "application/x-www-form-urlencoded", "application/json"} {
		r := httptest.NewRequest(http.MethodPost, "/sites/new?csrf_token="+url.QueryEscape(s.CSRF), nil)
		if ct != "" {
			r.Header.Set("Content-Type", ct)
		}
		if ValidateCSRF(r, s) {
			t.Errorf("content type %q: query token should not validate", ct)
		}
	}
}

func TestValidateCSRF_RejectsMissingOrWrongToken(t *testing.T) {
	s := newSession()
	for _, token := range []string{"", "wrong"} {
		r := httptest.NewRequest(http.MethodPost, "/sites/new", nil)
		if token != "" {
			r.Header.Set("X-CSRF-Token", token)
		}
		if ValidateCSRF(r, s) {
			t.Errorf("token %q should not validate", token)
		}
	}
}

func TestDeny_APIRequestGets401(t *testing.T) {
	rec := httptest.NewRecorder()
	Deny(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestDeny_PageRequestRedirectsToLogin(t *testing.T) {
	rec := httptest.NewRecorder()
	Deny(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/auth/login" {
		t.Fatalf("status=%d location=%q, want a redirect to /auth/login", rec.Code, rec.Header().Get("Location"))
	}
}

func TestRevoke_RejectsRevokedSessionOnly(t *testing.T) {
	key := randomTestKey()
	mk := func(csrf string) (Session, string) {
		s := Session{Subject: "admin", CSRF: csrf, Expiry: time.Now().Add(time.Hour)}
		v, err := Sign(key, s)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		return s, v
	}
	gone, goneCookie := mk("revoke-test-gone")
	_, keptCookie := mk("revoke-test-kept")

	Revoke(gone)
	if _, err := Parse(key, goneCookie); err == nil {
		t.Error("Parse accepted a revoked session")
	}
	if _, err := Parse(key, keptCookie); err != nil {
		t.Errorf("Parse rejected an unrelated session: %v", err)
	}
}

func TestRevoke_PrunesExpiredEntries(t *testing.T) {
	Revoke(Session{Subject: "admin", CSRF: "revoke-test-expired", Expiry: time.Now().Add(-time.Minute)})
	Revoke(Session{Subject: "admin", CSRF: "revoke-test-live", Expiry: time.Now().Add(time.Hour)})
	revoked.mu.Lock()
	_, stale := revoked.m["revoke-test-expired"]
	revoked.mu.Unlock()
	if stale {
		t.Error("an already-expired session was kept in the revocation list")
	}
}
