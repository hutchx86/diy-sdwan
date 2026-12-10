package passwordauth

import (
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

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

func TestSetPassword_ThenLoadCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.json")
	if err := SetPassword(path, "admin", "hunter2"); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	creds, err := LoadCredentials(path)
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	if creds.Username != "admin" {
		t.Errorf("Username = %q, want admin", creds.Username)
	}
	if creds.PasswordHash == "" || creds.PasswordHash == "hunter2" {
		t.Errorf("PasswordHash = %q, want a bcrypt hash, not the raw password", creds.PasswordHash)
	}
}

func TestLoadCredentials_RejectsLoosePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := LoadCredentials(path); err == nil || !strings.Contains(err.Error(), "readable by group or others") {
		t.Fatalf("LoadCredentials = %v, want a permissions error", err)
	}
}

func TestSetPassword_RejectsEmptyFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.json")
	if err := SetPassword(path, "", "hunter2"); err == nil {
		t.Error("expected an error for an empty username")
	}
	if err := SetPassword(path, "admin", ""); err == nil {
		t.Error("expected an error for an empty password")
	}
}

func TestSetPassword_Overwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.json")
	if err := SetPassword(path, "admin", "first-pass"); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	if err := SetPassword(path, "admin", "second-pass"); err != nil {
		t.Fatalf("SetPassword (overwrite): %v", err)
	}
	creds, _ := LoadCredentials(path)
	if err := bcrypt.CompareHashAndPassword([]byte(creds.PasswordHash), []byte("second-pass")); err != nil {
		t.Error("expected the second password to now be the valid one")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(creds.PasswordHash), []byte("first-pass")); err == nil {
		t.Error("expected the first password to no longer work after overwrite")
	}
}

func newTestAuthenticator(t *testing.T, credsPath string) *Authenticator {
	t.Helper()
	a, err := New(Config{CredentialsPath: credsPath, SessionKey: testKey})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a
}

func TestLoginHandler_CorrectCredentialsSetsCookieAndRedirects(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.json")
	SetPassword(path, "admin", "hunter2")
	a := newTestAuthenticator(t, path)

	form := url.Values{"username": {"admin"}, "password": {"hunter2"}}
	req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	a.LoginHandler(rec, req)

	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("status=%d location=%q, want 302 to /", rec.Code, rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != websession.DefaultCookieName || cookies[0].Value == "" {
		t.Fatalf("expected a session cookie to be set, got %+v", cookies)
	}
}

func TestLoginHandler_WrongPasswordRedirectsWithError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.json")
	SetPassword(path, "admin", "hunter2")
	a := newTestAuthenticator(t, path)

	form := url.Values{"username": {"admin"}, "password": {"wrong"}}
	req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	a.LoginHandler(rec, req)

	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/auth/login?err=1" {
		t.Fatalf("status=%d location=%q, want 302 to /auth/login?err=1", rec.Code, rec.Header().Get("Location"))
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Error("expected no cookie to be set on a failed login")
	}
}

func TestLoginHandler_WrongUsernameRedirectsWithError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.json")
	SetPassword(path, "admin", "hunter2")
	a := newTestAuthenticator(t, path)

	form := url.Values{"username": {"nope"}, "password": {"hunter2"}}
	req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	a.LoginHandler(rec, req)

	if rec.Header().Get("Location") != "/auth/login?err=1" {
		t.Fatalf("Location = %q, want /auth/login?err=1", rec.Header().Get("Location"))
	}
}

func TestLoginHandler_NoCredentialsFileYetFailsGracefully(t *testing.T) {
	path := filepath.Join(t.TempDir(), "never-created.json")
	a := newTestAuthenticator(t, path)

	form := url.Values{"username": {"admin"}, "password": {"hunter2"}}
	req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	a.LoginHandler(rec, req)

	if rec.Header().Get("Location") != "/auth/login?err=1" {
		t.Fatalf("Location = %q, want /auth/login?err=1 (missing credentials file should fail, not panic)", rec.Header().Get("Location"))
	}
}

func TestLoginFormHandler_RendersFormAndErrorBanner(t *testing.T) {
	a := newTestAuthenticator(t, filepath.Join(t.TempDir(), "passwd.json"))

	rec := httptest.NewRecorder()
	a.LoginFormHandler(rec, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	if !strings.Contains(rec.Body.String(), `name="username"`) || !strings.Contains(rec.Body.String(), `name="password"`) {
		t.Error("expected a username/password form")
	}
	if strings.Contains(rec.Body.String(), "Incorrect username or password") {
		t.Error("did not expect an error banner without ?err=1")
	}

	rec = httptest.NewRecorder()
	a.LoginFormHandler(rec, httptest.NewRequest(http.MethodGet, "/auth/login?err=1", nil))
	if !strings.Contains(rec.Body.String(), "Incorrect username or password") {
		t.Error("expected an error banner with ?err=1")
	}
}

func TestMiddleware_RedirectsWithoutCookie(t *testing.T) {
	a := newTestAuthenticator(t, filepath.Join(t.TempDir(), "passwd.json"))
	called := false
	handler := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if called {
		t.Fatal("handler should not run without a valid session cookie")
	}
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/auth/login" {
		t.Fatalf("expected a redirect to /auth/login, got status %d location %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestMiddleware_AllowsValidSession(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.json")
	if err := SetPassword(path, "admin", "hunter2"); err != nil {
		t.Fatal(err)
	}
	creds, _ := LoadCredentials(path)
	a := newTestAuthenticator(t, path)
	var gotSession websession.Session
	handler := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSession, _ = SessionFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	cookieValue, _ := websession.Sign(testKey, websession.Session{Subject: "admin", CSRF: "csrf-token", Expiry: time.Now().Add(time.Hour), Version: creds.version()})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: websession.DefaultCookieName, Value: cookieValue})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected the handler to run (200), got %d", rec.Code)
	}
	if gotSession.Subject != "admin" {
		t.Errorf("SessionFromContext subject = %q, want admin", gotSession.Subject)
	}
}

func TestMiddleware_RejectsPostWithoutCSRF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.json")
	if err := SetPassword(path, "admin", "hunter2"); err != nil {
		t.Fatal(err)
	}
	creds, _ := LoadCredentials(path)
	a := newTestAuthenticator(t, path)
	handler := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler should not run without a CSRF token")
	}))

	cookieValue, _ := websession.Sign(testKey, websession.Session{Subject: "admin", CSRF: "csrf-token", Expiry: time.Now().Add(time.Hour), Version: creds.version()})
	req := httptest.NewRequest(http.MethodPost, "/settings", nil)
	req.AddCookie(&http.Cookie{Name: websession.DefaultCookieName, Value: cookieValue})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestMiddleware_AllowsPostWithCSRF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.json")
	if err := SetPassword(path, "admin", "hunter2"); err != nil {
		t.Fatal(err)
	}
	creds, _ := LoadCredentials(path)
	a := newTestAuthenticator(t, path)
	handler := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	cookieValue, _ := websession.Sign(testKey, websession.Session{Subject: "admin", CSRF: "csrf-token", Expiry: time.Now().Add(time.Hour), Version: creds.version()})
	req := httptest.NewRequest(http.MethodPost, "/settings", nil)
	req.AddCookie(&http.Cookie{Name: websession.DefaultCookieName, Value: cookieValue})
	req.Header.Set("X-CSRF-Token", "csrf-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
}

func TestLogoutHandler_ClearsCookie(t *testing.T) {
	a := newTestAuthenticator(t, filepath.Join(t.TempDir(), "passwd.json"))
	rec := httptest.NewRecorder()
	a.LogoutHandler(rec, httptest.NewRequest(http.MethodGet, "/auth/logout", nil))

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].MaxAge >= 0 {
		t.Fatalf("expected a clearing cookie (negative MaxAge), got %+v", cookies)
	}
}

func TestNew_RejectsShortSessionKey(t *testing.T) {
	if _, err := New(Config{CredentialsPath: "x.json", SessionKey: []byte("too-short")}); err == nil {
		t.Fatal("expected an error for a session key under 32 bytes")
	}
}

func TestNew_RejectsEmptyCredentialsPath(t *testing.T) {
	if _, err := New(Config{SessionKey: testKey}); err == nil {
		t.Fatal("expected an error for an empty CredentialsPath")
	}
}

func TestLogoutHandler_RevokesSessionCookie(t *testing.T) {
	a := newTestAuthenticator(t, filepath.Join(t.TempDir(), "passwd.json"))
	logout := a.Middleware(http.HandlerFunc(a.LogoutHandler))
	page := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	const csrf = "logout-revocation-token"
	cookieValue, _ := websession.Sign(testKey, websession.Session{Subject: "admin", CSRF: csrf, Expiry: time.Now().Add(time.Hour)})
	cookie := &http.Cookie{Name: websession.DefaultCookieName, Value: cookieValue}

	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	req.AddCookie(cookie)
	req.Header.Set("X-CSRF-Token", csrf)
	rec := httptest.NewRecorder()
	logout.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("logout status = %d, want 302", rec.Code)
	}

	// A copy of the cookie kept after logout must no longer authenticate.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	page.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/auth/login" {
		t.Fatalf("replayed cookie after logout: status %d location %q, want a redirect to /auth/login", rec.Code, rec.Header().Get("Location"))
	}
}

func TestMiddleware_RejectsSessionAfterPasswordChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwd.json")
	if err := SetPassword(path, "admin", "first-pass"); err != nil {
		t.Fatal(err)
	}
	creds, _ := LoadCredentials(path)
	a := newTestAuthenticator(t, path)
	cookieValue, _ := websession.Sign(testKey, websession.Session{
		Subject: "admin", CSRF: "csrf-token", Expiry: time.Now().Add(time.Hour), Version: creds.SessionVersion(),
	})
	if err := SetPassword(path, "admin", "second-pass"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: websession.DefaultCookieName, Value: cookieValue})
	rec := httptest.NewRecorder()
	a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("an old credential version must not reach the handler")
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("old session status = %d, want a login redirect", rec.Code)
	}
}
