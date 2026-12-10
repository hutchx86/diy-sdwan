// Package websession is the sdwand's one signed-cookie implementation,
// shared by every web UI auth backend (internal/oidcauth,
// internal/passwordauth) so there is one signing and verification path to
// audit.
package websession

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Session is what the sdwand's own signed cookie carries after a
// successful login, regardless of which backend performed it. It
// deliberately does not carry any IdP token or password, just enough
// identity to show "logged in as", an anti-CSRF token, and an expiry.
type Session struct {
	Subject string    `json:"sub"`
	Email   string    `json:"email"`
	CSRF    string    `json:"csrf"`
	Expiry  time.Time `json:"exp"`
	// Version identifies the credential/authorization state that issued the
	// session. A password change or allowlist change makes old cookies fail
	// without logging every other backend out.
	Version string `json:"ver,omitempty"`
}

// DefaultCookieName is host-only, Secure and Path=/, as the __Host-
// prefix requires. A sibling subdomain cannot set or shadow it.
const DefaultCookieName = "__Host-sdwand_session"

var ErrInvalidSession = errors.New("websession: invalid or expired session")

// Sign encodes and HMAC-signs s using key, producing an opaque cookie
// value. This is integrity (tamper-evidence), not confidentiality;
// Subject/Email aren't secret, so a signed-but-readable cookie is fine;
// nothing sensitive (API keys, WireGuard/password credentials) ever goes
// near it.
func Sign(key []byte, s Session) (string, error) {
	data, err := json.Marshal(s)
	if err != nil {
		return "", fmt.Errorf("websession: encoding session: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(data) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Parse verifies cookieValue's signature against key and checks expiry,
// returning the Session if both hold. A session without a subject or CSRF
// token is rejected, so a pre-CSRF cookie cannot survive an upgrade.
func Parse(key []byte, cookieValue string) (Session, error) {
	parts := strings.SplitN(cookieValue, ".", 2)
	if len(parts) != 2 {
		return Session{}, ErrInvalidSession
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Session{}, ErrInvalidSession
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Session{}, ErrInvalidSession
	}

	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return Session{}, ErrInvalidSession
	}

	var s Session
	if err := json.Unmarshal(data, &s); err != nil {
		return Session{}, ErrInvalidSession
	}
	if s.Subject == "" || s.CSRF == "" || time.Now().After(s.Expiry) {
		return Session{}, ErrInvalidSession
	}
	if isRevoked(s.CSRF) {
		return Session{}, ErrInvalidSession
	}
	return s, nil
}

// revoked remembers logged-out sessions until they expire, keyed by their
// CSRF token (random and unique per session), so a copied cookie stops
// working at logout instead of at expiry. It lives in memory: a daemon
// restart forgets it. Changing the session key ends every session.
var revoked = struct {
	mu sync.Mutex
	m  map[string]time.Time
}{m: make(map[string]time.Time)}

// Revoke makes Parse reject s from now until it expires. Expired entries
// are pruned here, so the list only holds sessions that could still be used.
func Revoke(s Session) {
	if s.CSRF == "" {
		return
	}
	now := time.Now()
	revoked.mu.Lock()
	defer revoked.mu.Unlock()
	for k, exp := range revoked.m {
		if now.After(exp) {
			delete(revoked.m, k)
		}
	}
	if now.Before(s.Expiry) {
		revoked.m[s.CSRF] = s.Expiry
	}
}

func isRevoked(csrf string) bool {
	revoked.mu.Lock()
	defer revoked.mu.Unlock()
	_, ok := revoked.m[csrf]
	return ok
}

// NewCSRFToken returns a fresh random token for a session.
func NewCSRFToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("websession: generating CSRF token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// MaxUploadBytes caps a multipart request body: an 8 MiB bundle plus the
// form around it.
const MaxUploadBytes = 8<<20 + 64<<10

// ValidateCSRF reports whether r carries s's CSRF token. Safe methods pass
// without a token. The token may arrive in the X-CSRF-Token header or a
// urlencoded form field. Multipart requests may also use the csrf_token
// query parameter. Other requests may not: a token in a URL can end up in
// proxy and access logs. Reading a multipart body here limits it to
// MaxUploadBytes.
func ValidateCSRF(r *http.Request, s Session) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	multipart := strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data")
	token := r.Header.Get("X-CSRF-Token")
	if token == "" && multipart {
		// The import form carries the token as a hidden multipart field.
		// Query tokens are still accepted for older clients, but they end
		// up in proxy logs, so new forms must not use them.
		token = r.URL.Query().Get("csrf_token")
		if token == "" {
			// Parse the form early so the hidden field is visible. This
			// runs before any handler, so the cap has to be set here, or
			// an oversized upload is written to disk in full.
			r.Body = http.MaxBytesReader(nil, r.Body, MaxUploadBytes)
			if err := r.ParseMultipartForm(8 << 20); err == nil {
				token = r.FormValue("csrf_token")
			}
		}
	}
	if token == "" && !multipart {
		if err := r.ParseForm(); err == nil {
			token = r.PostFormValue("csrf_token")
		}
	}
	return token != "" && s.CSRF != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.CSRF)) == 1
}

// Deny rejects an unauthenticated request. API-style requests get a 401,
// not a redirect to the login page, so a scraper or JSON client never
// mistakes the login HTML for data.
func Deny(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/metrics") ||
		strings.HasPrefix(r.URL.Path, "/healthz") ||
		strings.Contains(r.Header.Get("Accept"), "application/json") {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"authentication required"}`))
		return
	}
	http.Redirect(w, r, "/auth/login", http.StatusFound)
}

type sessionContextKey struct{}

// WithSession returns a context carrying s.
func WithSession(ctx context.Context, s Session) context.Context {
	return context.WithValue(ctx, sessionContextKey{}, s)
}

// SessionFromContext returns the Session stored by an auth middleware.
func SessionFromContext(ctx context.Context) (Session, bool) {
	s, ok := ctx.Value(sessionContextKey{}).(Session)
	return s, ok
}
