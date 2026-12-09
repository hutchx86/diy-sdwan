// Package passwordauth is the fallback web UI login for operators who do
// not want to run an OIDC provider: one local username and password, checked
// with bcrypt and stored in a JSON file.
//
// Failed attempts are rate limited per client address (see failureLimiter),
// but it is still meant for a single-admin tool behind -trusted-proxy-addr
// and/or a firewall, not for direct exposure to the internet.
package passwordauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/hutchx86/diy-sdwan/internal/websession"
)

// Credentials is the on-disk shape of the password file: exactly one
// user, matching the single-operator model everywhere else in this
// project (see site.DefaultUniFiSiteID's doc comment for the same
// single-tenant assumption elsewhere).
type Credentials struct {
	Username     string `json:"username"`
	PasswordHash string `json:"passwordHash"` // bcrypt, never the raw password
}

// LoadCredentials reads and parses the credentials file at path.
func LoadCredentials(path string) (Credentials, error) {
	file, err := os.Open(path)
	if err != nil {
		return Credentials{}, fmt.Errorf("passwordauth: reading %s: %w", path, err)
	}
	defer file.Close()
	// Check the mode on the opened file, so it is the file that is read.
	info, err := file.Stat()
	if err != nil {
		return Credentials{}, fmt.Errorf("passwordauth: stat %s: %w", path, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return Credentials{}, fmt.Errorf("passwordauth: %s must not be readable by group or others (mode %04o)", path, info.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(file, 1<<20))
	if err != nil {
		return Credentials{}, fmt.Errorf("passwordauth: reading %s: %w", path, err)
	}
	var c Credentials
	if err := json.Unmarshal(data, &c); err != nil {
		return Credentials{}, fmt.Errorf("passwordauth: parsing %s: %w", path, err)
	}
	if c.Username == "" || c.PasswordHash == "" {
		return Credentials{}, fmt.Errorf("passwordauth: %s is missing username or passwordHash", path)
	}
	return c, nil
}

// version identifies the credential that issued a session. A password change
// writes a new bcrypt hash, so old cookies stop matching on the next request.
func (c Credentials) version() string {
	sum := sha256.Sum256([]byte(c.Username + "\x00" + c.PasswordHash))
	return hex.EncodeToString(sum[:])
}

// SessionVersion returns the version a session issued under these
// credentials must carry. It is exported for the web-handler test fixtures.
func (c Credentials) SessionVersion() string { return c.version() }

// SetPassword bcrypt-hashes password and writes {username, passwordHash}
// to path, replacing whatever was there (single user, so "set" is also
// "create" and "change"). Written mode 0600, atomically (temp file +
// rename), same pattern as site.Inventory.Save, for the same reason:
// never leave a half-written credentials file on a crash mid-write.
func SetPassword(path, username, password string) error {
	if username == "" {
		return fmt.Errorf("passwordauth: username must not be empty")
	}
	if password == "" {
		return fmt.Errorf("passwordauth: password must not be empty")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("passwordauth: hashing password: %w", err)
	}
	data, err := json.MarshalIndent(Credentials{Username: username, PasswordHash: string(hash)}, "", "  ")
	if err != nil {
		return fmt.Errorf("passwordauth: encoding credentials: %w", err)
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".passwd-*.json.tmp")
	if err != nil {
		return fmt.Errorf("passwordauth: creating temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) // no-op once the rename below succeeds

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("passwordauth: writing temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("passwordauth: syncing temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("passwordauth: closing temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return fmt.Errorf("passwordauth: setting permissions on temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("passwordauth: renaming into place at %s: %w", path, err)
	}
	return nil
}

// Config configures an Authenticator.
type Config struct {
	// CredentialsPath is re-read on every login attempt (not cached at
	// startup) so `sdwand set-password` takes effect without a
	// daemon restart, same "always reflects what's on disk" choice
	// webui.Server makes for the site inventory.
	CredentialsPath string

	// SessionKey signs the sdwand's own session cookie, the exact
	// same key oidcauth would use, so switching -auth-mode doesn't
	// require also managing a second key.
	SessionKey []byte

	CookieName   string // default websession.DefaultCookieName
	CookieSecure bool   // set true when served over HTTPS (i.e. always, once behind Pangolin)
}

// Authenticator is a local username/password login backend.
type Authenticator struct {
	cfg     Config
	limiter *failureLimiter
}

// New validates cfg. It does not require the credentials file to exist
// yet, that lets `serve` start up before the first `set-password` call,
// failing logins (not startup) until one is set.
func New(cfg Config) (*Authenticator, error) {
	if len(cfg.SessionKey) < 32 {
		return nil, fmt.Errorf("passwordauth: SessionKey must be at least 32 bytes, got %d", len(cfg.SessionKey))
	}
	if cfg.CredentialsPath == "" {
		return nil, fmt.Errorf("passwordauth: CredentialsPath must be set")
	}
	if cfg.CookieName == "" {
		cfg.CookieName = websession.DefaultCookieName
	}
	return &Authenticator{cfg: cfg, limiter: newFailureLimiter()}, nil
}

// LoginFormHandler renders the username/password form. A "?err=1" query
// param (set by LoginHandler's redirect on failure) shows an inline error
// without leaking whether it was the username or the password that was
// wrong; "?err=limit" says the client has hit the failed-attempt limit.
func (a *Authenticator) LoginFormHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	msg := ""
	switch r.URL.Query().Get("err") {
	case "1":
		msg = msgBadCredentials
	case "limit":
		msg = msgTooManyAttempts
	}
	w.Write([]byte(loginPage(msg)))
}

// LoginHandler checks the submitted username/password against the
// credentials file and, on success, mints a session cookie identical in
// shape to oidcauth's (Subject = username, no email). Always takes the
// same amount of work through bcrypt.CompareHashAndPassword regardless of
// whether the username matched, so a wrong username isn't distinguishable
// by timing from a wrong password for the right one.
func (a *Authenticator) LoginHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	client := clientKey(r)
	// Checked before bcrypt, so a blocked client costs no hashing work.
	if !a.limiter.allowed(client) {
		http.Redirect(w, r, "/auth/login?err=limit", http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/auth/login?err=1", http.StatusFound)
		return
	}
	username := r.FormValue("username")
	password := r.FormValue("password")

	creds, err := LoadCredentials(a.cfg.CredentialsPath)
	if err != nil {
		// No credentials file yet, or it's unreadable, still run
		// CompareHashAndPassword against a fixed dummy hash so this path
		// costs the same as a real mismatch, not an early return.
		bcrypt.CompareHashAndPassword([]byte(dummyHash), []byte(password))
		a.limiter.fail(client)
		http.Redirect(w, r, "/auth/login?err=1", http.StatusFound)
		return
	}

	// Constant-time-ish: run the (comparatively slow) bcrypt check
	// regardless of whether the username matched, then combine both
	// results, otherwise a wrong username short-circuits fast and a
	// timing difference tells an attacker the username exists.
	pwErr := bcrypt.CompareHashAndPassword([]byte(creds.PasswordHash), []byte(password))
	if username != creds.Username || pwErr != nil {
		a.limiter.fail(client)
		http.Redirect(w, r, "/auth/login?err=1", http.StatusFound)
		return
	}

	a.limiter.succeed(client)

	csrf, err := websession.NewCSRFToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := websession.Session{Subject: username, CSRF: csrf, Expiry: time.Now().Add(24 * time.Hour), Version: creds.version()}
	cookieValue, err := websession.Sign(a.cfg.SessionKey, session)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     a.cfg.CookieName,
		Value:    cookieValue,
		Path:     "/",
		HttpOnly: true,
		Secure:   a.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int((24 * time.Hour).Seconds()),
	})
	http.Redirect(w, r, "/", http.StatusFound)
}

// LogoutHandler revokes the session and clears its cookie.
func (a *Authenticator) LogoutHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s, ok := websession.SessionFromContext(r.Context()); ok {
		websession.Revoke(s)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     a.cfg.CookieName,
		Path:     "/",
		HttpOnly: true,
		Secure:   a.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	http.Redirect(w, r, "/auth/login", http.StatusFound)
}

// Middleware requires a valid session cookie and a matching CSRF token on
// state-changing requests. Same contract as oidcauth.Authenticator's, so
// cmd/sdwand can wire in whichever backend -auth-mode selects without the
// rest of the handler tree caring which one it is.
func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(a.cfg.CookieName)
		if err != nil {
			websession.Deny(w, r)
			return
		}
		session, err := websession.Parse(a.cfg.SessionKey, cookie.Value)
		if err != nil {
			websession.Deny(w, r)
			return
		}
		creds, err := LoadCredentials(a.cfg.CredentialsPath)
		if err != nil || session.Version != creds.version() {
			websession.Deny(w, r)
			return
		}
		if !websession.ValidateCSRF(r, session) {
			http.Error(w, "forbidden: invalid CSRF token", http.StatusForbidden)
			return
		}
		ctx := websession.WithSession(r.Context(), session)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// SessionFromContext returns the Session stored by Middleware, if any.
func SessionFromContext(ctx context.Context) (websession.Session, bool) {
	return websession.SessionFromContext(ctx)
}

// dummyHash is a real bcrypt hash of a fixed, unused string, spent only
// so CompareHashAndPassword has the same cost whether or not a real
// credentials file was loadable. Never matches any real password.
const dummyHash = "$2a$10$C6UzMDM.H6dfI/f/IKcEeO6/8s8N7L9NqUFkPYWORAEuJC0.9J8Ie"
