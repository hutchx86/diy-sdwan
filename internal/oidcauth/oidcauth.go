// Package oidcauth makes the web UI an OIDC relying party. Authentik is the
// reference provider, but any standards-compliant issuer works.
//
// Authentik signs ID tokens with HS256 unless a signing key is selected in
// the provider. That is rejected here (New accepts RS256 only) and surfaces
// as "unexpected signature algorithm". CallbackHandler logs the real error
// server-side so this class of failure is diagnosable from the daemon log.
package oidcauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/hutchx86/diy-sdwan/internal/websession"
)

// Config configures the Authenticator. IssuerURL, ClientID, ClientSecret,
// RedirectURL and SessionKey are required. CookieName and CookieSecure have
// defaults; the allowlists are optional.
type Config struct {
	IssuerURL    string // e.g. "https://authentik.example.com/application/o/sdwand/"
	ClientID     string
	ClientSecret string
	RedirectURL  string // e.g. "https://sdwand.example.com/auth/callback"

	// SessionKey signs the sdwand's own session cookie. Unrelated to
	// any OIDC secret, generate 32 random bytes once and keep them
	// stable; rotating this logs everyone out.
	SessionKey []byte

	CookieName   string // default websession.DefaultCookieName
	CookieSecure bool   // set true when served over HTTPS (i.e. always, once behind Pangolin)

	// AllowedSubjects and AllowedEmails restrict which authenticated
	// accounts may use the UI. Empty means any account the issuer
	// authenticates for this client ID is allowed.
	AllowedSubjects []string
	AllowedEmails   []string
}

const (
	stateCookieName = "__Host-sdwand_oauth_state"
	nonceCookieName = "__Host-sdwand_oauth_nonce"
)

// Authenticator is an OIDC relying party for one Authentik application.
type Authenticator struct {
	cfg      Config
	verifier *oidc.IDTokenVerifier
	oauth2   oauth2.Config
}

// New performs OIDC discovery against cfg.IssuerURL. Requires the issuer
// to actually be reachable, there's no offline/static-config path,
// matching how every other OIDC relying party library works.
func New(ctx context.Context, cfg Config) (*Authenticator, error) {
	if len(cfg.SessionKey) < 32 {
		return nil, fmt.Errorf("oidcauth: SessionKey must be at least 32 bytes, got %d", len(cfg.SessionKey))
	}
	if cfg.CookieName == "" {
		cfg.CookieName = websession.DefaultCookieName
	}

	provider, err := oidc.NewProvider(ctx, cfg.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("oidcauth: discovering issuer %s: %w", cfg.IssuerURL, err)
	}

	return &Authenticator{
		cfg:      cfg,
		verifier: provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		oauth2: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.RedirectURL,
			Endpoint:     provider.Endpoint(),
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
		},
	}, nil
}

// LoginHandler redirects the browser to the authorization endpoint with a
// random state and nonce, both stashed in short-lived cookies. State
// protects the callback against CSRF; the nonce binds the ID token to this
// login attempt.
func (a *Authenticator) LoginHandler(w http.ResponseWriter, r *http.Request) {
	state, err := randomState()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce, err := randomState()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	setTempCookie(w, stateCookieName, state, a.cfg.CookieSecure)
	setTempCookie(w, nonceCookieName, nonce, a.cfg.CookieSecure)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, a.oauth2.AuthCodeURL(state, oidc.Nonce(nonce)), http.StatusFound)
}

// CallbackHandler completes the auth-code exchange, verifies the returned
// ID token and nonce, and mints the sdwand's own session cookie.
func (a *Authenticator) CallbackHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	stateCookie, err := r.Cookie(stateCookieName)
	nonceCookie, nerr := r.Cookie(nonceCookieName)
	if err != nil || nerr != nil ||
		!secureEqual(r.URL.Query().Get("state"), stateCookie.Value) ||
		nonceCookie.Value == "" {
		http.Error(w, "invalid OAuth state", http.StatusBadRequest)
		return
	}
	nonce := nonceCookie.Value
	clearTempCookie(w, stateCookieName, a.cfg.CookieSecure)
	clearTempCookie(w, nonceCookieName, a.cfg.CookieSecure)

	token, err := a.oauth2.Exchange(r.Context(), r.URL.Query().Get("code"))
	if err != nil {
		log.Printf("oidcauth: token exchange failed: %v", err)
		http.Error(w, "token exchange failed", http.StatusBadGateway)
		return
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		log.Print("oidcauth: token response had no id_token field")
		http.Error(w, "no id_token in token response", http.StatusBadGateway)
		return
	}
	idToken, err := a.verifier.Verify(r.Context(), rawIDToken)
	if err != nil {
		log.Printf("oidcauth: id_token verification failed: %v", err)
		http.Error(w, "id_token verification failed", http.StatusUnauthorized)
		return
	}
	if !secureEqual(idToken.Nonce, nonce) {
		log.Print("oidcauth: id_token nonce mismatch")
		http.Error(w, "id_token verification failed", http.StatusUnauthorized)
		return
	}
	if idToken.Subject == "" {
		log.Print("oidcauth: id_token has no subject")
		http.Error(w, "id_token verification failed", http.StatusUnauthorized)
		return
	}

	var claims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	_ = idToken.Claims(&claims) // email is nice-to-have, not required

	allowed, viaEmail := a.allowed(idToken.Subject, claims.Email)
	if !allowed {
		log.Printf("oidcauth: account %q is not in the allowlist", idToken.Subject)
		http.Error(w, "account is not authorized", http.StatusForbidden)
		return
	}
	if viaEmail && !claims.EmailVerified {
		log.Printf("oidcauth: account %q matched by an unverified email", idToken.Subject)
		http.Error(w, "account is not authorized", http.StatusForbidden)
		return
	}

	csrf, err := websession.NewCSRFToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	session := websession.Session{
		Subject: idToken.Subject,
		Email:   claims.Email,
		CSRF:    csrf,
		Expiry:  time.Now().Add(24 * time.Hour),
		Version: a.authVersion(),
	}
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

// LogoutHandler revokes the session and clears its cookie. It does not also call the
// issuer's end-session endpoint.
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
	http.Redirect(w, r, "/", http.StatusFound)
}

// Middleware requires a valid session cookie and a matching CSRF token on
// state-changing requests. It stores the Session in the request context,
// retrievable with SessionFromContext.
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
		if session.Version != a.authVersion() {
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

// allowed reports whether subject or email matches the configured
// allowlists. With both lists empty, any authenticated account is allowed.
// viaEmail is true when the match came from the email list, which requires a
// verified email claim.
func (a *Authenticator) allowed(subject, email string) (allowed, viaEmail bool) {
	if len(a.cfg.AllowedSubjects) == 0 && len(a.cfg.AllowedEmails) == 0 {
		return true, false
	}
	for _, s := range a.cfg.AllowedSubjects {
		if s == subject {
			return true, false
		}
	}
	for _, e := range a.cfg.AllowedEmails {
		if strings.EqualFold(e, email) {
			return true, true
		}
	}
	return false, false
}

// authVersion hashes the authorization configuration that a session was
// issued under. Changing an allowlist invalidates old sessions on restart.
func (a *Authenticator) authVersion() string {
	subjects := append([]string(nil), a.cfg.AllowedSubjects...)
	emails := append([]string(nil), a.cfg.AllowedEmails...)
	sort.Strings(subjects)
	sort.Strings(emails)
	sum := sha256.Sum256([]byte(strings.Join(subjects, "\x00") + "\x00" + strings.Join(emails, "\x00")))
	return hex.EncodeToString(sum[:])
}

func setTempCookie(w http.ResponseWriter, name, value string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int((10 * time.Minute).Seconds()),
	})
}

func clearTempCookie(w http.ResponseWriter, name string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func secureEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func randomState() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
