package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/core"
	"github.com/hutchx86/diy-sdwan/internal/endpointwatch"
	"github.com/hutchx86/diy-sdwan/internal/hubwg"
	"github.com/hutchx86/diy-sdwan/internal/metrics"
	"github.com/hutchx86/diy-sdwan/internal/oidcauth"
	"github.com/hutchx86/diy-sdwan/internal/passwordauth"
	"github.com/hutchx86/diy-sdwan/internal/protocol/unifi"
	"github.com/hutchx86/diy-sdwan/internal/status"
	"github.com/hutchx86/diy-sdwan/internal/trustedproxy"
	"github.com/hutchx86/diy-sdwan/internal/webui"
	"github.com/hutchx86/diy-sdwan/internal/wgstats"
)

// webConfig is every -web-*/-auth-mode/-oidc-*/-password-file/-session-key/
// -trusted-proxy-addr flag bundled together. Addr == "" means "no web UI
// at all" (the daemon still does route-sync).
type webConfig struct {
	Addr string

	// AuthMode selects the identity backend: "oidc" (default, an OIDC
	// issuer such as Authentik) or "password" (local username/password,
	// internal/passwordauth, for operators who don't want to run an
	// external IdP at all).
	AuthMode     string
	PasswordFile string

	OIDCIssuer          string
	OIDCClientID        string
	OIDCClientSecret    string
	OIDCRedirectURL     string
	OIDCAllowedSubjects []string
	OIDCAllowedEmails   []string
	SessionKeyHex       string

	// TrustedProxyAddr, when set, restricts the whole web UI (auth pages
	// included) to requests whose direct TCP peer matches this IP or
	// hostname, see internal/trustedproxy. Empty means "no reverse
	// proxy": direct access is allowed, and OIDC/password auth alone
	// gates it.
	TrustedProxyAddr string
}

// newUIServer builds the web UI's handlers. The auth middleware is added
// by buildHandler.
func (w webConfig) newUIServer(invPath string, tracker *status.Tracker, driftTracker *endpointwatch.Tracker, wgStats wgStatsConfig, hubWG hubWGConfig, hubWGCache *hubwg.HashCache, rep webui.Reporter) *webui.Server {
	uiServer := &webui.Server{
		InvPath: invPath, ClientFactory: clientFactory, FirewallClientFactory: firewallClientFactory,
		Status: tracker, EndpointDrift: driftTracker,
		PinCert:          unifi.FetchCertFingerprint,
		Reporter:         rep,
		ControlKeyPath:   filepath.Join(filepath.Dir(invPath), "control.json"),
		ControlKeyEnvSet: strings.TrimSpace(core.Env("CONTROL_KEY")) != "",
	}
	if wgStats.Enabled {
		uiServer.WGStatsRunner = wgstats.ExecRunner()
		uiServer.WGInterface = wgStats.Interface
		uiServer.WGStatsInterval = wgstats.DefaultRateInterval
	}
	if hubWG.Enabled {
		uiServer.HubWGApplier = &hubwg.Applier{Iface: hubWG.Iface, ConfigDir: hubWG.ConfigDir, Run: hubwg.ExecRunner()}
		uiServer.HubWGForwardRun = hubwg.ExecRunner()
		uiServer.HubWGCache = hubWGCache
	}
	return uiServer
}

// buildHandler assembles the web UI. internal/trustedproxy gates the
// outermost layer when configured; every route except the login and
// callback endpoints sits behind an auth middleware.
func (w webConfig) buildHandler(uiServer *webui.Server) (http.Handler, error) {
	if w.Addr != "" && w.TrustedProxyAddr == "" && !isLoopbackAddr(w.Addr) {
		log.Printf("sdwand: WARNING: web UI listens on %s without -trusted-proxy-addr; "+
			"the session cookie is Secure, so terminate TLS in front of it and do not expose plain HTTP", w.Addr)
	}
	proxyGuard, err := trustedproxy.New(w.TrustedProxyAddr)
	if err != nil {
		return nil, fmt.Errorf("setting up -trusted-proxy-addr: %w", err)
	}
	log.Printf("sdwand: trusted reverse proxy: %s", proxyGuard)

	sessionKey, err := sessionKeyBytes(w.SessionKeyHex)
	if err != nil {
		return nil, err
	}

	switch w.AuthMode {
	case "", "oidc":
		return w.buildOIDCHandler(uiServer, sessionKey, proxyGuard)
	case "password":
		return w.buildPasswordHandler(uiServer, sessionKey, proxyGuard)
	default:
		return nil, fmt.Errorf(`-auth-mode must be "oidc" or "password", got %q`, w.AuthMode)
	}
}

func (w webConfig) buildOIDCHandler(uiServer *webui.Server, sessionKey []byte, proxyGuard *trustedproxy.Guard) (http.Handler, error) {
	if w.OIDCIssuer == "" || w.OIDCClientID == "" || w.OIDCClientSecret == "" || w.OIDCRedirectURL == "" {
		return nil, fmt.Errorf("-auth-mode=oidc (the default) requires -oidc-issuer, -oidc-client-id, -oidc-client-secret, and -oidc-redirect-url " +
			"(or -auth-mode=password for local username/password auth)")
	}
	if !isSecureURL(w.OIDCIssuer) {
		return nil, fmt.Errorf("-oidc-issuer must use https (except on loopback), got %q", w.OIDCIssuer)
	}
	if !isSecureURL(w.OIDCRedirectURL) {
		return nil, fmt.Errorf("-oidc-redirect-url must use https (except on loopback), got %q", w.OIDCRedirectURL)
	}

	if len(w.OIDCAllowedSubjects) == 0 && len(w.OIDCAllowedEmails) == 0 {
		log.Print("sdwand: WARNING: no OIDC subject or email allowlist is configured; " +
			"any account the issuer authenticates for this client ID gets full admin access")
	}
	discoveryCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	auth, err := oidcauth.New(discoveryCtx, oidcauth.Config{
		IssuerURL:       w.OIDCIssuer,
		ClientID:        w.OIDCClientID,
		ClientSecret:    w.OIDCClientSecret,
		RedirectURL:     w.OIDCRedirectURL,
		SessionKey:      sessionKey,
		CookieSecure:    true, // this app has no reason to ever be served over plain HTTP
		AllowedSubjects: w.OIDCAllowedSubjects,
		AllowedEmails:   w.OIDCAllowedEmails,
	})
	if err != nil {
		return nil, fmt.Errorf("setting up OIDC: %w", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/login", auth.LoginHandler)
	mux.HandleFunc("GET /auth/callback", auth.CallbackHandler)
	mux.Handle("POST /auth/logout", auth.Middleware(http.HandlerFunc(auth.LogoutHandler)))
	mux.Handle("/", auth.Middleware(protectedMux(uiServer)))
	// Gate at the outermost layer, ahead of auth: a request that didn't
	// come through the trusted proxy shouldn't even reach the login page.
	return securityHeaders(proxyGuard.Middleware(mux)), nil
}

func (w webConfig) buildPasswordHandler(uiServer *webui.Server, sessionKey []byte, proxyGuard *trustedproxy.Guard) (http.Handler, error) {
	passwordFile := w.PasswordFile
	if passwordFile == "" {
		passwordFile = "passwd.json"
	}
	auth, err := passwordauth.New(passwordauth.Config{
		CredentialsPath: passwordFile,
		SessionKey:      sessionKey,
		CookieSecure:    true, // this app has no reason to ever be served over plain HTTP
	})
	if err != nil {
		return nil, fmt.Errorf("setting up password auth: %w", err)
	}
	if _, err := passwordauth.LoadCredentials(passwordFile); err != nil {
		log.Printf("sdwand: *** -auth-mode=password but %s has no valid credentials yet (%v), "+
			"every login will fail until you run `sdwand set-password <username>` ***", passwordFile, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/login", auth.LoginFormHandler)
	mux.HandleFunc("POST /auth/login", auth.LoginHandler)
	mux.Handle("POST /auth/logout", auth.Middleware(http.HandlerFunc(auth.LogoutHandler)))
	mux.Handle("/", auth.Middleware(protectedMux(uiServer)))
	return securityHeaders(proxyGuard.Middleware(mux)), nil
}

// securityHeaders applies the browser-side hardening headers to every
// response, including the login page. The inline style and script rules are
// needed because the UI is server-rendered with inline assets.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy",
			"default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; "+
				"object-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "+
				"script-src 'self' 'unsafe-inline'; connect-src 'self'")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}

// protectedMux holds every route that requires an authenticated session,
// including the liveness and metrics endpoints. There is no unauthenticated
// API surface.
func protectedMux(uiServer *webui.Server) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthHandler)
	mux.Handle("GET /metrics", metrics.Handler())
	mux.Handle("/", uiServer.Routes())
	return mux
}

// healthHandler is an authenticated liveness probe. It is registered behind
// the auth middleware, so an unauthenticated caller gets a 401.
func healthHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"status":"ok"}`))
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isSecureURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func sessionKeyBytes(hexKey string) ([]byte, error) {
	if hexKey == "" {
		log.Print("sdwand: no -session-key set, generating a random one for this process only. " +
			"Every restart will log every user out. Set -session-key to a hex-encoded 32+ byte value for sessions that survive a restart.")
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, fmt.Errorf("generating a random session key: %w", err)
		}
		return b, nil
	}
	b, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, fmt.Errorf("-session-key must be hex-encoded: %w", err)
	}
	if len(b) < 32 {
		return nil, fmt.Errorf("-session-key must decode to at least 32 bytes, got %d", len(b))
	}
	return b, nil
}
