// Package trustedproxy restricts the web UI to requests whose direct TCP
// peer is a configured reverse proxy (an IP or hostname). Everything else
// gets a 403 before authentication. This is a network-layer question,
// separate from identity.
//
// It is optional. With no proxy configured, a nil *Guard passes every
// request through and auth alone gates access.
package trustedproxy

import (
	"fmt"
	"net"
	"net/http"
)

// Guard holds the resolved set of IPs allowed to be a request's direct
// TCP peer. A nil *Guard means "disabled", every exported method on it
// is nil-safe, so callers don't need to branch on whether gating is
// configured.
type Guard struct {
	source  string // the configured IP or hostname, for logging
	allowed map[string]bool
}

// resolver is swappable in tests; production uses net.LookupHost.
type resolver func(host string) ([]string, error)

// New resolves addrOrHost once at construction into the accepted source
// IPs. An empty addrOrHost returns (nil, nil), and a nil *Guard passes every
// request through. Resolution is not repeated per request: if the proxy's IP
// changes, restart the daemon.
func New(addrOrHost string) (*Guard, error) {
	return newWithResolver(addrOrHost, net.LookupHost)
}

func newWithResolver(addrOrHost string, resolve resolver) (*Guard, error) {
	if addrOrHost == "" {
		return nil, nil
	}
	if ip := net.ParseIP(addrOrHost); ip != nil {
		return &Guard{source: addrOrHost, allowed: map[string]bool{ip.String(): true}}, nil
	}
	ips, err := resolve(addrOrHost)
	if err != nil {
		return nil, fmt.Errorf("trustedproxy: resolving %q: %w", addrOrHost, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("trustedproxy: %q resolved to no addresses", addrOrHost)
	}
	allowed := make(map[string]bool, len(ips))
	for _, raw := range ips {
		if ip := net.ParseIP(raw); ip != nil {
			allowed[ip.String()] = true
		} else {
			allowed[raw] = true
		}
	}
	return &Guard{source: addrOrHost, allowed: allowed}, nil
}

// String describes the guard for a startup log line. Safe on a nil
// *Guard.
func (g *Guard) String() string {
	if g == nil {
		return "disabled (no reverse proxy required, direct access allowed)"
	}
	ips := make([]string, 0, len(g.allowed))
	for ip := range g.allowed {
		ips = append(ips, ip)
	}
	return fmt.Sprintf("%s (resolved: %v)", g.source, ips)
}

// Middleware rejects any request whose direct TCP peer (r.RemoteAddr)
// isn't in the allowed set. Deliberately checks RemoteAddr, not
// X-Forwarded-For: X-Forwarded-For describes the original client and is
// trivially spoofable by anyone who can reach this port directly, the
// whole point of this guard is deciding who's allowed to do that in the
// first place. A nil Guard is a no-op passthrough.
func (g *Guard) Middleware(next http.Handler) http.Handler {
	if g == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		if !g.allowed[host] {
			http.Error(w, "forbidden: this request did not arrive through the configured trusted reverse proxy", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
