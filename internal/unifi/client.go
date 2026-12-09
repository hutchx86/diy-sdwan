// Package unifi is a client for a UniFi console's local APIs: the documented
// Integration API and the legacy REST routing resource. Both use the
// console's HTTPS listener and a local Integration API key.
package unifi

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// defaultTimeout bounds every request. Without it, a hung or unreachable
// console (a real scenario, see routesync's whole reason for existing)
// can block the caller indefinitely; found by an end-to-end smoke test
// where an unreachable console stalled the serve loop's shutdown.
const defaultTimeout = 10 * time.Second

// idleConnTimeout closes kept-alive console connections. Every sync builds a
// new Client and Transport, and nothing calls CloseIdleConnections, so without
// a limit each sync's idle connections and their goroutines would linger until
// the console dropped them.
const idleConnTimeout = 30 * time.Second

// maxResponseBytes caps a console response body. The largest real responses
// (route and firewall policy lists) are well under a megabyte; the cap stops
// a misbehaving console from streaming an unbounded body into memory.
const maxResponseBytes = 16 << 20

// Client talks to one UniFi console.
type Client struct {
	// Addr is the console's address, host or host:port, no scheme.
	Addr string
	// APIKey is the local Integration API key generated in the console's
	// own admin UI (Settings -> Control Plane -> Integrations).
	APIKey string

	HTTP *http.Client

	// opts records how this client was told to verify the console, so a
	// verification failure can carry a useful hint (see wrapTLSHint).
	opts TLSOptions
	// tlsErr is a malformed-pinned-fingerprint error surfaced from every
	// request, rather than failing client construction.
	tlsErr error

	siteIDMu        sync.Mutex
	resolvedSiteIDs map[string]string // site name (e.g. "default") -> real internal site UUID, see resolveSiteID
}

// New creates a Client for a console at addr, verifying its certificate per
// opts (see TLSOptions, a stock console is self-signed, so likely pinning or
// an explicit insecure opt-out).
//
// When opts.CertURL is set the certificate(s) it serves are fetched now (once
// per sync, see TLSOptions.CertURL) and added to the trust pool. A fetch
// failure is recorded like a malformed pin: every request returns it, rather
// than New having no error to return.
func New(addr, apiKey string, opts TLSOptions) *Client {
	if opts.CertURL != "" && opts.PinnedFingerprint == "" {
		pool, err := certPoolForURL(context.Background(), opts.CertURL, opts.RootCAs)
		if err != nil {
			return &Client{
				Addr:   addr,
				APIKey: apiKey,
				HTTP: &http.Client{
					Timeout:       defaultTimeout,
					CheckRedirect: sameOriginRedirect,
				},
				opts:   opts,
				tlsErr: err,
			}
		}
		opts.RootCAs = pool
	}
	cfg, tlsErr := newTLSConfig(opts)
	transport := &http.Transport{IdleConnTimeout: idleConnTimeout}
	if cfg != nil {
		transport.TLSClientConfig = cfg
	}
	return &Client{
		Addr:   addr,
		APIKey: apiKey,
		HTTP: &http.Client{
			Timeout:       defaultTimeout,
			Transport:     transport,
			CheckRedirect: sameOriginRedirect,
		},
		opts:   opts,
		tlsErr: tlsErr,
	}
}

// sameOriginRedirect refuses to forward the console API key to a different
// origin or a downgraded scheme. Go's default redirect policy strips
// Authorization but not X-API-KEY.
func sameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("unifi: stopped after 10 redirects")
	}
	if len(via) == 0 || req.URL.Scheme != via[0].URL.Scheme || req.URL.Host != via[0].URL.Host {
		return errors.New("unifi: refusing a console redirect to a different origin")
	}
	return nil
}

// StatusError is returned by any Client method when the console responds
// with a non-2xx status. Exported so callers can distinguish e.g. 404
// (the resource is already gone, often fine to treat as success, as
// firewallsync's stale-policy cleanup does) from other failures, without
// parsing error strings.
type StatusError struct {
	Method     string
	Path       string
	StatusCode int
	Body       string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("unifi: %s %s: HTTP %d: %s", e.Method, e.Path, e.StatusCode, e.Body)
}

// IsNotFound reports whether err is a StatusError with a 404 status:
// i.e. the console already agrees the resource doesn't exist.
func IsNotFound(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.StatusCode == http.StatusNotFound
}

// wrapTLSHint appends an actionable hint to a certificate-verification
// failure when the client is using default (system trust store) verification
// the common surprise for a stock, self-signed console.
func (c *Client) wrapTLSHint(err error) error {
	if c.opts.PinnedFingerprint != "" || c.opts.RootCAs != nil || c.opts.InsecureSkipVerify {
		return err
	}
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	if errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) {
		return fmt.Errorf("%w, this console likely uses a self-signed certificate; "+
			"pin it with `sdwand pin-site <site-id>`, supply -console-ca-file, "+
			"or set -insecure-console-tls if you accept the risk", err)
	}
	return err
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	if c.tlsErr != nil {
		return c.tlsErr
	}

	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("unifi: encoding request body: %w", err)
		}
		reqBody = bytes.NewReader(b)
	}

	url := "https://" + c.Addr + path
	req, err := http.NewRequestWithContext(ctx, method, url, reqBody)
	if err != nil {
		return fmt.Errorf("unifi: building request: %w", err)
	}
	req.Header.Set("X-API-KEY", c.APIKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return c.wrapTLSHint(fmt.Errorf("unifi: %s %s: %w", method, path, err))
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("unifi: reading response body: %w", err)
	}
	if len(respBody) > maxResponseBytes {
		return fmt.Errorf("unifi: %s %s: response body exceeds %d bytes", method, path, maxResponseBytes)
	}
	if resp.StatusCode >= 300 {
		return &StatusError{Method: method, Path: path, StatusCode: resp.StatusCode, Body: truncateBody(respBody)}
	}
	if out == nil || len(respBody) == 0 {
		return nil
	}
	if err := json.Unmarshal(respBody, out); err != nil {
		return fmt.Errorf("unifi: decoding response from %s %s: %w", method, path, err)
	}
	return nil
}

// maxErrorBodyBytes bounds how much of an error response a StatusError
// carries, since its text ends up in logs and on web UI pages.
const maxErrorBodyBytes = 1024

func truncateBody(b []byte) string {
	if len(b) <= maxErrorBodyBytes {
		return string(b)
	}
	return string(b[:maxErrorBodyBytes]) + "... (truncated)"
}

// resolveSiteID maps a site's console-visible name to the internal UUID the
// documented v1 Integration API uses in /sites/{siteId}/... paths. The name
// "default" is rejected by that API, though the legacy REST routes accept it,
// so the two APIs disagree about site identifiers. Matching is on
// SiteRef.InternalReference, not Name: the two strings genuinely differ on a
// real console ("default" versus "Default"). The result is cached per Client,
// which is created once per sync cycle, so all firewall calls in one
// Reconcile share a single GET /v1/sites.
func (c *Client) resolveSiteID(ctx context.Context, ref string) (string, error) {
	c.siteIDMu.Lock()
	defer c.siteIDMu.Unlock()
	if id, ok := c.resolvedSiteIDs[ref]; ok {
		return id, nil
	}
	sites, err := c.Sites(ctx)
	if err != nil {
		return "", fmt.Errorf("unifi: resolving site reference %q to its internal id: %w", ref, err)
	}
	for _, s := range sites {
		if s.InternalReference == ref {
			if c.resolvedSiteIDs == nil {
				c.resolvedSiteIDs = map[string]string{}
			}
			c.resolvedSiteIDs[ref] = s.ID
			return s.ID, nil
		}
	}
	return "", fmt.Errorf("unifi: no site with internalReference %q found on this console", ref)
}
