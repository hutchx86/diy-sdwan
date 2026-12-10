package unifi

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// TLSOptions controls how a console's HTTPS certificate is verified. A stock
// UniFi console serves a self-signed certificate with no chain to any public
// CA, so the realistic choices are pinning its exact certificate (below),
// adding it to a private trust pool, or explicitly opting out because the
// path to it is already authenticated (the WireGuard overlay).
type TLSOptions struct {
	// PinnedFingerprint is the expected SHA-256 of the console's leaf
	// certificate, hex-encoded (case-insensitive; ":", "-" and spaces are
	// ignored). When set, the connection is accepted only if the presented
	// certificate matches it. A self-signed cert has no chain to verify, so
	// pinning *replaces* chain verification rather than supplementing it.
	PinnedFingerprint string
	// RootCAs, when non-nil, is used in addition to the system roots to
	// verify the console's certificate chain.
	RootCAs *x509.CertPool
	// CertURL, when set, names an https URL serving the console's public
	// certificate as PEM (one or more certs). It is fetched when the Client
	// is built, once per sync, and the fetched cert(s) are added to this
	// console's trust pool, so a rotated certificate is picked up on the
	// next cycle. Unlike PinnedFingerprint this trusts a certificate as an
	// anchor rather than requiring an exact leaf match, which is the right
	// tool for a CA-issued or self-signed certificate that rotates. Ignored
	// when PinnedFingerprint is set (an exact pin is stricter and wins).
	CertURL string
	// InsecureSkipVerify disables certificate verification entirely. Use
	// only for a console that can neither be pinned nor added to a trust
	// pool, on a path that's otherwise trusted.
	InsecureSkipVerify bool
}

// VerifyMode describes how a Client will verify its console, for logging,
// and for tailoring TLS error messages.
type VerifyMode string

const (
	VerifyPinned   VerifyMode = "pinned certificate"
	VerifyRootCAs  VerifyMode = "custom CA"
	VerifySystem   VerifyMode = "system trust store"
	VerifyInsecure VerifyMode = "INSECURE (verification disabled)"
)

// Mode reports which verification strategy these options select.
func (o TLSOptions) Mode() VerifyMode {
	switch {
	case o.PinnedFingerprint != "":
		return VerifyPinned
	case o.RootCAs != nil:
		return VerifyRootCAs
	case o.InsecureSkipVerify:
		return VerifyInsecure
	default:
		return VerifySystem
	}
}

// newTLSConfig builds the tls.Config for the given options, erroring only on
// a malformed pinned fingerprint.
func newTLSConfig(o TLSOptions) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if o.PinnedFingerprint != "" {
		want, err := parseFingerprint(o.PinnedFingerprint)
		if err != nil {
			return nil, err
		}
		// A pinned self-signed cert has no chain to verify, so chain
		// verification is turned off and replaced by the exact-cert check in
		// VerifyPeerCertificate.
		cfg.InsecureSkipVerify = true //nolint:gosec // replaced by the pinned-certificate check below
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("console presented no certificate")
			}
			got := sha256.Sum256(rawCerts[0])
			if subtle.ConstantTimeCompare(got[:], want) != 1 {
				return fmt.Errorf("console certificate fingerprint mismatch: got %s, want %s",
					formatFingerprint(got[:]), formatFingerprint(want))
			}
			return nil
		}
		return cfg, nil
	}
	if o.RootCAs != nil {
		cfg.RootCAs = o.RootCAs
	}
	if o.InsecureSkipVerify {
		cfg.InsecureSkipVerify = true //nolint:gosec // explicit opt-out, documented and warned about
	}
	return cfg, nil
}

// NormalizeFingerprint validates and canonicalizes a hex SHA-256
// fingerprint to the upper-case colon-separated form.
func NormalizeFingerprint(s string) (string, error) {
	b, err := parseFingerprint(s)
	if err != nil {
		return "", err
	}
	return formatFingerprint(b), nil
}

func parseFingerprint(s string) ([]byte, error) {
	clean := strings.NewReplacer(":", "", " ", "", "-", "").Replace(strings.TrimSpace(s))
	b, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("unifi: parsing certificate fingerprint %q: %w", s, err)
	}
	if len(b) != sha256.Size {
		return nil, fmt.Errorf("unifi: certificate fingerprint must be %d bytes (SHA-256), got %d", sha256.Size, len(b))
	}
	return b, nil
}

func formatFingerprint(b []byte) string {
	h := strings.ToUpper(hex.EncodeToString(b))
	parts := make([]string, 0, len(h)/2)
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// CertFingerprint returns a certificate's SHA-256 fingerprint in the
// canonical form NormalizeFingerprint produces.
func CertFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return formatFingerprint(sum[:])
}

// FetchCertFingerprint dials addr's HTTPS listener and returns the SHA-256
// fingerprint of the leaf certificate it presents. This is trust-on-first-use
// the connection itself is not authenticated, so treat the result as a
// proposal to verify out-of-band, not as proof. See the `pin-site` command.
func FetchCertFingerprint(ctx context.Context, addr string) (string, error) {
	dialer := &net.Dialer{Timeout: defaultTimeout}
	raw, err := dialer.DialContext(ctx, "tcp", ensurePort(addr, "443"))
	if err != nil {
		return "", fmt.Errorf("unifi: fetching certificate from %s: %w", addr, err)
	}
	conn := tls.Client(raw, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // fetching the cert to pin it, not trusting it yet
	})
	defer conn.Close()
	if err := conn.HandshakeContext(ctx); err != nil {
		return "", fmt.Errorf("unifi: fetching certificate from %s: %w", addr, err)
	}
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", fmt.Errorf("unifi: %s presented no certificate", addr)
	}
	return CertFingerprint(certs[0]), nil
}

func ensurePort(addr, defPort string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(addr, defPort)
}

// newCertFetchClient returns the client that fetches a CertURL. It verifies
// the server against the system trust store and refuses a redirect off https.
// Tests replace it to trust an httptest server.
var newCertFetchClient = func() *http.Client {
	return &http.Client{Timeout: defaultTimeout, CheckRedirect: httpsOnlyRedirect}
}

func httpsOnlyRedirect(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return fmt.Errorf("unifi: refusing redirect from %s to non-https %s", via[0].URL, req.URL)
	}
	if len(via) >= 10 {
		return errors.New("unifi: stopped after 10 redirects")
	}
	return nil
}

// certMaxBytes bounds a certificate fetch so a misbehaving URL can't stream
// an unbounded body into memory. A PEM bundle of a few certs is a few KB.
const certMaxBytes = 1 << 20

// certPoolForURL fetches PEM certificate(s) from rawURL and returns a pool
// containing them plus base (the system trust store when base is nil). The
// result is always a fresh pool, never base itself, so a console-specific
// cert can't leak into a process-wide (e.g. -console-ca-file) pool shared by
// other sites. Every error is returned as-is; the caller (New) records it so
// it surfaces on each request rather than failing client construction.
func certPoolForURL(ctx context.Context, rawURL string, base *x509.CertPool) (*x509.CertPool, error) {
	// The fetched certificate becomes a trust anchor, so the fetch itself must
	// be authenticated. Over plain http anyone on the path could substitute
	// their own certificate and then impersonate the console.
	if u, err := url.Parse(rawURL); err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("unifi: console certificate URL %q must be an absolute https URL", rawURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("unifi: building certificate request for %s: %w", rawURL, err)
	}
	resp, err := newCertFetchClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("unifi: fetching certificate from %s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("unifi: fetching certificate from %s: HTTP %d", rawURL, resp.StatusCode)
	}
	pem, err := io.ReadAll(io.LimitReader(resp.Body, certMaxBytes))
	if err != nil {
		return nil, fmt.Errorf("unifi: reading certificate from %s: %w", rawURL, err)
	}

	pool := base
	if pool == nil {
		if pool, err = x509.SystemCertPool(); err != nil {
			pool = x509.NewCertPool()
		}
	} else {
		pool = pool.Clone()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("unifi: no PEM certificates found at %s", rawURL)
	}
	return pool, nil
}
