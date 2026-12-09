package unifi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNormalizeFingerprint(t *testing.T) {
	const canonical = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:" +
		"AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
	for _, in := range []string{
		canonical,
		strings.ToLower(canonical),
		strings.ReplaceAll(canonical, ":", ""),
		"  " + strings.ReplaceAll(canonical, ":", " ") + "  ",
	} {
		got, err := NormalizeFingerprint(in)
		if err != nil {
			t.Fatalf("NormalizeFingerprint(%q): %v", in, err)
		}
		if got != canonical {
			t.Errorf("NormalizeFingerprint(%q) = %q, want %q", in, got, canonical)
		}
	}
}

func TestNormalizeFingerprint_RejectsMalformed(t *testing.T) {
	for _, in := range []string{"", "not-hex", "AABB", strings.Repeat("AA", 31)} {
		if _, err := NormalizeFingerprint(in); err == nil {
			t.Errorf("NormalizeFingerprint(%q) succeeded, want an error", in)
		}
	}
}

func TestMode(t *testing.T) {
	cases := []struct {
		o    TLSOptions
		want VerifyMode
	}{
		{TLSOptions{PinnedFingerprint: "x"}, VerifyPinned},
		{TLSOptions{RootCAs: nil, InsecureSkipVerify: true}, VerifyInsecure},
		{TLSOptions{}, VerifySystem},
	}
	for _, c := range cases {
		if got := c.o.Mode(); got != c.want {
			t.Errorf("Mode(%+v) = %q, want %q", c.o, got, c.want)
		}
	}
}

func TestClient_PinnedFingerprintAcceptsMatchingCert(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	client := New(strings.TrimPrefix(srv.URL, "https://"), "key", TLSOptions{
		PinnedFingerprint: CertFingerprint(srv.Certificate()),
	})
	if _, err := client.Info(context.Background()); err != nil {
		t.Fatalf("Info: %v", err)
	}
}

func TestClient_PinnedFingerprintRejectsMismatch(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	client := New(strings.TrimPrefix(srv.URL, "https://"), "key", TLSOptions{
		PinnedFingerprint: strings.Repeat("00", 32),
	})
	_, err := client.Info(context.Background())
	if err == nil {
		t.Fatal("expected a fingerprint mismatch error")
	}
	if !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Errorf("error = %v, want a fingerprint mismatch", err)
	}
}

func TestClient_DefaultVerificationHintsAtPinning(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	// No options: default system-trust verification, which an httptest
	// self-signed cert can't satisfy, the error should point at pin-site.
	client := New(strings.TrimPrefix(srv.URL, "https://"), "key", TLSOptions{})
	_, err := client.Info(context.Background())
	if err == nil {
		t.Fatal("expected verification to fail for a self-signed test cert")
	}
	if !strings.Contains(err.Error(), "pin-site") {
		t.Errorf("error = %v, want a pin-site hint", err)
	}
}

func TestFetchCertFingerprint_MatchesServerCert(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	got, err := FetchCertFingerprint(context.Background(), strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatalf("FetchCertFingerprint: %v", err)
	}
	if want := CertFingerprint(srv.Certificate()); got != want {
		t.Errorf("FetchCertFingerprint = %s, want %s", got, want)
	}
}

func TestClient_MalformedPinSurfacesFromRequests(t *testing.T) {
	client := New("10.0.0.1", "key", TLSOptions{PinnedFingerprint: "not-a-fingerprint"})
	if _, err := client.Info(context.Background()); err == nil {
		t.Fatal("expected a malformed-fingerprint error")
	}
}

// pemCertSrv serves cert's DER as a PEM certificate over HTTPS, the way an
// operator would publish a console's public certificate at a URL.
func pemCertSrv(t *testing.T, cert []byte) *httptest.Server {
	t.Helper()
	body := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	return certFetchSrv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(body)
	}))
}

// certFetchSrv starts an HTTPS server and makes the CertURL fetch trust it.
// Only the fetch trusts it: the console connection still verifies against
// the fetched PEM alone.
func certFetchSrv(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	prev := newCertFetchClient
	newCertFetchClient = func() *http.Client {
		c := srv.Client()
		c.CheckRedirect = httpsOnlyRedirect
		return c
	}
	t.Cleanup(func() { newCertFetchClient = prev })
	return srv
}

func TestClient_CertURLRejectsPlainHTTP(t *testing.T) {
	fetched := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetched = true
	}))
	defer srv.Close()

	client := New("10.0.0.1", "key", TLSOptions{CertURL: srv.URL})
	_, err := client.Info(context.Background())
	if err == nil || !strings.Contains(err.Error(), "must be an absolute https URL") {
		t.Fatalf("error = %v, want an https-required error", err)
	}
	if fetched {
		t.Error("a plain http certificate URL was fetched")
	}
}

func TestClient_CertURLRefusesRedirectToHTTP(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("followed a redirect to plain http")
	}))
	defer plain.Close()
	srv := certFetchSrv(t, http.RedirectHandler(plain.URL+"/cert.pem", http.StatusFound))

	client := New("10.0.0.1", "key", TLSOptions{CertURL: srv.URL})
	if _, err := client.Info(context.Background()); err == nil || !strings.Contains(err.Error(), "non-https") {
		t.Fatalf("error = %v, want a refused-redirect error", err)
	}
}

func TestClient_CertURLTrustsFetchedCert(t *testing.T) {
	console := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer console.Close()

	certSrv := pemCertSrv(t, console.Certificate().Raw)
	client := New(strings.TrimPrefix(console.URL, "https://"), "key", TLSOptions{CertURL: certSrv.URL})
	if _, err := client.Info(context.Background()); err != nil {
		t.Fatalf("Info with a fetched cert URL: %v", err)
	}
}

func TestClient_CertURLRejectsUnrelatedCert(t *testing.T) {
	console := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer console.Close()

	// The URL serves a *different*, unrelated self-signed cert (httptest's
	// own certs are all identical, so one has to be generated), so
	// verification must still fail, the option trusts the fetched cert
	// specifically, not everything just because a URL was configured.
	certSrv := pemCertSrv(t, selfSignedCertDER(t))
	client := New(strings.TrimPrefix(console.URL, "https://"), "key", TLSOptions{CertURL: certSrv.URL})
	if _, err := client.Info(context.Background()); err == nil {
		t.Fatal("expected verification to fail for a cert not matching the console")
	}
}

// selfSignedCertDER returns a freshly generated, unrelated self-signed
// certificate's DER bytes.
func selfSignedCertDER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "unrelated"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"unrelated.invalid"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return der
}

func TestClient_CertURLWithoutPEMSurfacesFromRequests(t *testing.T) {
	certSrv := certFetchSrv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("not a certificate"))
	}))

	client := New("10.0.0.1", "key", TLSOptions{CertURL: certSrv.URL})
	_, err := client.Info(context.Background())
	if err == nil {
		t.Fatal("expected a no-PEM error")
	}
	if !strings.Contains(err.Error(), "no PEM certificates found") {
		t.Errorf("error = %v, want a no-PEM error", err)
	}
}

func TestClient_CertURLIgnoredWhenPinned(t *testing.T) {
	console := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer console.Close()

	// A URL that would fail to fetch must not matter when an exact pin is
	// set, the pin is stricter and takes precedence.
	client := New(strings.TrimPrefix(console.URL, "https://"), "key", TLSOptions{
		PinnedFingerprint: CertFingerprint(console.Certificate()),
		CertURL:           "http://127.0.0.1:0/unreachable.pem",
	})
	if _, err := client.Info(context.Background()); err != nil {
		t.Fatalf("Info with both a pin and a cert URL: %v", err)
	}
}

func TestSameOriginRedirect(t *testing.T) {
	original := httptest.NewRequest(http.MethodGet, "https://console.example/api", nil)
	same := httptest.NewRequest(http.MethodGet, "https://console.example/other", nil)
	if err := sameOriginRedirect(same, []*http.Request{original}); err != nil {
		t.Fatalf("same-origin redirect: %v", err)
	}
	otherHost := httptest.NewRequest(http.MethodGet, "https://evil.example/api", nil)
	if err := sameOriginRedirect(otherHost, []*http.Request{original}); err == nil {
		t.Fatal("cross-host redirect should be refused")
	}
	downgrade := httptest.NewRequest(http.MethodGet, "http://console.example/api", nil)
	if err := sameOriginRedirect(downgrade, []*http.Request{original}); err == nil {
		t.Fatal("scheme-downgrade redirect should be refused")
	}
}
