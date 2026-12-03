package trustedproxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNew_EmptyMeansDisabled(t *testing.T) {
	g, err := New("")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if g != nil {
		t.Fatalf("expected a nil *Guard for an empty address, got %+v", g)
	}
}

func TestNew_LiteralIP(t *testing.T) {
	g, err := New("203.0.113.5")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if g == nil || !g.allowed["203.0.113.5"] {
		t.Fatalf("got %+v, want 203.0.113.5 in the allowed set", g)
	}
}

func TestNew_HostnameResolvesViaResolver(t *testing.T) {
	g, err := newWithResolver("proxy.internal", func(host string) ([]string, error) {
		if host != "proxy.internal" {
			t.Fatalf("resolver called with %q", host)
		}
		return []string{"10.0.0.5"}, nil
	})
	if err != nil {
		t.Fatalf("newWithResolver: %v", err)
	}
	if g == nil || !g.allowed["10.0.0.5"] {
		t.Fatalf("got %+v, want 10.0.0.5 in the allowed set", g)
	}
}

func TestNew_ResolverErrorPropagates(t *testing.T) {
	_, err := newWithResolver("nope.invalid", func(string) ([]string, error) {
		return nil, http.ErrHandlerTimeout
	})
	if err == nil {
		t.Fatal("expected an error when resolution fails")
	}
}

func TestNew_NoAddressesIsAnError(t *testing.T) {
	_, err := newWithResolver("empty.invalid", func(string) ([]string, error) {
		return nil, nil
	})
	if err == nil {
		t.Fatal("expected an error when resolution returns zero addresses")
	}
}

func reqFrom(remoteAddr string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = remoteAddr
	return r
}

func TestMiddleware_NilGuardPassesEverythingThrough(t *testing.T) {
	var g *Guard // disabled
	called := false
	handler := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, reqFrom("198.51.100.9:4321"))
	if !called {
		t.Fatal("expected the wrapped handler to run when the guard is disabled")
	}
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
}

func TestMiddleware_AllowsMatchingPeer(t *testing.T) {
	g, _ := New("203.0.113.5")
	called := false
	handler := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, reqFrom("203.0.113.5:54321"))
	if !called {
		t.Fatal("expected the handler to run for a matching peer")
	}
}

func TestMiddleware_RejectsNonMatchingPeer(t *testing.T) {
	g, _ := New("203.0.113.5")
	called := false
	handler := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, reqFrom("198.51.100.9:1234"))
	if called {
		t.Fatal("handler should not run for a non-matching peer")
	}
	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rec.Code)
	}
}

func TestMiddleware_IgnoresXForwardedForSpoofing(t *testing.T) {
	g, _ := New("203.0.113.5")
	called := false
	handler := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))

	req := reqFrom("198.51.100.9:1234") // not the trusted proxy
	req.Header.Set("X-Forwarded-For", "203.0.113.5")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if called {
		t.Fatal("a spoofed X-Forwarded-For header must not bypass the RemoteAddr check")
	}
}

func TestString_NilGuard(t *testing.T) {
	var g *Guard
	if got := g.String(); got == "" {
		t.Error("expected a non-empty description even for a nil Guard")
	}
}
