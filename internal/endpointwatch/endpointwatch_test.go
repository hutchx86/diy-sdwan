package endpointwatch

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hutchx86/diy-sdwan/internal/site"
)

func hubWithEndpoint(endpoint string) site.Site {
	return site.Site{ID: "hub", Role: site.RoleHub, WireGuard: site.WireGuardConfig{AdvertisedEndpoint: endpoint}}
}

func TestCheck_NotCheckedWhenNoEndpointSet(t *testing.T) {
	got := Check(context.Background(), hubWithEndpoint(""), func(context.Context) (string, error) {
		t.Fatal("fetch should not be called when no endpoint is set")
		return "", nil
	})
	if got.Checked {
		t.Errorf("Checked = true, want false: %+v", got)
	}
}

func TestCheck_HostnameEndpointSkipsFetchAndIsNeverStale(t *testing.T) {
	got := Check(context.Background(), hubWithEndpoint("vpn.example.com:51820"), func(context.Context) (string, error) {
		t.Fatal("fetch should not be called for a hostname endpoint")
		return "", nil
	})
	if !got.Checked || !got.IsHostname || got.Stale {
		t.Errorf("got %+v, want Checked && IsHostname && !Stale", got)
	}
	if got.Advertised != "vpn.example.com" {
		t.Errorf("Advertised = %q, want the host part only", got.Advertised)
	}
}

func TestCheck_MatchingIPIsNotStale(t *testing.T) {
	got := Check(context.Background(), hubWithEndpoint("203.0.113.5:51820"), func(context.Context) (string, error) {
		return "203.0.113.5", nil
	})
	if !got.Checked || got.IsHostname || got.Stale || got.Err != "" {
		t.Errorf("got %+v, want a clean non-stale check", got)
	}
}

func TestCheck_DriftedIPIsStale(t *testing.T) {
	got := Check(context.Background(), hubWithEndpoint("203.0.113.5:51820"), func(context.Context) (string, error) {
		return "198.51.100.9", nil
	})
	if !got.Checked || !got.Stale {
		t.Errorf("got %+v, want Stale", got)
	}
	if got.Advertised != "203.0.113.5" || got.Current != "198.51.100.9" {
		t.Errorf("got Advertised=%q Current=%q, want the raw addresses preserved", got.Advertised, got.Current)
	}
}

func TestCheck_FetchErrorIsSurfacedNotSwallowed(t *testing.T) {
	got := Check(context.Background(), hubWithEndpoint("203.0.113.5:51820"), func(context.Context) (string, error) {
		return "", errors.New("boom")
	})
	if !got.Checked || got.Err == "" {
		t.Errorf("got %+v, want a non-empty Err", got)
	}
	if got.Stale {
		t.Error("Stale should be false when the fetch itself failed, nothing was actually compared")
	}
}

func TestCheck_MalformedEndpointIsAnError(t *testing.T) {
	got := Check(context.Background(), hubWithEndpoint("not-a-host-port"), func(context.Context) (string, error) {
		t.Fatal("fetch should not be called for a malformed endpoint")
		return "", nil
	})
	if !got.Checked || got.Err == "" {
		t.Errorf("got %+v, want a checked result with an error", got)
	}
}

func TestHTTPFetcher_ParsesPlainTextIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("203.0.113.5\n"))
	}))
	defer srv.Close()

	got, err := HTTPFetcher(srv.URL, nil)(context.Background())
	if err != nil {
		t.Fatalf("HTTPFetcher: %v", err)
	}
	if got != "203.0.113.5" {
		t.Errorf("got %q, want 203.0.113.5 (whitespace trimmed)", got)
	}
}

func TestHTTPFetcher_RejectsNonIPBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>rate limited</html>"))
	}))
	defer srv.Close()

	if _, err := HTTPFetcher(srv.URL, nil)(context.Background()); err == nil {
		t.Fatal("expected an error for a non-IP response body")
	}
}

func TestHTTPFetcher_RejectsNonOKStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	if _, err := HTTPFetcher(srv.URL, nil)(context.Background()); err == nil {
		t.Fatal("expected an error for a non-200 response")
	}
}

func TestTracker_SetAndGet(t *testing.T) {
	tr := NewTracker()
	if got := tr.Get(); got.Checked {
		t.Errorf("expected zero-value Status before any Set, got %+v", got)
	}
	tr.Set(Status{Checked: true, Stale: true, Advertised: "1.2.3.4", Current: "5.6.7.8"})
	got := tr.Get()
	if !got.Stale || got.Advertised != "1.2.3.4" || got.Current != "5.6.7.8" {
		t.Errorf("got %+v, want the set value back", got)
	}
}
