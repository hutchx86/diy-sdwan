package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hutchx86/diy-sdwan/internal/orchestrator"
	"github.com/hutchx86/diy-sdwan/internal/site"
)

func TestControlCapabilities(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	caps := strings.Join(srv.ControlCapabilities(), " ")
	for _, want := range []string{
		"site.create", "site.update", "site.sync", "site.config", "site.delete",
		"routes.set_enabled", "endpoint.set",
	} {
		if !strings.Contains(caps, want) {
			t.Errorf("capabilities are missing %q: %s", want, caps)
		}
	}
	if strings.Contains(caps, "settings.set_topology") {
		t.Errorf("settings.set_topology should no longer be advertised: %s", caps)
	}
	if strings.Contains(caps, "cert.pin") {
		t.Error("cert.pin should not be advertised without a PinCert function")
	}
	if strings.Contains(caps, "hub.apply") {
		t.Error("hub.apply should not be advertised without hub WireGuard management")
	}
}

func TestControlSetEndpoint(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil)
	_, err := srv.ExecuteControl(context.Background(), "endpoint.set", map[string]any{
		"site_id":  "hub",
		"endpoint": "vpn.example.com:51820",
	})
	if err != nil {
		t.Fatalf("ExecuteControl: %v", err)
	}
	inv, err := site.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := inv.Find("hub").WireGuard.AdvertisedEndpoint; got != "vpn.example.com:51820" {
		t.Fatalf("advertised endpoint = %q", got)
	}
	if _, err := srv.ExecuteControl(context.Background(), "endpoint.set", map[string]any{
		"site_id": "site-a", "endpoint": "vpn.example.com:51820",
	}); err == nil {
		t.Fatal("endpoint.set on a spoke should be rejected")
	}
}

func TestControlCreateSiteExposureAndCert(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil)
	_, err := srv.ExecuteControl(context.Background(), "site.create", map[string]any{
		"id": "site-c", "name": "Site C", "role": "spoke",
		"console_addr": "192.0.2.10", "api_key": "key",
		"lan_subnets":      []any{"192.0.2.0/24"},
		"console_cert_url": "https://console.example/cert.pem",
		"exposure":         "restricted",
		"exposure_peers":   []any{"site-a"},
	})
	if err != nil {
		t.Fatalf("ExecuteControl: %v", err)
	}
	inv, err := site.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	created := inv.Find("site-c")
	if created == nil {
		t.Fatal("site-c was not created")
	}
	if created.ConsoleCertURL != "https://console.example/cert.pem" {
		t.Errorf("cert url = %q", created.ConsoleCertURL)
	}
	if created.Exposure == nil || len(created.Exposure.Egress) != 1 ||
		created.Exposure.Egress[0].SiteID != "site-a" || !created.Exposure.Egress[0].AllSubnets {
		t.Fatalf("exposure = %+v", created.Exposure)
	}
}

func TestControlCreateSiteRejectsFritz(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	_, err := srv.ExecuteControl(context.Background(), "site.create", map[string]any{
		"id": "fritz", "name": "Fritz", "role": "spoke", "kind": "fritzbox",
		"console_addr": "192.0.2.10", "api_key": "key",
		"lan_subnets": []any{"192.0.2.0/24"},
	})
	if err == nil || !strings.Contains(err.Error(), "not yet implemented") {
		t.Fatalf("fritz create error = %v", err)
	}
}

func TestControlUpdateExposureAndCert(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil)
	_, err := srv.ExecuteControl(context.Background(), "site.update", map[string]any{
		"site_id":          "site-a",
		"console_cert_url": "https://console.example/new.pem",
		"exposure":         "open",
	})
	if err != nil {
		t.Fatalf("ExecuteControl: %v", err)
	}
	inv, err := site.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	updated := inv.Find("site-a")
	if updated.ConsoleCertURL != "https://console.example/new.pem" {
		t.Errorf("cert url = %q", updated.ConsoleCertURL)
	}
	if updated.Exposure == nil || !updated.Exposure.EgressAll || !updated.Exposure.IngressAll {
		t.Fatalf("exposure = %+v", updated.Exposure)
	}
}

func TestControlUpdateExposureJSON(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke,
		LANSubnets: []string{"10.0.2.0/24"},
		WireGuard:  site.WireGuardConfig{OverlayIP: "10.100.0.3/32"},
	})
	srv, path := newTestServer(t, inv, nil)
	_, err := srv.ExecuteControl(context.Background(), "site.update", map[string]any{
		"site_id":       "site-a",
		"exposure_json": `{"egressAll":false,"egress":[{"siteId":"site-b","allSubnets":true}],"ingressAll":true}`,
	})
	if err != nil {
		t.Fatalf("ExecuteControl: %v", err)
	}
	loaded, err := site.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	exp := loaded.Find("site-a").Exposure
	if exp == nil || exp.EgressAll || !exp.IngressAll || len(exp.Egress) != 1 ||
		exp.Egress[0].SiteID != "site-b" {
		t.Fatalf("exposure = %+v", exp)
	}
}

func TestControlSiteConfig(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	res, err := srv.ExecuteControl(context.Background(), "site.config", map[string]any{"site_id": "site-a"})
	if err != nil {
		t.Fatalf("ExecuteControl: %v", err)
	}
	out, ok := res.(map[string]any)
	if !ok {
		t.Fatalf("result = %#v", res)
	}
	config, _ := out["config"].(string)
	if !strings.Contains(config, "[Interface]") {
		t.Fatalf("config = %q", config)
	}
}

func TestControlRetryActionUsesTheReporter(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	caps := strings.Join(srv.ControlCapabilities(), " ")
	if strings.Contains(caps, "orchestrator.retry") {
		t.Fatalf("retry advertised without a reporter: %s", caps)
	}

	rep := &fakeReporter{status: orchestrator.Status{Enabled: true}}
	srv.Reporter = rep
	caps = strings.Join(srv.ControlCapabilities(), " ")
	if !strings.Contains(caps, "orchestrator.retry") {
		t.Fatalf("capabilities are missing orchestrator.retry: %s", caps)
	}

	res, err := srv.ExecuteControl(context.Background(), "orchestrator.retry", nil)
	if err != nil {
		t.Fatalf("ExecuteControl: %v", err)
	}
	if retry, ok := res.(map[string]any)["retry"]; !ok || retry != true {
		t.Fatalf("result = %#v", res)
	}
	if rep.retried != 1 {
		t.Fatalf("ReportNow calls = %d", rep.retried)
	}
}

func TestSettingsRetryReporterRoute(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rep := &fakeReporter{}
	srv.Reporter = rep

	req := httptest.NewRequest(http.MethodPost, "/settings/reporter/retry", strings.NewReader("csrf_token=x"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("retry = %d: %s", rec.Code, rec.Body.String())
	}
	if rep.retried != 1 {
		t.Fatalf("ReportNow calls = %d", rep.retried)
	}

	srv.Reporter = nil
	req = httptest.NewRequest(http.MethodPost, "/settings/reporter/retry", strings.NewReader("csrf_token=x"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("retry without a reporter = %d, want 503", rec.Code)
	}
}

func TestControlSetEndpointRejectsMalformedValues(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	for _, endpoint := range []string{"bad host:51820", "vpn.example.com", "vpn.example.com:70000"} {
		if _, err := srv.ExecuteControl(context.Background(), "endpoint.set", map[string]any{
			"site_id": "hub", "endpoint": endpoint,
		}); err == nil {
			t.Errorf("endpoint.set(%q) succeeded, want validation error", endpoint)
		}
	}
}
