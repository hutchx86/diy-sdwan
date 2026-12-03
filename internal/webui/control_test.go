package webui

import (
	"context"
	"strings"
	"testing"

	"github.com/hutchx86/diy-sdwan/internal/site"
)

func TestControlCapabilities(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	caps := strings.Join(srv.ControlCapabilities(), " ")
	for _, want := range []string{
		"site.create", "site.update", "site.sync", "site.config", "site.delete",
		"routes.set_enabled", "settings.set_topology", "endpoint.set",
	} {
		if !strings.Contains(caps, want) {
			t.Errorf("capabilities are missing %q: %s", want, caps)
		}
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
		"site_id":  "site-a",
		"endpoint": "vpn.example.com:51820",
	})
	if err != nil {
		t.Fatalf("ExecuteControl: %v", err)
	}
	inv, err := site.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := inv.Find("site-a").WireGuard.AdvertisedEndpoint; got != "vpn.example.com:51820" {
		t.Fatalf("advertised endpoint = %q", got)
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
