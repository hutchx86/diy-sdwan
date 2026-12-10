package webui

import (
	"context"
	"testing"

	"github.com/hutchx86/diy-sdwan/internal/site"
)

// The stored API key must never follow a console to a new address: whoever
// can send control commands could point it at their own host and collect it.
func TestControlUpdateSite_AddressChangeNeedsAPIKey(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("site-a").APIKey = "old-key"
	inv.Find("site-a").ConsoleCertFingerprint = "old-pin"
	srv, path := newTestServer(t, inv, nil)
	update := func(params map[string]any) (site.Site, error) {
		t.Helper()
		params["site_id"] = "site-a"
		_, err := srv.ExecuteControl(context.Background(), "site.update", params)
		saved, loadErr := site.Load(path)
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		return *saved.Find("site-a"), err
	}

	for _, params := range []map[string]any{
		{"console_addr": "192.0.2.66"},
		{"console_addr": "192.0.2.66", "api_key": ""},
	} {
		got, err := update(params)
		if err == nil {
			t.Errorf("%v was accepted", params)
		}
		if got.ConsoleAddr != "10.0.0.9" || got.ConsoleCertFingerprint != "old-pin" {
			t.Errorf("rejected update changed the site: addr %q, pin %q", got.ConsoleAddr, got.ConsoleCertFingerprint)
		}
	}

	// Resending the current address is not a change.
	got, err := update(map[string]any{"console_addr": "10.0.0.9", "name": "Renamed"})
	if err != nil || got.APIKey != "old-key" || got.ConsoleCertFingerprint != "old-pin" {
		t.Errorf("same address: err %v, key %q, pin %q", err, got.APIKey, got.ConsoleCertFingerprint)
	}

	got, err = update(map[string]any{"console_addr": "192.0.2.66", "api_key": "new-key"})
	if err != nil {
		t.Fatalf("address change with a key: %v", err)
	}
	if got.ConsoleAddr != "192.0.2.66" || got.APIKey != "new-key" || got.ConsoleCertFingerprint != "" {
		t.Errorf("addr %q, key %q, pin %q; want the new address and key and no pin",
			got.ConsoleAddr, got.APIKey, got.ConsoleCertFingerprint)
	}
}
