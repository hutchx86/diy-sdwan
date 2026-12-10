package wgconf

import (
	"strings"
	"testing"

	"github.com/hutchx86/diy-sdwan/internal/site"
)

// An inventory file is not re-validated on load, so the generator must not
// trust it: a stored name stays inside its comment line.
func TestHubConfig_NameCannotAddLines(t *testing.T) {
	inv := testInventory()
	for i := range inv.Sites {
		inv.Sites[i].Name = "x\r\n[Interface]\nPostUp = id"
	}
	conf, err := HubConfig(inv, *inv.Hub())
	if err != nil {
		t.Fatalf("HubConfig() = %v", err)
	}
	for _, line := range strings.Split(conf, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "PostUp") {
			t.Fatalf("injected line in config:\n%s", conf)
		}
	}
	if n := strings.Count(conf, "\n[Interface]"); n != 0 {
		t.Fatalf("injected section in config:\n%s", conf)
	}
}

// Any other value with a control character fails generation outright.
func TestConfigs_RejectControlCharacters(t *testing.T) {
	const bad = "\nPostUp = id"
	spoke := func(inv *site.Inventory) *site.Site {
		for i := range inv.Sites {
			if inv.Sites[i].Role == site.RoleSpoke {
				return &inv.Sites[i]
			}
		}
		t.Fatal("no spoke in test inventory")
		return nil
	}

	inv := testInventory()
	inv.Hub().WireGuard.AdvertisedEndpoint += bad
	if conf, err := SpokeConfig(inv, *spoke(inv)); err == nil {
		t.Errorf("SpokeConfig accepted a bad endpoint:\n%s", conf)
	}

	inv = testInventory()
	spoke(inv).WireGuard.PublicKey += bad
	if conf, err := HubConfig(inv, *inv.Hub()); err == nil {
		t.Errorf("HubConfig accepted a bad public key:\n%s", conf)
	}

	inv = testInventory()
	spoke(inv).LANSubnets = []string{"10.0.9.0/24" + bad}
	if conf, err := HubConfig(inv, *inv.Hub()); err == nil {
		t.Errorf("HubConfig accepted a bad LAN subnet:\n%s", conf)
	}

	inv = testInventory()
	box, err := inv.AddFritzbox("box", "box", "", []string{"192.168.50.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	box.Fritzbox.DNS = []string{"1.1.1.1" + bad}
	if conf, err := FritzboxConfig(inv, box); err == nil {
		t.Errorf("FritzboxConfig accepted a bad DNS entry:\n%s", conf)
	}
}
