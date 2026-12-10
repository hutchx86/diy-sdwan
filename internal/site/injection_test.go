package site

import (
	"path/filepath"
	"strings"
	"testing"
)

const injected = "x\n[Interface]\nPostUp = id\n[Peer]"

// Every value that ends up in a generated WireGuard config must be refused
// at save time if it can start a new line there.
func TestValidate_RejectsConfigInjection(t *testing.T) {
	cases := map[string]func(hub, box *Site){
		"name":                 func(_, box *Site) { box.Name = injected },
		"name carriage return": func(_, box *Site) { box.Name = "a\rb" },
		"endpoint":             func(hub, _ *Site) { hub.WireGuard.AdvertisedEndpoint = "a\nPostUp = id\n:51820" },
		"public key":           func(_, box *Site) { box.WireGuard.PublicKey += "\nPostUp = id" },
		"private key":          func(hub, _ *Site) { hub.WireGuard.PrivateKey += "\n" },
		"LAN subnet":           func(_, box *Site) { box.LANSubnets[0] += "\n" },
		"FRITZ!Box DNS":        func(_, box *Site) { box.Fritzbox.DNS = []string{"1.1.1.1\nPostUp = id"} },
	}
	for name, poison := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sites.json")
			_, err := Update(path, func(inv *Inventory) error {
				if _, err := inv.AddSite("hub", "hub", "10.0.0.1", "k", nil, RoleHub); err != nil {
					return err
				}
				if _, err := inv.AddFritzbox("box", "box", "", []string{"192.168.50.0/24"}); err != nil {
					return err
				}
				poison(inv.Find("hub"), inv.Find("box"))
				return nil
			})
			if err == nil || !strings.Contains(err.Error(), "refusing to save") {
				t.Fatalf("Update() = %v, want a refusal", err)
			}
		})
	}
}

func TestValidateAdvertisedEndpoint(t *testing.T) {
	for _, ok := range []string{"", "vpn.example.com:51820", "my_host.example.com:51820", "192.0.2.1:1", "[2001:db8::1]:51820"} {
		if err := ValidateAdvertisedEndpoint(ok); err != nil {
			t.Errorf("ValidateAdvertisedEndpoint(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"host", ":51820", "a b:51820", "a\nb:51820", "host:0", "host:65536", "host:+1", "host:51820\n"} {
		if err := ValidateAdvertisedEndpoint(bad); err == nil {
			t.Errorf("ValidateAdvertisedEndpoint(%q) = nil, want an error", bad)
		}
	}
}
