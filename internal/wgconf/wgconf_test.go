package wgconf

import (
	"strings"
	"testing"

	"github.com/hutchx86/diy-sdwan/internal/site"
)

func testInventory() *site.Inventory {
	return &site.Inventory{
		Topology:    site.TopologyHubSpoke,
		OverlayCIDR: "10.100.0.0/24",
		Sites: []site.Site{
			{
				ID: "hub", Role: site.RoleHub,
				WireGuard: site.WireGuardConfig{
					PrivateKey: "hub-priv-key", PublicKey: "hub-pub-key", OverlayIP: "10.100.0.1/32",
					AdvertisedEndpoint: "vpn.example.com:51820",
				},
			},
			{
				ID: "site-a", Role: site.RoleSpoke, LANSubnets: []string{"10.0.1.0/24"},
				ConsoleAddr: "10.0.1.1",
				WireGuard: site.WireGuardConfig{
					PrivateKey: "site-a-priv-key", PublicKey: "site-a-pub-key",
					OverlayIP: "10.100.0.2/32",
				},
			},
			{
				ID: "site-b", Role: site.RoleSpoke, LANSubnets: []string{"10.0.2.0/24"},
				WireGuard: site.WireGuardConfig{PrivateKey: "site-b-priv-key", PublicKey: "site-b-pub-key", OverlayIP: "10.100.0.3/32"},
			},
		},
	}
}

func TestSpokeConfig_ContainsExpectedFields(t *testing.T) {
	inv := testInventory()
	conf, err := SpokeConfig(inv, *inv.Find("site-a"))
	if err != nil {
		t.Fatalf("SpokeConfig: %v", err)
	}

	for _, want := range []string{
		"PrivateKey = site-a-priv-key",
		"Address = 10.100.0.2/32",
		"DNS = 1.1.1.1",
		"PublicKey = hub-pub-key",
		"Endpoint = vpn.example.com:51820",
		"AllowedIPs = 10.100.0.0/24, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 10.0.1.1/32",
		"PersistentKeepalive = 25",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("config missing %q; got:\n%s", want, conf)
		}
	}
}

func TestSpokeConfig_RejectsMeshTopology(t *testing.T) {
	inv := testInventory()
	inv.Topology = site.TopologyMesh
	if _, err := SpokeConfig(inv, *inv.Find("site-a")); err == nil {
		t.Fatal("expected an error for mesh topology (not implemented), got nil")
	}
}

func TestSpokeConfig_RequiresHubAdvertisedEndpoint(t *testing.T) {
	inv := testInventory()
	inv.Find("hub").WireGuard.AdvertisedEndpoint = ""
	if _, err := SpokeConfig(inv, *inv.Find("site-a")); err == nil {
		t.Fatal("expected an error when the hub has no advertised endpoint, got nil")
	}
}

func TestSpokeConfig_RejectsNonSpoke(t *testing.T) {
	inv := testInventory()
	if _, err := SpokeConfig(inv, *inv.Find("hub")); err == nil {
		t.Fatal("expected an error generating a spoke config for the hub itself, got nil")
	}
}

func TestSpokeConfig_UsesPrivateUseSupernetsInsteadOfPerSiteCIDRs(t *testing.T) {
	inv := testInventory()
	// site-b's LAN (10.0.2.0/24) must never be enumerated by name in
	// site-a's config, that's exactly the per-site listing that forced
	// a reimport every time a new spoke joined (confirmed live
	// 2026-09-09 with a real third site outside 10.0.0.0/8, ruling out
	// even a single supernet). It must be reachable purely through
	// containment in the private-use supernets instead.
	conf, err := SpokeConfig(inv, *inv.Find("site-a"))
	if err != nil {
		t.Fatalf("SpokeConfig: %v", err)
	}
	for _, want := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		if !strings.Contains(conf, want) {
			t.Errorf("expected private-use supernet %q in AllowedIPs; got:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "10.0.2.0/24") {
		t.Errorf("site-b's exact LAN CIDR should not be enumerated by name; got:\n%s", conf)
	}
}

func TestSpokeConfig_IncludesOwnConsoleIP(t *testing.T) {
	inv := testInventory()
	// The counterintuitive part: a site's own console management IP is
	// deliberately included in its *own* config, even though it's on
	// this same site's own LAN, confirmed needed live 2026-09-09 (see
	// the comment in SpokeConfig).
	conf, err := SpokeConfig(inv, *inv.Find("site-a"))
	if err != nil {
		t.Fatalf("SpokeConfig: %v", err)
	}
	if !strings.Contains(conf, "10.0.1.1/32") {
		t.Errorf("expected site-a's own console IP in its own AllowedIPs; got:\n%s", conf)
	}
}

func TestSpokeConfig_OmitsOwnConsoleIPWhenUnset(t *testing.T) {
	inv := testInventory()
	// site-b has no ConsoleAddr of its own in the fixture.
	conf, err := SpokeConfig(inv, *inv.Find("site-b"))
	if err != nil {
		t.Fatalf("SpokeConfig: %v", err)
	}
	if !strings.Contains(conf, "AllowedIPs = 10.100.0.0/24, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16\n") {
		t.Errorf("expected no self-console entry when site-b has no ConsoleAddr; got:\n%s", conf)
	}
}

func TestSpokeConfig_NeverIncludesTheHubsOwnEmptyConsoleAddr(t *testing.T) {
	// The hub's ConsoleAddr is always "" (it's not a UniFi console):
	// consoleManagementIP("") must resolve to nothing, not some
	// degenerate "/32" entry.
	inv := testInventory()
	conf, err := SpokeConfig(inv, *inv.Find("site-a"))
	if err != nil {
		t.Fatalf("SpokeConfig: %v", err)
	}
	if strings.Contains(conf, "/32/32") || strings.Contains(conf, " /32") {
		t.Errorf("malformed AllowedIPs entry from an empty console address; got:\n%s", conf)
	}
}

func TestHubConfig_ContainsExpectedFields(t *testing.T) {
	inv := testInventory()
	conf, err := HubConfig(inv, *inv.Find("hub"))
	if err != nil {
		t.Fatalf("HubConfig: %v", err)
	}
	for _, want := range []string{
		"PrivateKey = hub-priv-key",
		"Address = 10.100.0.1/32",
		"ListenPort = 51820", // derived from the advertised endpoint's port
		"PublicKey = site-a-pub-key",
		"AllowedIPs = 10.100.0.2/32, 10.0.1.0/24, 10.0.1.1/32",
		"PublicKey = site-b-pub-key",
		"AllowedIPs = 10.100.0.3/32, 10.0.2.0/24",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("config missing %q; got:\n%s", want, conf)
		}
	}
	// The hub's own private key must never appear as a peer entry, and
	// no [Peer] block should exist for the hub itself.
	if strings.Count(conf, "[Peer]") != 2 {
		t.Errorf("expected exactly 2 [Peer] blocks (one per spoke), got:\n%s", conf)
	}
}

func TestHubConfig_OmitsConsoleIPWhenUnset(t *testing.T) {
	inv := testInventory()
	conf, err := HubConfig(inv, *inv.Find("hub"))
	if err != nil {
		t.Fatalf("HubConfig: %v", err)
	}
	// site-b has no ConsoleAddr in the fixture, its peer block must not
	// gain a spurious extra AllowedIPs entry.
	if !strings.Contains(conf, "AllowedIPs = 10.100.0.3/32, 10.0.2.0/24\n") {
		t.Errorf("expected site-b's AllowedIPs to have no extra console-IP entry; got:\n%s", conf)
	}
}

func TestHubConfig_StripsPortFromConsoleAddr(t *testing.T) {
	inv := testInventory()
	inv.Find("site-b").ConsoleAddr = "10.0.2.1:8443"
	conf, err := HubConfig(inv, *inv.Find("hub"))
	if err != nil {
		t.Fatalf("HubConfig: %v", err)
	}
	if !strings.Contains(conf, "10.0.2.1/32") {
		t.Errorf("expected the port to be stripped, leaving a bare /32; got:\n%s", conf)
	}
	if strings.Contains(conf, "8443") {
		t.Errorf("port should not leak into AllowedIPs; got:\n%s", conf)
	}
}

func TestHubConfig_SkipsHostnameConsoleAddr(t *testing.T) {
	inv := testInventory()
	inv.Find("site-b").ConsoleAddr = "console.example.com"
	conf, err := HubConfig(inv, *inv.Find("hub"))
	if err != nil {
		t.Fatalf("HubConfig: %v", err)
	}
	if strings.Contains(conf, "console.example.com") {
		t.Errorf("a hostname ConsoleAddr must not appear in AllowedIPs (not a valid CIDR); got:\n%s", conf)
	}
}

func TestConsoleManagementIP(t *testing.T) {
	cases := map[string]string{
		"10.0.1.1":                "10.0.1.1",
		"10.0.1.1:443":            "10.0.1.1",
		"":                        "",
		"console.example.com":     "",
		"console.example.com:443": "",
	}
	for in, want := range cases {
		if got := (site.Site{ConsoleAddr: in}).ConsoleManagementIP(); got != want {
			t.Errorf("ConsoleManagementIP(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHubConfig_UsesExplicitListenPortOverEndpointPort(t *testing.T) {
	inv := testInventory()
	inv.Find("hub").WireGuard.ListenPort = 12345
	conf, err := HubConfig(inv, *inv.Find("hub"))
	if err != nil {
		t.Fatalf("HubConfig: %v", err)
	}
	if !strings.Contains(conf, "ListenPort = 12345") {
		t.Errorf("expected the explicit ListenPort to win over the endpoint's port; got:\n%s", conf)
	}
}

func TestHubConfig_RequiresAPortSomehow(t *testing.T) {
	inv := testInventory()
	inv.Find("hub").WireGuard.AdvertisedEndpoint = ""
	if _, err := HubConfig(inv, *inv.Find("hub")); err == nil {
		t.Fatal("expected an error when neither ListenPort nor AdvertisedEndpoint is set")
	}
}

func TestHubConfig_SkipsIncompleteSpokes(t *testing.T) {
	inv := testInventory()
	inv.Sites = append(inv.Sites, site.Site{ID: "site-c", Role: site.RoleSpoke})
	conf, err := HubConfig(inv, *inv.Find("hub"))
	if err != nil {
		t.Fatalf("HubConfig: %v", err)
	}
	if strings.Contains(conf, "site-c") {
		t.Errorf("expected a spoke with no WireGuard identity yet to be skipped; got:\n%s", conf)
	}
}

func TestHubConfig_RejectsNonHub(t *testing.T) {
	inv := testInventory()
	if _, err := HubConfig(inv, *inv.Find("site-a")); err == nil {
		t.Fatal("expected an error generating a hub config for a spoke, got nil")
	}
}

func TestHubConfig_RejectsMeshTopology(t *testing.T) {
	inv := testInventory()
	inv.Topology = site.TopologyMesh
	if _, err := HubConfig(inv, *inv.Find("hub")); err == nil {
		t.Fatal("expected an error for mesh topology (not implemented), got nil")
	}
}

func fritzboxSite() site.Site {
	return site.Site{
		ID: "box1", Name: "Box 1", Role: site.RoleSpoke, Kind: site.KindFritzbox,
		LANSubnets: []string{"192.168.178.0/24"},
		WireGuard:  site.WireGuardConfig{PrivateKey: "box1-priv-key", PublicKey: "box1-pub-key"}, // gitleaks:allow test fixture
		Fritzbox:   &site.Fritzbox{LANAddress: "192.168.178.1"},
	}
}

func TestFritzboxConfig_ContainsExpectedFields(t *testing.T) {
	inv := testInventory()
	box := fritzboxSite()
	inv.Sites = append(inv.Sites, box)
	conf, err := FritzboxConfig(inv, box)
	if err != nil {
		t.Fatalf("FritzboxConfig: %v", err)
	}
	for _, want := range []string{
		"PrivateKey = box1-priv-key", // gitleaks:allow test fixture
		// AVM's quirk: the box's own LAN address is the tunnel Address.
		"Address = 192.168.178.1/24",
		"DNS = 192.168.178.1",
		"DNS = fritz.box",
		"PublicKey = hub-pub-key",
		"PresharedKey = " + fritzboxPresharedKey,
		"Endpoint = vpn.example.com:51820",
		"PersistentKeepalive = 25",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("config missing %q; got:\n%s", want, conf)
		}
	}
	// Every *other* site's LAN is enumerated explicitly (their supernets
	// would swallow the box's own LAN), but the box's own LAN must not be.
	if !strings.Contains(conf, "AllowedIPs = 10.100.0.0/24, 10.0.1.0/24, 10.0.2.0/24\n") {
		t.Errorf("unexpected AllowedIPs; got:\n%s", conf)
	}
	if strings.Contains(conf, "192.168.178.0/24") {
		t.Errorf("the box's own LAN must not appear in its AllowedIPs; got:\n%s", conf)
	}
}

func TestFritzboxConfig_AppendsExtraDNS(t *testing.T) {
	inv := testInventory()
	box := fritzboxSite()
	box.Fritzbox.DNS = []string{"10.100.0.1"}
	inv.Sites = append(inv.Sites, box)
	conf, err := FritzboxConfig(inv, box)
	if err != nil {
		t.Fatalf("FritzboxConfig: %v", err)
	}
	if !strings.Contains(conf, "DNS = 192.168.178.1,10.100.0.1\n") {
		t.Errorf("expected extra DNS appended after the box's own address; got:\n%s", conf)
	}
}

func TestFritzboxConfig_RejectsNonFritzbox(t *testing.T) {
	inv := testInventory()
	if _, err := FritzboxConfig(inv, *inv.Find("site-a")); err == nil {
		t.Fatal("expected an error generating an AVM config for a UniFi spoke, got nil")
	}
}

func TestFritzboxConfig_RequiresHubAdvertisedEndpoint(t *testing.T) {
	inv := testInventory()
	inv.Find("hub").WireGuard.AdvertisedEndpoint = ""
	box := fritzboxSite()
	inv.Sites = append(inv.Sites, box)
	if _, err := FritzboxConfig(inv, box); err == nil {
		t.Fatal("expected an error when the hub has no advertised endpoint, got nil")
	}
}

func TestHubConfig_IncludesFritzboxPeer(t *testing.T) {
	inv := testInventory()
	box := fritzboxSite()
	inv.Sites = append(inv.Sites, box)
	conf, err := HubConfig(inv, *inv.Find("hub"))
	if err != nil {
		t.Fatalf("HubConfig: %v", err)
	}
	if !strings.Contains(conf, "PublicKey = box1-pub-key") {
		t.Errorf("hub config missing the FRITZ!Box peer; got:\n%s", conf)
	}
	// A FRITZ!Box sources from its LAN address, so its peer AllowedIPs are
	// its LAN subnet, no overlay /32.
	if !strings.Contains(conf, "AllowedIPs = 192.168.178.0/24\n") {
		t.Errorf("expected the box's LAN subnet as its hub-peer AllowedIPs; got:\n%s", conf)
	}
	if strings.Count(conf, "[Peer]") != 3 {
		t.Errorf("expected exactly 3 [Peer] blocks (2 spokes + 1 FRITZ!Box), got:\n%s", conf)
	}
}
