package site

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestSaveLoad_RoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sites.json")

	inv := &Inventory{
		Topology: TopologyHubSpoke,
		Sites: []Site{
			{ID: "hub", Role: RoleHub, WireGuard: WireGuardConfig{OverlayIP: "10.100.0.1/32"}},
		},
	}
	if err := inv.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Topology != TopologyHubSpoke || len(got.Sites) != 1 || got.Sites[0].ID != "hub" {
		t.Fatalf("round-tripped inventory = %+v, want a match for %+v", got, inv)
	}
}

func TestSave_NoLeftoverTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sites.json")

	inv := &Inventory{Topology: TopologyMesh}
	if err := inv.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "sites.json" {
		t.Fatalf("expected only sites.json in %s after Save, found %v", dir, entries)
	}
}

func TestSave_SetsOwnerOnlyPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sites.json")
	if err := (&Inventory{}).Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("permissions = %o, want 0600 (this file holds plaintext API keys/WireGuard private keys)", perm)
	}
}

func TestAddSite_AllocatesKeyAndOverlayIP(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}

	s, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", []string{"10.0.1.0/24"}, RoleSpoke)
	if err != nil {
		t.Fatalf("AddSite: %v", err)
	}
	if s.WireGuard.PrivateKey == "" || s.WireGuard.PublicKey == "" {
		t.Error("AddSite did not generate a WireGuard keypair")
	}
	if s.WireGuard.OverlayIP != "10.100.0.1/32" {
		t.Errorf("OverlayIP = %q, want the first address in the overlay CIDR", s.WireGuard.OverlayIP)
	}
	if len(inv.Sites) != 1 {
		t.Fatalf("expected AddSite to append to inv.Sites, got %d entries", len(inv.Sites))
	}
}

func TestAddSite_DefaultsUniFiSiteID(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	s, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", []string{"10.0.1.0/24"}, RoleSpoke)
	if err != nil {
		t.Fatalf("AddSite: %v", err)
	}
	if s.UniFiSiteID != DefaultUniFiSiteID {
		t.Errorf("UniFiSiteID = %q, want %q, without this, every routing API call 401s with NoSiteContext", s.UniFiSiteID, DefaultUniFiSiteID)
	}
}

func TestAddSite_RejectsDuplicateID(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", []string{"10.0.1.0/24"}, RoleSpoke); err != nil {
		t.Fatalf("first AddSite: %v", err)
	}
	if _, err := inv.AddSite("site-a", "dup", "10.0.0.3", "key-b", []string{"10.0.2.0/24"}, RoleSpoke); err == nil {
		t.Fatal("expected an error adding a duplicate site id, got nil")
	}
}

func TestAddSite_RejectsUnsafeID(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	for _, id := range []string{"../x", "Site A", "UPPER", "a\r\nX-Test: 1", "-leading"} {
		if _, err := inv.AddSite(id, "Name", "10.0.0.2", "key-a", nil, RoleSpoke); err == nil {
			t.Errorf("expected id %q to be rejected", id)
		}
	}
}

func TestAddSite_RejectsInvalidRole(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", nil, Role("admin")); err == nil {
		t.Fatal("expected an error for an invalid role, got nil")
	}
}

func TestAddSite_RejectsInvalidLANSubnet(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", []string{"not-a-cidr"}, RoleSpoke); err == nil {
		t.Fatal("expected an error for an invalid LAN subnet, got nil")
	}
}

func TestSetLANSubnets_ReplacesExisting(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", []string{"10.0.1.0/24"}, RoleSpoke); err != nil {
		t.Fatalf("AddSite: %v", err)
	}

	if err := inv.SetLANSubnets("site-a", []string{"10.0.1.0/24", "10.0.2.0/24"}); err != nil {
		t.Fatalf("SetLANSubnets: %v", err)
	}
	got := inv.Find("site-a").LANSubnets
	if len(got) != 2 || got[0] != "10.0.1.0/24" || got[1] != "10.0.2.0/24" {
		t.Fatalf("LANSubnets = %v, want both subnets", got)
	}

	if err := inv.SetLANSubnets("site-a", []string{"10.0.9.0/24"}); err != nil {
		t.Fatalf("SetLANSubnets: %v", err)
	}
	got = inv.Find("site-a").LANSubnets
	if len(got) != 1 || got[0] != "10.0.9.0/24" {
		t.Fatalf("LANSubnets = %v, want the old subnets fully replaced", got)
	}
}

func TestSetLANSubnets_DedupsAndDropsBlanks(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", nil, RoleSpoke); err != nil {
		t.Fatalf("AddSite: %v", err)
	}
	if err := inv.SetLANSubnets("site-a", []string{"10.0.1.0/24", "", "10.0.1.0/24", "  "}); err != nil {
		t.Fatalf("SetLANSubnets: %v", err)
	}
	got := inv.Find("site-a").LANSubnets
	if len(got) != 1 || got[0] != "10.0.1.0/24" {
		t.Fatalf("LANSubnets = %v, want exactly one deduped subnet", got)
	}
}

func TestSetLANSubnets_RejectsInvalidCIDR(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", []string{"10.0.1.0/24"}, RoleSpoke); err != nil {
		t.Fatalf("AddSite: %v", err)
	}
	if err := inv.SetLANSubnets("site-a", []string{"garbage"}); err == nil {
		t.Fatal("expected an error for an invalid CIDR, got nil")
	}
	// A rejected update must not have partially applied.
	got := inv.Find("site-a").LANSubnets
	if len(got) != 1 || got[0] != "10.0.1.0/24" {
		t.Fatalf("LANSubnets = %v, want the original left untouched after a rejected update", got)
	}
}

func TestSetLANSubnets_UnknownSiteErrors(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	if err := inv.SetLANSubnets("nope", []string{"10.0.1.0/24"}); err == nil {
		t.Fatal("expected an error for an unknown site id, got nil")
	}
}

func TestSetConsoleCertURL_SetsTrimsAndClears(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", []string{"10.0.1.0/24"}, RoleSpoke); err != nil {
		t.Fatalf("AddSite: %v", err)
	}

	if err := inv.SetConsoleCertURL("site-a", "  https://pki.example.com/console.pem  "); err != nil {
		t.Fatalf("SetConsoleCertURL: %v", err)
	}
	if got := inv.Find("site-a").ConsoleCertURL; got != "https://pki.example.com/console.pem" {
		t.Errorf("ConsoleCertURL = %q, want the trimmed URL", got)
	}

	if err := inv.SetConsoleCertURL("site-a", ""); err != nil {
		t.Fatalf("clearing SetConsoleCertURL: %v", err)
	}
	if got := inv.Find("site-a").ConsoleCertURL; got != "" {
		t.Errorf("ConsoleCertURL = %q, want cleared", got)
	}
}

func TestSetConsoleCertURL_RejectsNonHTTPURL(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", []string{"10.0.1.0/24"}, RoleSpoke); err != nil {
		t.Fatalf("AddSite: %v", err)
	}
	for _, bad := range []string{"not a url", "example.com/cert.pem", "ftp://example.com/cert.pem", "file:///etc/passwd", "http://example.com/cert.pem"} {
		if err := inv.SetConsoleCertURL("site-a", bad); err == nil {
			t.Errorf("SetConsoleCertURL(%q) succeeded, want an error", bad)
		}
		if got := inv.Find("site-a").ConsoleCertURL; got != "" {
			t.Fatalf("a rejected SetConsoleCertURL must not apply; ConsoleCertURL = %q", got)
		}
	}
}

func TestSetConsoleCertURL_UnknownSiteErrors(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	if err := inv.SetConsoleCertURL("nope", "https://example.com/cert.pem"); err == nil {
		t.Fatal("expected an error for an unknown site id, got nil")
	}
}

func TestDeleteSite_RemovesTheSite(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	inv.AddSite("hub", "Hub", "", "", nil, RoleHub)
	inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", []string{"10.0.1.0/24"}, RoleSpoke)
	inv.AddSite("site-b", "Site B", "10.0.0.3", "key-b", []string{"10.0.2.0/24"}, RoleSpoke)

	if err := inv.DeleteSite("site-a"); err != nil {
		t.Fatalf("DeleteSite: %v", err)
	}
	if inv.Find("site-a") != nil {
		t.Error("expected site-a to be gone")
	}
	if inv.Find("site-b") == nil {
		t.Error("expected site-b to be untouched")
	}
	if inv.Find("hub") == nil {
		t.Error("expected the hub to be untouched")
	}
	if len(inv.Sites) != 2 {
		t.Errorf("len(Sites) = %d, want 2", len(inv.Sites))
	}
}

func TestDeleteSite_RejectsTheHub(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	inv.AddSite("hub", "Hub", "", "", nil, RoleHub)

	if err := inv.DeleteSite("hub"); err == nil {
		t.Fatal("expected an error deleting the hub, got nil")
	}
	if inv.Find("hub") == nil {
		t.Error("hub should still be present after a rejected delete")
	}
}

func TestDeleteSite_UnknownSiteErrors(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	if err := inv.DeleteSite("nope"); err == nil {
		t.Fatal("expected an error for an unknown site id, got nil")
	}
}

func TestSubnetsOverlap(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"10.0.1.0/24", "10.0.2.0/24", false},
		{"10.0.1.0/24", "10.0.1.0/24", true},   // identical
		{"10.0.1.0/24", "10.0.1.128/25", true}, // b fully inside a
		{"10.0.1.128/25", "10.0.1.0/24", true}, // a fully inside b (order shouldn't matter)
		{"10.0.0.0/16", "10.0.5.0/24", true},   // b fully inside a, different prefix lengths
		{"192.168.1.0/24", "10.0.0.0/8", false},
	}
	for _, c := range cases {
		got, err := SubnetsOverlap(c.a, c.b)
		if err != nil {
			t.Fatalf("SubnetsOverlap(%q, %q): %v", c.a, c.b, err)
		}
		if got != c.want {
			t.Errorf("SubnetsOverlap(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestSubnetsOverlap_InvalidCIDRErrors(t *testing.T) {
	if _, err := SubnetsOverlap("garbage", "10.0.1.0/24"); err == nil {
		t.Fatal("expected an error for an invalid CIDR, got nil")
	}
}

func TestAddSite_RejectsSubnetConflictWithExistingSite(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", []string{"10.0.1.0/24"}, RoleSpoke); err != nil {
		t.Fatalf("first AddSite: %v", err)
	}
	// site-b's subnet is a sub-range of site-a's, not an exact string
	// match, must still be caught.
	_, err := inv.AddSite("site-b", "Site B", "10.0.0.3", "key-b", []string{"10.0.1.128/25"}, RoleSpoke)
	if err == nil {
		t.Fatal("expected an error for an overlapping LAN subnet, got nil")
	}
	var conflictErr *ConflictError
	if !errors.As(err, &conflictErr) {
		t.Fatalf("expected a *ConflictError, got %T: %v", err, err)
	}
	if len(conflictErr.Conflicts) != 1 || conflictErr.Conflicts[0].OtherSiteID != "site-a" {
		t.Errorf("Conflicts = %+v, want one conflict naming site-a", conflictErr.Conflicts)
	}
	// The rejected site must not have been appended.
	if len(inv.Sites) != 1 {
		t.Fatalf("expected AddSite to not append on conflict, got %d sites", len(inv.Sites))
	}
}

func TestSetLANSubnets_RejectsSubnetConflict(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", []string{"10.0.1.0/24"}, RoleSpoke); err != nil {
		t.Fatalf("AddSite site-a: %v", err)
	}
	if _, err := inv.AddSite("site-b", "Site B", "10.0.0.3", "key-b", []string{"10.0.2.0/24"}, RoleSpoke); err != nil {
		t.Fatalf("AddSite site-b: %v", err)
	}

	if err := inv.SetLANSubnets("site-b", []string{"10.0.1.0/25"}); err == nil {
		t.Fatal("expected an error editing site-b onto a subnet overlapping site-a, got nil")
	}
	// Rejected edit must not have partially applied.
	got := inv.Find("site-b").LANSubnets
	if len(got) != 1 || got[0] != "10.0.2.0/24" {
		t.Fatalf("LANSubnets = %v, want site-b's original subnet untouched", got)
	}
}

func TestSetLANSubnets_DoesNotConflictWithItself(t *testing.T) {
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", []string{"10.0.1.0/24"}, RoleSpoke); err != nil {
		t.Fatalf("AddSite: %v", err)
	}
	// Re-setting site-a's own subnet to the same value must not be
	// flagged as a conflict against itself.
	if err := inv.SetLANSubnets("site-a", []string{"10.0.1.0/24"}); err != nil {
		t.Fatalf("SetLANSubnets: %v", err)
	}
}

func TestConflictError_MessageListsEveryConflict(t *testing.T) {
	err := &ConflictError{Conflicts: []Conflict{
		{SiteID: "site-b", CIDR: "10.0.1.128/25", OtherSiteID: "site-a", OtherCIDR: "10.0.1.0/24"},
	}}
	msg := err.Error()
	for _, want := range []string{"site-b", "10.0.1.128/25", "site-a", "10.0.1.0/24"} {
		if !strings.Contains(msg, want) {
			t.Errorf("Error() = %q, missing %q", msg, want)
		}
	}
}

func TestConflict_StringDistinguishesExistingRouteFromOwnSubnet(t *testing.T) {
	c := Conflict{
		SiteID: "site-b", CIDR: "10.0.1.0/24",
		OtherSiteID: "site-a", OtherCIDR: "10.0.1.0/24",
		ExistingRoute: "Old Uplink",
	}
	msg := c.String()
	for _, want := range []string{"site-b", "Old Uplink", "10.0.1.0/24", "site-a", "remove that route"} {
		if !strings.Contains(msg, want) {
			t.Errorf("String() = %q, missing %q", msg, want)
		}
	}
	if strings.Contains(msg, "site-b's 10.0.1.0/24") {
		t.Errorf("String() = %q, still reads as if site-b owns the overlapping subnet", msg)
	}
}

func TestLoad_MissingFileReturnsEmptyHubSpokeInventory(t *testing.T) {
	inv, err := Load(filepath.Join(t.TempDir(), "does-not-exist.json"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if inv.Topology != TopologyHubSpoke || len(inv.Sites) != 0 || inv.OverlayCIDR != DefaultOverlayCIDR {
		t.Fatalf("expected empty hub-and-spoke inventory with the default overlay CIDR for a missing file, got %+v", inv)
	}
	if !inv.Topology.Implemented() {
		t.Fatalf("a fresh inventory defaulted to %q, which isn't implemented", inv.Topology)
	}
}

func TestLoad_RejectsLoosePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sites.json")
	if err := os.WriteFile(path, []byte(`{"sites":[]}`), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "readable by group or others") {
		t.Fatalf("Load = %v, want a permissions error", err)
	}
}

func TestLoad_DefaultsMissingTopology(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sites.json")
	// A file that predates Topology (or omits it) must load as the one
	// implemented topology, not an empty string that fails later validation.
	if err := os.WriteFile(path, []byte(`{"sites":[{"id":"hub","role":"hub"}]}`), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	inv, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if inv.Topology != TopologyHubSpoke {
		t.Errorf("Topology = %q, want %q for a file that omits it", inv.Topology, TopologyHubSpoke)
	}
	if inv.OverlayCIDR != DefaultOverlayCIDR {
		t.Errorf("OverlayCIDR = %q, want %q for a file that omits it", inv.OverlayCIDR, DefaultOverlayCIDR)
	}
}

func TestNormalizeLANSubnets_RejectsIPv6(t *testing.T) {
	if _, err := normalizeLANSubnets([]string{"2001:db8::/64"}); err == nil {
		t.Error("expected an IPv6 LAN subnet to be rejected until IPv6 is supported")
	}
}

func TestAddSite_RejectsIPv6LAN(t *testing.T) {
	inv := &Inventory{Topology: TopologyHubSpoke, OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("s", "S", "10.0.0.1", "k", []string{"2001:db8::/64"}, RoleSpoke); err == nil {
		t.Error("expected AddSite to reject an IPv6 LAN subnet")
	}
}

func TestNextOverlayIP_RejectsIPv6Overlay(t *testing.T) {
	inv := &Inventory{Topology: TopologyHubSpoke}
	if _, err := inv.NextOverlayIP("2001:db8::/64"); err == nil {
		t.Error("expected an IPv6 overlay CIDR to be rejected")
	}
}

func TestTopology_Implemented(t *testing.T) {
	if !TopologyHubSpoke.Implemented() {
		t.Error("hub-and-spoke should be Implemented")
	}
	if TopologyMesh.Implemented() {
		t.Error("mesh is not implemented yet (no WireGuard config generation), Implemented must be false")
	}
	if Topology("star-shaped").Implemented() {
		t.Error("an unknown topology must not report Implemented")
	}
}

func TestUpdate_AppliesMutationAndSaves(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sites.json")

	inv, err := Update(path, func(inv *Inventory) error {
		_, err := inv.AddSite("hub", "Hub", "10.0.0.1", "key", []string{"10.9.0.0/24"}, RoleHub)
		return err
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if inv.Find("hub") == nil {
		t.Fatal("Update returned an inventory without the added site")
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Find("hub") == nil {
		t.Fatal("Update did not persist the mutation")
	}
}

func TestUpdate_MutateErrorDoesNotSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sites.json")
	if err := (&Inventory{
		Topology: TopologyHubSpoke,
		Sites:    []Site{{ID: "hub", Role: RoleHub}},
	}).Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	wantErr := errors.New("nope")
	inv, err := Update(path, func(inv *Inventory) error {
		inv.Sites = append(inv.Sites, Site{ID: "ghost", Role: RoleSpoke})
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("Update err = %v, want %v", err, wantErr)
	}
	if inv.Find("ghost") == nil {
		t.Fatal("Update should still return the mutated in-memory inventory so callers can inspect it")
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Find("ghost") != nil {
		t.Fatal("a mutation that returned an error must not have been saved")
	}
	if len(got.Sites) != 1 {
		t.Fatalf("on-disk inventory = %+v, want the pre-Update state (1 site)", got.Sites)
	}
}

// TestUpdate_ConcurrentWritersDoNotLoseUpdates is the regression test for
// the lost-update race Update exists to close: many writers doing a
// read-modify-write concurrently must not overwrite each other. Before
// Update (plain Load-then-Save), whichever Save renamed last would win and
// drop the others' changes.
func exposureTestInventory(t *testing.T) *Inventory {
	t.Helper()
	inv := &Inventory{OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", []string{"10.0.1.0/24"}, RoleSpoke); err != nil {
		t.Fatalf("AddSite site-a: %v", err)
	}
	if _, err := inv.AddSite("site-b", "Site B", "10.0.0.3", "key-b", []string{"10.0.2.0/24", "10.0.2.128/25"}, RoleSpoke); err != nil {
		t.Fatalf("AddSite site-b: %v", err)
	}
	return inv
}

func TestExposure_NilIsFullyOpen(t *testing.T) {
	inv := exposureTestInventory(t)
	a := *inv.Find("site-a")
	for _, subnet := range []string{"10.0.2.0/24", "192.168.0.0/16"} {
		if !a.EgressAllows("site-b", subnet) {
			t.Errorf("nil exposure: EgressAllows(site-b, %s) = false, want open", subnet)
		}
		if !a.IngressAllows("site-b", subnet) {
			t.Errorf("nil exposure: IngressAllows(site-b, %s) = false, want open", subnet)
		}
	}
}

func TestExposure_RestrictedEgressAndIngress(t *testing.T) {
	inv := exposureTestInventory(t)
	if err := inv.SetExposure("site-a", &Exposure{
		Egress:  []PeerExposure{{SiteID: "site-b", Subnets: []string{"10.0.2.0/24"}}},
		Ingress: []PeerExposure{{SiteID: "site-b", Subnets: []string{"10.0.1.0/24"}}},
	}); err != nil {
		t.Fatalf("SetExposure: %v", err)
	}
	a := *inv.Find("site-a")

	if !a.EgressAllows("site-b", "10.0.2.0/24") {
		t.Error("listed egress subnet should be allowed")
	}
	if a.EgressAllows("site-b", "10.0.2.128/25") {
		t.Error("unlisted egress subnet must not be allowed")
	}
	if a.EgressAllows("site-c", "10.0.2.0/24") {
		t.Error("unlisted peer must not be allowed for egress")
	}
	if !a.IngressAllows("site-b", "10.0.1.0/24") {
		t.Error("listed ingress subnet should be allowed")
	}
	if a.IngressAllows("site-b", "10.0.9.0/24") {
		t.Error("unlisted ingress subnet must not be allowed")
	}
}

func TestExposure_AllSubnetsFlagAllowsEverySubnet(t *testing.T) {
	inv := exposureTestInventory(t)
	if err := inv.SetExposure("site-a", &Exposure{
		Egress: []PeerExposure{{SiteID: "site-b", AllSubnets: true}},
	}); err != nil {
		t.Fatalf("SetExposure: %v", err)
	}
	a := *inv.Find("site-a")
	for _, subnet := range []string{"10.0.2.0/24", "10.0.2.128/25"} {
		if !a.EgressAllows("site-b", subnet) {
			t.Errorf("AllSubnets should allow all of site-b's subnets, missed %s", subnet)
		}
	}
	if a.EgressAllows("site-c", "10.0.9.0/24") {
		t.Error("an unlisted peer is still not allowed even with AllSubnets")
	}
}

func TestExposure_RestrictedEmptySubnetListMeansNone(t *testing.T) {
	inv := exposureTestInventory(t)
	// AllSubnets false and no subnets listed: explicitly "none", the case a
	// UI produces when the operator unchecks every subnet. It must never be
	// read as "all".
	if err := inv.SetExposure("site-a", &Exposure{
		Egress:  []PeerExposure{{SiteID: "site-b"}},
		Ingress: []PeerExposure{{SiteID: "site-b"}},
	}); err != nil {
		t.Fatalf("SetExposure: %v", err)
	}
	a := *inv.Find("site-a")
	if a.EgressAllows("site-b", "10.0.2.0/24") {
		t.Error("restricted empty egress must not allow any subnet")
	}
	if a.IngressAllows("site-b", "10.0.1.0/24") {
		t.Error("restricted empty ingress must not allow any subnet")
	}
}

func TestSetExposure_Validation(t *testing.T) {
	inv := &Inventory{
		OverlayCIDR: DefaultOverlayCIDR,
		Sites: []Site{
			{ID: "hub", Role: RoleHub, WireGuard: WireGuardConfig{OverlayIP: "10.100.0.1/32"}},
			{ID: "site-a", Role: RoleSpoke, LANSubnets: []string{"10.0.1.0/24"}},
			{ID: "site-b", Role: RoleSpoke, LANSubnets: []string{"10.0.2.0/24"}},
		},
	}
	cases := []struct {
		name string
		e    *Exposure
	}{
		{"self", &Exposure{Egress: []PeerExposure{{SiteID: "site-a"}}}},
		{"unknown", &Exposure{Egress: []PeerExposure{{SiteID: "nope"}}}},
		{"hub", &Exposure{Ingress: []PeerExposure{{SiteID: "hub"}}}},
		{"bad CIDR", &Exposure{Ingress: []PeerExposure{{SiteID: "site-b", Subnets: []string{"garbage"}}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := inv.SetExposure("site-a", tc.e); err == nil {
				t.Fatalf("expected an error for %s, got nil", tc.name)
			}
			if inv.Find("site-a").Exposure != nil {
				t.Error("a rejected SetExposure must leave the existing policy untouched")
			}
		})
	}
}

func TestDeleteSite_PrunesExposureReferences(t *testing.T) {
	inv := exposureTestInventory(t)
	if err := inv.SetExposure("site-a", &Exposure{
		Egress:  []PeerExposure{{SiteID: "site-b"}},
		Ingress: []PeerExposure{{SiteID: "site-b"}},
	}); err != nil {
		t.Fatalf("SetExposure: %v", err)
	}
	if err := inv.DeleteSite("site-b"); err != nil {
		t.Fatalf("DeleteSite: %v", err)
	}
	e := inv.Find("site-a").Exposure
	if len(e.Egress) != 0 || len(e.Ingress) != 0 {
		t.Errorf("expected references to the deleted site pruned, got %+v", e)
	}
}

func TestSetDisabledPeers_NormalizesAndPersists(t *testing.T) {
	inv := exposureTestInventory(t)
	if err := inv.SetDisabledPeers("site-a", []string{"site-b", "site-b", "  "}); err != nil {
		t.Fatalf("SetDisabledPeers: %v", err)
	}
	got := inv.Find("site-a").DisabledPeers
	if len(got) != 1 || got[0] != "site-b" {
		t.Fatalf("DisabledPeers = %+v, want [site-b]", got)
	}
	if !inv.Find("site-a").PeerDisabled("site-b") {
		t.Error("PeerDisabled(site-b) = false, want true")
	}
	if inv.Find("site-b").PeerDisabled("site-a") {
		t.Error("disabling is egress-only: site-b must not see its own route to site-a as disabled")
	}

	if err := inv.SetDisabledPeers("site-a", nil); err != nil {
		t.Fatalf("clearing SetDisabledPeers: %v", err)
	}
	if inv.Find("site-a").DisabledPeers != nil {
		t.Error("clearing with nil must empty the list")
	}
}

func TestSetDisabledPeers_Validation(t *testing.T) {
	cases := []struct {
		name  string
		peers []string
	}{
		{"self", []string{"site-a"}},
		{"unknown", []string{"nope"}},
		{"hub", []string{"hub"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := exposureTestInventory(t)
			if err := inv.SetDisabledPeers("site-a", tc.peers); err == nil {
				t.Fatalf("expected an error for %s, got nil", tc.name)
			}
			if inv.Find("site-a").DisabledPeers != nil {
				t.Error("a rejected SetDisabledPeers must leave the existing list untouched")
			}
		})
	}
}

func TestDeleteSite_PrunesDisabledPeers(t *testing.T) {
	inv := exposureTestInventory(t)
	if err := inv.SetDisabledPeers("site-a", []string{"site-b"}); err != nil {
		t.Fatalf("SetDisabledPeers: %v", err)
	}
	if err := inv.DeleteSite("site-b"); err != nil {
		t.Fatalf("DeleteSite: %v", err)
	}
	if len(inv.Find("site-a").DisabledPeers) != 0 {
		t.Errorf("expected the reference to the deleted site pruned, got %+v", inv.Find("site-a").DisabledPeers)
	}
}

func TestValidate_RejectsBadDisabledPeers(t *testing.T) {
	inv := exposureTestInventory(t)
	inv.Find("site-a").DisabledPeers = []string{"hub"}
	if err := inv.Validate(); err == nil {
		t.Error("expected Validate to reject a disabled-peer entry naming the hub")
	}
}

func TestUpdate_ConcurrentWritersDoNotLoseUpdates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sites.json")
	seed := &Inventory{Topology: TopologyHubSpoke, OverlayCIDR: DefaultOverlayCIDR}
	if _, err := seed.AddSite("hub", "Hub", "10.0.0.1", "hub-key", []string{"10.8.1.0/24"}, RoleHub); err != nil {
		t.Fatal(err)
	}
	if err := seed.Save(path); err != nil {
		t.Fatal(err)
	}

	const writers = 24
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := Update(path, func(inv *Inventory) error {
				id := fmt.Sprintf("site-%02d", i)
				_, err := inv.AddSite(id, id, "10.0.0.1", "key",
					[]string{fmt.Sprintf("10.%d.0.0/24", i+1)}, RoleSpoke)
				return err
			})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Update: %v", err)
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got.Sites) != writers+1 {
		t.Fatalf("final inventory has %d sites, want the hub plus all %d writers", len(got.Sites), writers)
	}
	if got.Find("hub") == nil {
		t.Error("seed hub was lost")
	}
	for i := 0; i < writers; i++ {
		if got.Find(fmt.Sprintf("site-%02d", i)) == nil {
			t.Errorf("site-%02d was lost", i)
		}
	}
}

func TestAddFritzbox_AllocatesKeyAndNoOverlayIP(t *testing.T) {
	inv := &Inventory{Topology: TopologyHubSpoke, OverlayCIDR: DefaultOverlayCIDR}
	s, err := inv.AddFritzbox("box1", "Box 1", "192.168.178.1", []string{"192.168.178.0/24"})
	if err != nil {
		t.Fatalf("AddFritzbox: %v", err)
	}
	if s.Kind != KindFritzbox || !s.IsFritzbox() {
		t.Errorf("kind = %q, want %q", s.Kind, KindFritzbox)
	}
	if s.Role != RoleSpoke {
		t.Errorf("role = %q, want spoke", s.Role)
	}
	if s.WireGuard.PrivateKey == "" || s.WireGuard.PublicKey == "" {
		t.Errorf("expected a generated keypair, got %+v", s.WireGuard)
	}
	if s.WireGuard.OverlayIP != "" {
		t.Errorf("a FRITZ!Box must not be allocated an overlay IP, got %q", s.WireGuard.OverlayIP)
	}
	if s.Fritzbox == nil || s.Fritzbox.LANAddress != "192.168.178.1" {
		t.Errorf("fritzbox identity = %+v, want LANAddress 192.168.178.1", s.Fritzbox)
	}
}

func TestAddFritzbox_DerivesLANAddress(t *testing.T) {
	inv := &Inventory{Topology: TopologyHubSpoke}
	s, err := inv.AddFritzbox("box1", "Box 1", "", []string{"192.168.50.0/24"})
	if err != nil {
		t.Fatalf("AddFritzbox: %v", err)
	}
	if s.Fritzbox.LANAddress != "192.168.50.1" {
		t.Errorf("derived LAN address = %q, want 192.168.50.1", s.Fritzbox.LANAddress)
	}
}

func TestAddFritzbox_AcceptsCIDRFormAddress(t *testing.T) {
	inv := &Inventory{Topology: TopologyHubSpoke}
	s, err := inv.AddFritzbox("box1", "Box 1", "192.168.178.1/24", []string{"192.168.178.0/24"})
	if err != nil {
		t.Fatalf("AddFritzbox: %v", err)
	}
	if s.Fritzbox.LANAddress != "192.168.178.1" {
		t.Errorf("LAN address = %q, want the bare IP 192.168.178.1", s.Fritzbox.LANAddress)
	}
}

func TestAddFritzbox_RejectsAddressOutsideLAN(t *testing.T) {
	inv := &Inventory{Topology: TopologyHubSpoke}
	if _, err := inv.AddFritzbox("box1", "Box 1", "10.5.5.5", []string{"192.168.178.0/24"}); err == nil {
		t.Fatal("expected an error for a LAN address outside every declared subnet, got nil")
	}
}

func TestAddFritzbox_RejectsSubnetConflict(t *testing.T) {
	inv := &Inventory{Topology: TopologyHubSpoke}
	if _, err := inv.AddSite("site-a", "A", "10.0.0.9", "key", []string{"192.168.178.0/24"}, RoleSpoke); err != nil {
		t.Fatalf("AddSite: %v", err)
	}
	_, err := inv.AddFritzbox("box1", "Box 1", "192.168.178.1", []string{"192.168.178.0/24"})
	var conflict *ConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("expected a *ConflictError, got %v", err)
	}
}

func TestSetFritzboxLANAddress_RejectsNonFritzbox(t *testing.T) {
	inv := &Inventory{Topology: TopologyHubSpoke}
	if _, err := inv.AddSite("site-a", "A", "10.0.0.9", "key", []string{"10.0.1.0/24"}, RoleSpoke); err != nil {
		t.Fatalf("AddSite: %v", err)
	}
	if err := inv.SetFritzboxLANAddress("site-a", "10.0.1.5"); err == nil {
		t.Fatal("expected an error setting a FRITZ!Box address on a UniFi site, got nil")
	}
}

func TestSetLANSubnets_ReDerivesFritzboxAddressOnMove(t *testing.T) {
	inv := &Inventory{Topology: TopologyHubSpoke}
	if _, err := inv.AddFritzbox("box1", "Box 1", "192.168.178.1", []string{"192.168.178.0/24"}); err != nil {
		t.Fatalf("AddFritzbox: %v", err)
	}
	if err := inv.SetLANSubnets("box1", []string{"192.168.50.0/24"}); err != nil {
		t.Fatalf("SetLANSubnets: %v", err)
	}
	if got := inv.Find("box1").Fritzbox.LANAddress; got != "192.168.50.1" {
		t.Errorf("LAN address after move = %q, want the derived 192.168.50.1", got)
	}
}

func TestConsoleManagementIP(t *testing.T) {
	for addr, want := range map[string]string{
		"10.0.1.1":              "10.0.1.1",
		"10.0.1.1:8443":         "10.0.1.1",
		"::ffff:10.0.1.1":       "10.0.1.1",
		"[::ffff:10.0.1.1]:443": "10.0.1.1",
		"console.example.com":   "",
		"fd00::1":               "",
		"":                      "",
	} {
		if got := (Site{ConsoleAddr: addr}).ConsoleManagementIP(); got != want {
			t.Errorf("ConsoleManagementIP(%q) = %q, want %q", addr, got, want)
		}
	}
}

func TestNormalizeLANSubnetsRejectsHostBits(t *testing.T) {
	if _, err := normalizeLANSubnets([]string{"10.0.1.5/24"}); err == nil || !strings.Contains(err.Error(), "host bits") {
		t.Fatalf("normalizeLANSubnets host bits = %v, want a host-bits error", err)
	}
	if _, err := normalizeLANSubnets([]string{"10.0.0.0/8"}); err != nil {
		t.Fatalf("10.0.0.0/8 should parse at this layer: %v", err)
	}
}

func TestAddSiteRejectsLANOverlappingOverlay(t *testing.T) {
	inv := &Inventory{Topology: TopologyHubSpoke, OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("hub", "Hub", "10.0.0.1", "key", []string{"10.0.0.0/8"}, RoleHub); err == nil ||
		!strings.Contains(err.Error(), "overlaps the WireGuard overlay") {
		t.Fatalf("AddSite LAN/overlay overlap = %v, want rejection", err)
	}
}

func TestSetLANSubnetsRewritesExposure(t *testing.T) {
	inv := bundleTestInventory(t)
	if err := inv.SetExposure("site-b", &Exposure{
		Egress: []PeerExposure{{SiteID: "site-a", Subnets: []string{"10.0.1.0/24"}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := inv.SetExposure("site-a", &Exposure{
		Ingress: []PeerExposure{{SiteID: "site-b", Subnets: []string{"10.0.1.0/24"}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := inv.SetLANSubnets("site-a", []string{"10.0.9.0/24"}); err != nil {
		t.Fatal(err)
	}
	if got := inv.Find("site-b").Exposure.Egress[0].Subnets[0]; got != "10.0.9.0/24" {
		t.Fatalf("egress subnet = %q, want rewritten 10.0.9.0/24", got)
	}
	if got := inv.Find("site-a").Exposure.Ingress[0].Subnets[0]; got != "10.0.9.0/24" {
		t.Fatalf("ingress subnet = %q, want rewritten 10.0.9.0/24", got)
	}
	if len(inv.Warnings) == 0 {
		t.Fatal("LAN policy rewrite should leave a warning")
	}
}

func TestMultipleHubsAndLastHubDeletion(t *testing.T) {
	inv := bundleTestInventory(t)
	if _, err := inv.AddSite("hub2", "Hub 2", "10.0.0.4", "hub2-key", []string{"10.9.1.0/24"}, RoleHub); err != nil {
		t.Fatal(err)
	}
	if err := inv.Validate(); err != nil {
		t.Fatalf("two hubs should validate: %v", err)
	}
	if err := inv.DeleteSite("hub"); err != nil {
		t.Fatalf("deleting a non-last hub: %v", err)
	}
	if err := inv.DeleteSite("hub2"); err == nil {
		t.Fatal("deleting the last hub should be refused")
	}
}

func TestRedactedMergePreservesTargetWireGuard(t *testing.T) {
	dst := bundleTestInventory(t)
	before := dst.Find("site-a").WireGuard
	src := dst.Clone()
	src.Find("site-a").WireGuard = WireGuardConfig{
		PrivateKey: "source-private",
		PublicKey:  "source-public",
		OverlayIP:  before.OverlayIP,
	}
	if _, err := dst.MergeFrom(src, true, true); err != nil {
		t.Fatalf("MergeFrom: %v", err)
	}
	if got := dst.Find("site-a").WireGuard; got != before {
		t.Fatalf("WireGuard block = %+v, want target %+v", got, before)
	}
}

func TestCloneDeepCopiesFritzbox(t *testing.T) {
	inv := &Inventory{Topology: TopologyHubSpoke, OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddFritzbox("box", "Box", "192.168.178.1", []string{"192.168.178.0/24"}); err != nil {
		t.Fatal(err)
	}
	inv.Find("box").Fritzbox.DNS = []string{"1.1.1.1"}
	clone := inv.Clone()
	clone.Find("box").Fritzbox.DNS[0] = "9.9.9.9"
	if got := inv.Find("box").Fritzbox.DNS[0]; got != "1.1.1.1" {
		t.Fatalf("clone mutated the source Fritzbox DNS: %q", got)
	}
}

func TestValidateSecretsRejectsMismatchedKeypair(t *testing.T) {
	inv := &Inventory{Topology: TopologyHubSpoke, OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("hub", "Hub", "10.0.0.1", "key", []string{"10.9.0.0/24"}, RoleHub); err != nil {
		t.Fatal(err)
	}
	inv.Sites[0].WireGuard.PublicKey = "not-the-public-key"
	if err := inv.ValidateSecrets(); err == nil || !strings.Contains(err.Error(), "mismatched") {
		t.Fatalf("ValidateSecrets = %v, want a mismatched-keypair error", err)
	}
}

func TestMergeIntoEmptyAdoptsSourceOverlay(t *testing.T) {
	src := &Inventory{Topology: TopologyHubSpoke, OverlayCIDR: "10.8.1.0/24"}
	if _, err := src.AddSite("hub", "Hub", "10.0.0.1", "key", []string{"10.9.0.0/24"}, RoleHub); err != nil {
		t.Fatal(err)
	}
	dst := &Inventory{Topology: TopologyHubSpoke, OverlayCIDR: DefaultOverlayCIDR}
	if _, err := dst.MergeFrom(src, false, false); err != nil {
		t.Fatalf("MergeFrom: %v", err)
	}
	if dst.OverlayCIDR != "10.8.1.0/24" {
		t.Fatalf("overlay = %q, want the source overlay", dst.OverlayCIDR)
	}
}
