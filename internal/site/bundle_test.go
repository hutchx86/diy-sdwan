package site

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	ts, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("parsing %q: %v", s, err)
	}
	return ts
}

func bundleTestInventory(t *testing.T) *Inventory {
	t.Helper()
	inv := &Inventory{Topology: TopologyHubSpoke, OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("hub", "Hub", "10.0.0.1", "hub-key", []string{"10.9.0.0/24"}, RoleHub); err != nil {
		t.Fatalf("AddSite hub: %v", err)
	}
	if _, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", []string{"10.0.1.0/24"}, RoleSpoke); err != nil {
		t.Fatalf("AddSite site-a: %v", err)
	}
	if _, err := inv.AddSite("site-b", "Site B", "10.0.0.3", "key-b", []string{"10.0.2.0/24"}, RoleSpoke); err != nil {
		t.Fatalf("AddSite site-b: %v", err)
	}
	return inv
}

func TestBundle_RoundTrip(t *testing.T) {
	inv := bundleTestInventory(t)
	data, err := NewBundle(inv, false).Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got, err := ParseBundle(data)
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	if got.Format != BundleFormat || got.FormatVersion != BundleVersion {
		t.Errorf("format = %q v%d, want %q v%d", got.Format, got.FormatVersion, BundleFormat, BundleVersion)
	}
	if got.Redacted {
		t.Error("an unredacted bundle parsed back as redacted")
	}
	if got.Inventory.Topology != inv.Topology || len(got.Inventory.Sites) != len(inv.Sites) {
		t.Fatalf("round-tripped inventory = %+v, want a match for %+v", got.Inventory, inv)
	}
	a := got.Inventory.Find("site-a")
	if a == nil {
		t.Fatal("site-a missing after round-trip")
	}
	want := inv.Find("site-a")
	if a.APIKey != want.APIKey || a.WireGuard.PrivateKey != want.WireGuard.PrivateKey {
		t.Error("secrets did not survive a full (unredacted) round-trip")
	}
	if a.WireGuard.OverlayIP != want.WireGuard.OverlayIP || len(a.LANSubnets) != 1 {
		t.Errorf("site-a = %+v, want it to match the original", a)
	}
}

func TestBundle_RedactStripsSecretsButKeepsIdentity(t *testing.T) {
	inv := bundleTestInventory(t)
	inv.Find("site-a").ConsoleCertFingerprint = "AA:BB"

	b := NewBundle(inv, true)
	if !b.Redacted {
		t.Error("NewBundle(inv, true).Redacted = false, want true")
	}
	for _, id := range []string{"hub", "site-a", "site-b"} {
		s := b.Inventory.Find(id)
		if s.APIKey != "" {
			t.Errorf("%s: redacted bundle still carries an API key", id)
		}
		if s.WireGuard.PrivateKey != "" {
			t.Errorf("%s: redacted bundle still carries a WireGuard private key", id)
		}
		if s.ConsoleCertFingerprint != "" {
			t.Errorf("%s: redacted bundle still carries a certificate pin", id)
		}
		if s.WireGuard.PublicKey == "" || s.WireGuard.OverlayIP == "" {
			t.Errorf("%s: redaction dropped its public identity (%+v)", id, s.WireGuard)
		}
	}

	// Redacting the bundle must not have touched the original inventory.
	if inv.Find("site-a").APIKey == "" || inv.Find("site-a").ConsoleCertFingerprint == "" {
		t.Error("NewBundle(..., true) mutated the caller's inventory")
	}
}

func TestBundle_RedactedRoundTrip(t *testing.T) {
	inv := bundleTestInventory(t)
	data, err := NewBundle(inv, true).Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got, err := ParseBundle(data)
	if err != nil {
		t.Fatalf("ParseBundle(reducted): %v", err)
	}
	if !got.Redacted {
		t.Error("redacted flag lost in round-trip")
	}
	if err := got.Inventory.ValidateSecrets(); err == nil {
		t.Error("a redacted bundle must fail ValidateSecrets (it has no credentials)")
	}
}

func TestParseBundle_RejectsForeignFormat(t *testing.T) {
	_, err := ParseBundle([]byte(`{"format":"something-else","formatVersion":1,"inventory":{}}`))
	if err == nil {
		t.Fatal("expected an error for a foreign format header, got nil")
	}
}

func TestParseBundle_RejectsFutureVersion(t *testing.T) {
	_, err := ParseBundle([]byte(`{"format":"sdwand-inventory","formatVersion":99,"inventory":{"topology":"hub-and-spoke"}}`))
	if err == nil {
		t.Fatal("expected an error for an unsupported format version, got nil")
	}
}

func TestParseBundle_AcceptsBareInventory(t *testing.T) {
	inv := bundleTestInventory(t)
	path := filepath.Join(t.TempDir(), "sites.json")
	if err := inv.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	got, err := ParseBundle(data)
	if err != nil {
		t.Fatalf("ParseBundle(bare sites.json): %v", err)
	}
	if got.Format != BundleFormat {
		t.Errorf("bare inventory not wrapped in a bundle envelope (format %q)", got.Format)
	}
	if len(got.Inventory.Sites) != 3 || got.Inventory.Find("site-a").APIKey != "key-a" {
		t.Errorf("bare inventory round-trip lost data: %+v", got.Inventory)
	}
}

func TestParseBundle_RejectsGarbage(t *testing.T) {
	for _, in := range []string{"", "{}", "not json", `{"topology":""}`} {
		if _, err := ParseBundle([]byte(in)); err == nil {
			t.Errorf("ParseBundle(%q) succeeded, want an error", in)
		}
	}
}

func TestParseBundle_RejectsInvalidInventory(t *testing.T) {
	// A syntactically fine bundle wrapping an impossible inventory (two
	// hubs) must be rejected on the way in.
	raw := []byte(`{"format":"sdwand-inventory","formatVersion":1,"inventory":{"topology":"hub-and-spoke","overlayCIDR":"10.100.0.0/24","sites":[{"id":"h1","role":"hub"},{"id":"h2","role":"hub"}]}}`)
	if _, err := ParseBundle(raw); err == nil {
		t.Fatal("expected ParseBundle to reject an inventory with two hubs, got nil")
	}
}

func TestValidate_AcceptsValidInventory(t *testing.T) {
	if err := bundleTestInventory(t).Validate(); err != nil {
		t.Fatalf("Validate on a valid inventory: %v", err)
	}
	if err := (&Inventory{Topology: TopologyHubSpoke, OverlayCIDR: DefaultOverlayCIDR}).Validate(); err != nil {
		t.Fatalf("Validate on an empty inventory: %v", err)
	}
}

func TestValidate_AcceptsMeshTopology(t *testing.T) {
	// Mesh has no hub requirement in the structural checks (it isn't
	// implemented, but a mesh inventory still has to be loadable).
	inv := &Inventory{Topology: TopologyMesh, OverlayCIDR: DefaultOverlayCIDR, Sites: []Site{
		{ID: "a", Role: RoleSpoke, WireGuard: WireGuardConfig{OverlayIP: "10.100.0.2/32"}},
		{ID: "b", Role: RoleSpoke, WireGuard: WireGuardConfig{OverlayIP: "10.100.0.3/32"}},
	}}
	if err := inv.Validate(); err != nil {
		t.Fatalf("Validate on a mesh inventory: %v", err)
	}
}

func TestValidate_CatchesProblems(t *testing.T) {
	base := func() *Inventory {
		return &Inventory{
			Topology:    TopologyHubSpoke,
			OverlayCIDR: DefaultOverlayCIDR,
			Sites: []Site{
				{ID: "hub", Role: RoleHub, APIKey: "k", WireGuard: WireGuardConfig{OverlayIP: "10.100.0.1/32", PrivateKey: "p", PublicKey: "u"}},
				{ID: "a", Role: RoleSpoke, APIKey: "k", LANSubnets: []string{"10.0.1.0/24"}, WireGuard: WireGuardConfig{OverlayIP: "10.100.0.2/32", PrivateKey: "p", PublicKey: "u"}},
				{ID: "b", Role: RoleSpoke, APIKey: "k", LANSubnets: []string{"10.0.2.0/24"}, WireGuard: WireGuardConfig{OverlayIP: "10.100.0.3/32", PrivateKey: "p", PublicKey: "u"}},
			},
		}
	}

	cases := []struct {
		name   string
		mutate func(*Inventory)
		want   string
	}{
		{"unknown topology", func(i *Inventory) { i.Topology = "star" }, "unknown topology"},
		{"empty topology", func(i *Inventory) { i.Topology = "" }, "topology is empty"},
		{"bad overlay CIDR", func(i *Inventory) { i.OverlayCIDR = "nope" }, "overlay CIDR"},
		{"duplicate site id", func(i *Inventory) { i.Sites[2].ID = "a" }, "duplicate site id"},
		{"empty site id", func(i *Inventory) { i.Sites[2].ID = "" }, "empty id"},
		{"unsafe site id", func(i *Inventory) { i.Sites[2].ID = "../b" }, "must match"},
		{"invalid role", func(i *Inventory) { i.Sites[2].Role = "router" }, "invalid role"},
		{"no hub", func(i *Inventory) { i.Sites[0].Role = RoleSpoke }, "hubs"},
		{"overlapping subnets", func(i *Inventory) { i.Sites[2].LANSubnets = []string{"10.0.1.128/25"} }, "overlapping LAN subnets"},
		{"bad LAN subnet", func(i *Inventory) { i.Sites[1].LANSubnets = []string{"garbage"} }, "LAN subnet"},
		{"IPv6 LAN subnet", func(i *Inventory) { i.Sites[1].LANSubnets = []string{"2001:db8::/64"} }, "IPv6"},
		{"overlay IP outside CIDR", func(i *Inventory) { i.Sites[2].WireGuard.OverlayIP = "192.168.0.9/32" }, "outside the overlay CIDR"},
		{"duplicate overlay IP", func(i *Inventory) { i.Sites[2].WireGuard.OverlayIP = "10.100.0.2/32" }, "duplicate overlay IP"},
		{"missing overlay IP", func(i *Inventory) { i.Sites[2].WireGuard.OverlayIP = "" }, "no overlay IP"},
		{"IPv6 overlay IP", func(i *Inventory) { i.Sites[2].WireGuard.OverlayIP = "2001:db8::1/128" }, "IPv6"},
		{"exposure to unknown site", func(i *Inventory) {
			i.Sites[1].Exposure = &Exposure{Egress: []PeerExposure{{SiteID: "ghost"}}}
		}, "unknown site"},
		{"exposure to the hub", func(i *Inventory) {
			i.Sites[1].Exposure = &Exposure{Ingress: []PeerExposure{{SiteID: "hub"}}}
		}, "hub"},
		{"exposure to itself", func(i *Inventory) {
			i.Sites[1].Exposure = &Exposure{Egress: []PeerExposure{{SiteID: "a"}}}
		}, "itself"},
		{"exposure with a bad subnet", func(i *Inventory) {
			i.Sites[1].Exposure = &Exposure{Ingress: []PeerExposure{{SiteID: "b", Subnets: []string{"garbage"}}}}
		}, "exposure"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := base()
			tc.mutate(inv)
			err := inv.Validate()
			if err == nil {
				t.Fatal("Validate succeeded, want an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestValidateSecrets(t *testing.T) {
	if err := bundleTestInventory(t).ValidateSecrets(); err != nil {
		t.Fatalf("ValidateSecrets on a full inventory: %v", err)
	}
	inv := bundleTestInventory(t)
	inv.Find("site-a").APIKey = ""
	inv.Find("site-b").WireGuard.PrivateKey = ""
	inv.Find("site-b").WireGuard.PublicKey = ""
	err := inv.ValidateSecrets()
	if err == nil {
		t.Fatal("expected ValidateSecrets to fail, got nil")
	}
	for _, want := range []string{"site-a", "site-b", "API key", "private key", "public key"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to mention %q", err, want)
		}
	}
}

func TestClone_IsDeep(t *testing.T) {
	inv := bundleTestInventory(t)
	if err := inv.SetExposure("site-a", &Exposure{
		Egress: []PeerExposure{{SiteID: "site-b", Subnets: []string{"10.0.2.0/24"}}},
	}); err != nil {
		t.Fatalf("SetExposure: %v", err)
	}

	clone := inv.Clone()
	clone.Find("site-a").APIKey = "changed"
	clone.Find("site-a").LANSubnets[0] = "10.9.9.0/24"
	clone.Find("site-a").Exposure.Egress[0].Subnets[0] = "10.8.8.0/24"
	clone.Find("site-b").WireGuard.OverlayIP = "10.100.0.99/32"

	if got := inv.Find("site-a").APIKey; got != "key-a" {
		t.Errorf("original API key changed to %q through a clone", got)
	}
	if got := inv.Find("site-a").LANSubnets[0]; got != "10.0.1.0/24" {
		t.Errorf("original LAN subnet changed to %q through a clone", got)
	}
	if got := inv.Find("site-a").Exposure.Egress[0].Subnets[0]; got != "10.0.2.0/24" {
		t.Errorf("original exposure changed to %q through a clone", got)
	}
	if got := inv.Find("site-b").WireGuard.OverlayIP; got == "10.100.0.99/32" {
		t.Error("original overlay IP changed through a clone")
	}
}

func TestMergeFrom_AddsNewSitesAndSkipsExisting(t *testing.T) {
	dst := &Inventory{Topology: TopologyHubSpoke, OverlayCIDR: DefaultOverlayCIDR}
	if _, err := dst.AddSite("hub", "Hub", "10.0.0.1", "hub-key", []string{"10.9.0.0/24"}, RoleHub); err != nil {
		t.Fatalf("AddSite hub: %v", err)
	}

	src := bundleTestInventory(t)
	res, err := dst.MergeFrom(src, false, false)
	if err != nil {
		t.Fatalf("MergeFrom: %v", err)
	}
	if len(res.Added) != 2 || res.Added[0] != "site-a" || res.Added[1] != "site-b" {
		t.Errorf("Added = %v, want [site-a site-b]", res.Added)
	}
	if len(res.Skipped) != 1 || res.Skipped[0] != "hub" {
		t.Errorf("Skipped = %v, want [hub] (already present)", res.Skipped)
	}
	if len(dst.Sites) != 3 {
		t.Errorf("dst has %d sites, want 3 after merge", len(dst.Sites))
	}
	if dst.Find("site-a").APIKey != "key-a" {
		t.Error("a merged-in new site lost its API key")
	}
}

func TestMergeFrom_OverwriteReplacesExisting(t *testing.T) {
	dst := bundleTestInventory(t)
	src := bundleTestInventory(t)
	src.Find("site-a").Name = "Renamed"
	src.Find("site-a").APIKey = "new-key"

	if _, err := dst.MergeFrom(src, false, false); err != nil {
		t.Fatalf("MergeFrom (no overwrite): %v", err)
	}
	if got := dst.Find("site-a").Name; got != "Site A" {
		t.Errorf("without overwrite, site-a = %q, want it left alone", got)
	}

	if _, err := dst.MergeFrom(src, false, true); err != nil {
		t.Fatalf("MergeFrom (overwrite): %v", err)
	}
	if got := dst.Find("site-a").Name; got != "Renamed" {
		t.Errorf("with overwrite, site-a = %q, want Renamed", got)
	}
	if got := dst.Find("site-a").APIKey; got != "new-key" {
		t.Errorf("with overwrite, site-a API key = %q, want new-key", got)
	}
}

func TestMergeFrom_RedactedCanUpdateButNotAdd(t *testing.T) {
	dst := bundleTestInventory(t)
	dst.Find("site-a").ConsoleCertFingerprint = "AA:BB"
	originalKey := dst.Find("site-a").APIKey

	src := bundleTestInventory(t)
	src.Find("site-a").Name = "Renamed"
	src.Find("site-a").APIKey = ""
	redacted := src.Clone()
	redacted.Redact()

	if _, err := dst.MergeFrom(redacted, true, true); err != nil {
		t.Fatalf("MergeFrom(redacted, existing sites): %v", err)
	}
	if got := dst.Find("site-a").Name; got != "Renamed" {
		t.Errorf("redacted merge did not apply the non-secret change (name = %q)", got)
	}
	if got := dst.Find("site-a").APIKey; got != originalKey {
		t.Errorf("redacted merge clobbered the existing API key (%q, want %q)", got, originalKey)
	}
	if got := dst.Find("site-a").ConsoleCertFingerprint; got != "AA:BB" {
		t.Errorf("redacted merge dropped the existing cert pin (%q)", got)
	}

	// A site the target doesn't have can't be supplied by a redacted source.
	fresh := &Inventory{Topology: TopologyHubSpoke, OverlayCIDR: DefaultOverlayCIDR}
	if _, err := fresh.AddSite("hub", "Hub", "10.0.0.1", "hub-key", []string{"10.9.0.0/24"}, RoleHub); err != nil {
		t.Fatalf("AddSite hub: %v", err)
	}
	if _, err := fresh.MergeFrom(redacted, true, true); err == nil {
		t.Fatal("expected a redacted merge to refuse adding a new site, got nil")
	}
}

// A redacted merge keeps the stored API key, so a bundle that moves a console
// would send that key to whatever host the bundle names.
func TestMergeFrom_RedactedCannotMoveConsole(t *testing.T) {
	dst := bundleTestInventory(t)
	before := dst.Clone()

	src := bundleTestInventory(t)
	src.Find("site-a").ConsoleAddr = "192.0.2.66"
	redacted := src.Clone()
	redacted.Redact()

	_, err := dst.MergeFrom(redacted, true, true)
	if err == nil || !strings.Contains(err.Error(), "console address") {
		t.Fatalf("err = %v, want a refusal to change the console address", err)
	}
	if got, want := dst.Find("site-a").ConsoleAddr, before.Find("site-a").ConsoleAddr; got != want {
		t.Errorf("console address = %q, want %q", got, want)
	}

	// Without -overwrite the site is skipped, so there is nothing to refuse.
	if _, err := dst.MergeFrom(redacted, true, false); err != nil {
		t.Errorf("merge without overwrite: %v", err)
	}
}

func TestMergeFrom_InvalidResultLeavesTargetUntouched(t *testing.T) {
	dst := bundleTestInventory(t)
	before := dst.Clone()

	// src also has a hub called "hub", but we rename it to a *new* id, which
	// would leave the merged inventory with two hubs.
	src := bundleTestInventory(t)
	src.Find("hub").ID = "hub2"

	if _, err := dst.MergeFrom(src, false, true); err == nil {
		t.Fatal("expected a merge that yields two hubs to fail, got nil")
	}
	if len(dst.Sites) != len(before.Sites) || dst.Find("hub2") != nil {
		t.Errorf("failed merge mutated the target: %+v", dst.Sites)
	}
}

func TestBackupPath(t *testing.T) {
	got := BackupPath("/etc/sdwand/sites.json", "backup", mustTime(t, "2026-09-14T12:00:00Z"))
	want := "/etc/sdwand/sites-backup-20260914T120000Z.json"
	if got != want {
		t.Errorf("BackupPath = %q, want %q", got, want)
	}
	noExt := BackupPath("/etc/sdwand/inventory", "pre-restore", mustTime(t, "2026-09-14T12:00:00Z"))
	wantNoExt := "/etc/sdwand/inventory-pre-restore-20260914T120000Z"
	if noExt != wantNoExt {
		t.Errorf("BackupPath (no extension) = %q, want %q", noExt, wantNoExt)
	}
}

func TestRestore_ReplacesAndKeepsSafetyCopy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sites.json")
	original := bundleTestInventory(t)
	if err := original.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	replacement := &Inventory{Topology: TopologyHubSpoke, OverlayCIDR: DefaultOverlayCIDR}
	if _, err := replacement.AddSite("hub", "Hub", "10.0.0.1", "hub-key", []string{"10.9.0.0/24"}, RoleHub); err != nil {
		t.Fatalf("AddSite: %v", err)
	}

	safety, err := Restore(path, replacement, true)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if safety == "" {
		t.Fatal("Restore reported no safety copy despite an existing inventory")
	}
	old, err := Load(safety)
	if err != nil {
		t.Fatalf("Load safety copy: %v", err)
	}
	if len(old.Sites) != 3 {
		t.Errorf("safety copy has %d sites, want the original 3", len(old.Sites))
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got.Sites) != 1 || got.Find("site-a") != nil {
		t.Errorf("restored inventory = %+v, want only the replacement hub", got.Sites)
	}
}

func TestRestore_NoSafetyCopyWhenTargetMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sites.json")
	inv := &Inventory{Topology: TopologyHubSpoke, OverlayCIDR: DefaultOverlayCIDR}
	if _, err := inv.AddSite("hub", "Hub", "10.0.0.1", "hub-key", []string{"10.9.0.0/24"}, RoleHub); err != nil {
		t.Fatalf("AddSite: %v", err)
	}
	safety, err := Restore(path, inv, true)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if safety != "" {
		t.Errorf("expected no safety copy for a nonexistent target, got %q", safety)
	}
}

func TestRestore_RejectsInvalidInventory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sites.json")
	if err := bundleTestInventory(t).Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	bad := &Inventory{Topology: TopologyHubSpoke, Sites: []Site{
		{ID: "h1", Role: RoleHub}, {ID: "h2", Role: RoleHub},
	}}
	if _, err := Restore(path, bad, true); err == nil {
		t.Fatal("expected Restore to reject an invalid inventory, got nil")
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got.Sites) != 3 {
		t.Errorf("a rejected Restore changed the file: %d sites, want the original 3", len(got.Sites))
	}
}

// TestBundleJSONKeysAreStable pins the envelope's wire shape: a field
// rename would silently break files written by an older build.
func TestBundleJSONKeysAreStable(t *testing.T) {
	data, err := json.Marshal(Bundle{})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	for _, key := range []string{`"format"`, `"formatVersion"`, `"exportedAt"`, `"redacted"`, `"inventory"`} {
		if !strings.Contains(string(data), key) {
			t.Errorf("bundle JSON %s is missing key %s", data, key)
		}
	}
}

func TestBundle_FritzboxRoundTripAndValidate(t *testing.T) {
	inv := bundleTestInventory(t)
	if _, err := inv.AddFritzbox("box1", "Box 1", "192.168.178.1", []string{"192.168.178.0/24"}); err != nil {
		t.Fatalf("AddFritzbox: %v", err)
	}
	// A FRITZ!Box has no overlay IP and no API key; Validate/ValidateSecrets
	// must accept that rather than rejecting it as incomplete.
	if err := inv.Validate(); err != nil {
		t.Fatalf("Validate with a FRITZ!Box: %v", err)
	}
	if err := inv.ValidateSecrets(); err != nil {
		t.Fatalf("ValidateSecrets with a FRITZ!Box: %v", err)
	}

	data, err := NewBundle(inv, false).Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got, err := ParseBundle(data)
	if err != nil {
		t.Fatalf("ParseBundle with a FRITZ!Box: %v", err)
	}
	box := got.Inventory.Find("box1")
	if box == nil || !box.IsFritzbox() {
		t.Fatalf("FRITZ!Box did not survive the round-trip: %+v", box)
	}
	if box.Kind != KindFritzbox || box.Fritzbox.LANAddress != "192.168.178.1" {
		t.Errorf("round-tripped FRITZ!Box = %+v, want kind/address preserved", box)
	}
	if box.WireGuard.PrivateKey == "" {
		t.Error("FRITZ!Box private key did not survive the unredacted round-trip")
	}
}
