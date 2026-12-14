package firewallsync

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/hutchx86/diy-sdwan/internal/protocol/unifi"
	"github.com/hutchx86/diy-sdwan/internal/site"
)

// fakeClient is an in-memory stand-in for a console, keyed by policy id.
type fakeClient struct {
	networks []unifi.NetworkOverview
	zones    []unifi.FirewallZone
	policies map[string]unifi.FirewallPolicy
	nextID   int
}

func newFakeClient(networks []unifi.NetworkOverview, zones []unifi.FirewallZone) *fakeClient {
	return &fakeClient{networks: networks, zones: zones, policies: make(map[string]unifi.FirewallPolicy)}
}

func (f *fakeClient) ListNetworks(_ context.Context, _ string) ([]unifi.NetworkOverview, error) {
	return f.networks, nil
}

func (f *fakeClient) ListFirewallZones(_ context.Context, _ string) ([]unifi.FirewallZone, error) {
	return f.zones, nil
}

func (f *fakeClient) ListFirewallPolicies(_ context.Context, _ string) ([]unifi.FirewallPolicy, error) {
	var out []unifi.FirewallPolicy
	for _, p := range f.policies {
		out = append(out, p)
	}
	return out, nil
}

func (f *fakeClient) CreateFirewallPolicy(_ context.Context, _ string, p unifi.FirewallPolicy) (unifi.FirewallPolicy, error) {
	f.nextID++
	p.ID = "policy-" + strconv.Itoa(f.nextID)
	f.policies[p.ID] = p
	return p, nil
}

func (f *fakeClient) UpdateFirewallPolicy(_ context.Context, _ string, p unifi.FirewallPolicy) (unifi.FirewallPolicy, error) {
	f.policies[p.ID] = p
	return p, nil
}

func (f *fakeClient) DeleteFirewallPolicy(_ context.Context, _ string, id string) error {
	delete(f.policies, id)
	return nil
}

// oneZoneConsole mirrors the real zone/network shape confirmed live
// 2026-09-09: an "Internal" zone holding the site's LAN, an "External"
// zone (where a manually-imported WireGuard client tunnel's traffic
// actually lands), and a separate, genuinely unrelated system "VPN" zone
// that this package must never target just because of its name, see
// firewallsync's package doc comment.
func oneZoneConsole() ([]unifi.NetworkOverview, []unifi.FirewallZone) {
	networks := []unifi.NetworkOverview{
		{ID: "net-lan", Name: "Default", Default: true, Enabled: true, ZoneID: "zone-internal"},
	}
	zones := []unifi.FirewallZone{
		{ID: "zone-internal", Name: "Internal", NetworkIDs: []string{"net-lan"}},
		{ID: "zone-external", Name: "External"},
		{ID: "zone-vpn", Name: "VPN"}, // unrelated, must never be targeted
	}
	return networks, zones
}

const testOverlayCIDR = "10.100.0.0/24"

func spokeSite() site.Site {
	return site.Site{ID: "site-a", Role: site.RoleSpoke, UniFiSiteID: "default", LANSubnets: []string{"10.0.1.0/24"}}
}

// singleSiteInv is the inventory backing spokeSite() in every test that
// doesn't care about conflicts, just the one site, so
// Inventory.SubnetConflicts always finds nothing to object to.
func singleSiteInv() *site.Inventory {
	return &site.Inventory{OverlayCIDR: testOverlayCIDR, Sites: []site.Site{spokeSite()}}
}

func trafficFilterCIDRList(f *unifi.FirewallPolicyTrafficFilter) []string {
	if f == nil || f.IPAddressFilter == nil {
		return nil
	}
	var out []string
	for _, item := range f.IPAddressFilter.Items {
		out = append(out, item.Value)
	}
	return out
}

func TestDesired_OneLANZone_OnePolicy(t *testing.T) {
	networks, zones := oneZoneConsole()
	got, err := desired(networks, zones, []string{testOverlayCIDR}, []string{"10.0.1.0/24"})
	if err != nil {
		t.Fatalf("desired: %v", err)
	}
	// Only the tunnel->lan (return-traffic) direction, lan->tunnel is
	// already ALLOWed by UniFi's own default zone matrix, same as any
	// LAN device reaching the internet needs no extra rule. Creating it
	// here too would just be redundant clutter, confirmed live
	// 2026-09-09.
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 policy (tunnel->lan only), got %d: %+v", len(got), got)
	}
	p := got[0]
	if p.Source.ZoneID != "zone-external" || p.Destination.ZoneID != "zone-internal" {
		t.Fatalf("expected tunnel(External)->lan(Internal), got source=%s destination=%s", p.Source.ZoneID, p.Destination.ZoneID)
	}
	if got := trafficFilterCIDRList(p.Source.TrafficFilter); len(got) != 1 || got[0] != testOverlayCIDR {
		t.Errorf("tunnel->lan source filter = %v, want [%s]", got, testOverlayCIDR)
	}
	if got := trafficFilterCIDRList(p.Destination.TrafficFilter); len(got) != 1 || got[0] != "10.0.1.0/24" {
		t.Errorf("tunnel->lan destination filter = %v, want [10.0.1.0/24]", got)
	}
	if p.Action.Type != "ALLOW" {
		t.Errorf("action = %q, want ALLOW", p.Action.Type)
	}
	// Never a bare whole-zone match on either side, External also
	// carries real WAN traffic, so an unscoped policy touching it would
	// be a real exposure, not just imprecise.
	if p.Source.TrafficFilter == nil || p.Destination.TrafficFilter == nil {
		t.Errorf("policy %+v has an unscoped (whole-zone) side, never acceptable once External is involved", p)
	}
}

func TestDesired_IgnoresNonDefaultNetworksZones(t *testing.T) {
	// A real console also has its own Hotspot/guest and Dmz networks in
	// their own zones, confirmed live 2026-09-09 that matching on "any
	// enabled network" wrongly generated policies for those zones too,
	// even though a site's declared LANSubnets has nothing to do with
	// its guest or DMZ networks.
	networks, zones := oneZoneConsole()
	networks = append(networks,
		unifi.NetworkOverview{ID: "net-hotspot", Name: "Guest", Default: false, Enabled: true, ZoneID: "zone-hotspot"},
		unifi.NetworkOverview{ID: "net-dmz", Name: "DMZ", Default: false, Enabled: true, ZoneID: "zone-dmz"},
	)
	zones = append(zones,
		unifi.FirewallZone{ID: "zone-hotspot", Name: "Hotspot"},
		unifi.FirewallZone{ID: "zone-dmz", Name: "Dmz"},
	)
	got, err := desired(networks, zones, []string{testOverlayCIDR}, []string{"10.0.1.0/24"})
	if err != nil {
		t.Fatalf("desired: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 policy (default LAN zone only), got %d: %+v", len(got), got)
	}
	for _, p := range got {
		if p.Source.ZoneID == "zone-hotspot" || p.Destination.ZoneID == "zone-hotspot" {
			t.Errorf("policy touches the unrelated Hotspot zone: %+v", p)
		}
		if p.Source.ZoneID == "zone-dmz" || p.Destination.ZoneID == "zone-dmz" {
			t.Errorf("policy touches the unrelated Dmz zone: %+v", p)
		}
	}
}

func TestDesired_NeverTargetsUnrelatedVPNZone(t *testing.T) {
	networks, zones := oneZoneConsole()
	got, err := desired(networks, zones, []string{testOverlayCIDR}, []string{"10.0.1.0/24"})
	if err != nil {
		t.Fatalf("desired: %v", err)
	}
	for _, p := range got {
		if p.Source.ZoneID == "zone-vpn" || p.Destination.ZoneID == "zone-vpn" {
			t.Errorf("policy touches the unrelated system VPN zone, which this WireGuard client tunnel's traffic never uses: %+v", p)
		}
	}
}

func TestDesired_NoExternalZone_Errors(t *testing.T) {
	networks, zones := oneZoneConsole()
	var noExternal []unifi.FirewallZone
	for _, z := range zones {
		if z.Name != "External" {
			noExternal = append(noExternal, z)
		}
	}
	if _, err := desired(networks, noExternal, []string{testOverlayCIDR}, []string{"10.0.1.0/24"}); err == nil {
		t.Fatal("expected an error when no External zone exists")
	}
}

func TestDesired_AmbiguousExternalZone_Errors(t *testing.T) {
	networks, zones := oneZoneConsole()
	zones = append(zones, unifi.FirewallZone{ID: "zone-external-2", Name: "My External Zone"})
	if _, err := desired(networks, zones, []string{testOverlayCIDR}, []string{"10.0.1.0/24"}); err == nil {
		t.Fatal("expected an error when multiple zones match the tunnel-zone name hint")
	}
}

func TestDesired_DisabledNetwork_Ignored(t *testing.T) {
	networks, zones := oneZoneConsole()
	networks[0].Enabled = false
	got, err := desired(networks, zones, []string{testOverlayCIDR}, []string{"10.0.1.0/24"})
	if err != nil {
		t.Fatalf("desired: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected no policies for a disabled network's zone, got %+v", got)
	}
}

func TestDesired_NoLANSubnets_NoPoliciesAtAll(t *testing.T) {
	networks, zones := oneZoneConsole()
	got, err := desired(networks, zones, []string{testOverlayCIDR}, nil)
	if err != nil {
		t.Fatalf("desired: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected no policies when the site has no declared LAN subnets (would otherwise fall back to an unscoped whole-zone match), got %+v", got)
	}
}

func TestReconcile_CreatesThenIsIdempotent(t *testing.T) {
	networks, zones := oneZoneConsole()
	fc := newFakeClient(networks, zones)
	cf := func(site.Site) Client { return fc }

	if err := Reconcile(context.Background(), cf, singleSiteInv(), spokeSite()); err != nil {
		t.Fatalf("first Reconcile: %v", err)
	}
	if len(fc.policies) != 1 {
		t.Fatalf("expected 1 policy created, got %d", len(fc.policies))
	}

	if err := Reconcile(context.Background(), cf, singleSiteInv(), spokeSite()); err != nil {
		t.Fatalf("second Reconcile: %v", err)
	}
	if len(fc.policies) != 1 {
		t.Fatalf("expected still 1 policy after idempotent re-run, got %d", len(fc.policies))
	}
}

func TestReconcile_UpdatesDriftedPolicy(t *testing.T) {
	networks, zones := oneZoneConsole()
	fc := newFakeClient(networks, zones)
	cf := func(site.Site) Client { return fc }

	if err := Reconcile(context.Background(), cf, singleSiteInv(), spokeSite()); err != nil {
		t.Fatalf("initial Reconcile: %v", err)
	}

	for id, p := range fc.policies {
		p.Enabled = false // a human (or a bug) disabled it out-of-band
		fc.policies[id] = p
	}

	if err := Reconcile(context.Background(), cf, singleSiteInv(), spokeSite()); err != nil {
		t.Fatalf("Reconcile after drift: %v", err)
	}
	for _, p := range fc.policies {
		if !p.Enabled {
			t.Errorf("expected drifted policy to be re-enabled, got %+v", p)
		}
	}
}

func TestReconcile_UpdatesWhenLANSubnetsChange(t *testing.T) {
	networks, zones := oneZoneConsole()
	fc := newFakeClient(networks, zones)
	cf := func(site.Site) Client { return fc }

	if err := Reconcile(context.Background(), cf, singleSiteInv(), spokeSite()); err != nil {
		t.Fatalf("initial Reconcile: %v", err)
	}

	target := spokeSite()
	target.LANSubnets = []string{"10.0.1.0/24", "10.0.5.0/24"} // subnet added
	inv := &site.Inventory{OverlayCIDR: testOverlayCIDR, Sites: []site.Site{target}}
	if err := Reconcile(context.Background(), cf, inv, target); err != nil {
		t.Fatalf("Reconcile after LANSubnets changed: %v", err)
	}

	found := false
	for _, p := range fc.policies {
		if p.Destination.ZoneID == "zone-internal" {
			cidrs := trafficFilterCIDRList(p.Destination.TrafficFilter)
			if len(cidrs) != 2 {
				t.Errorf("tunnel->lan destination filter = %v, want both subnets after the update", cidrs)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("expected a tunnel->lan policy to exist")
	}
	if len(fc.policies) != 1 {
		t.Fatalf("expected still exactly 1 policy (updated in place, not duplicated), got %d", len(fc.policies))
	}
}

func TestReconcile_RemovesStalePolicyWhenZoneNoLongerLocal(t *testing.T) {
	networks, zones := oneZoneConsole()
	fc := newFakeClient(networks, zones)
	cf := func(site.Site) Client { return fc }

	if err := Reconcile(context.Background(), cf, singleSiteInv(), spokeSite()); err != nil {
		t.Fatalf("initial Reconcile: %v", err)
	}

	fc.networks[0].Enabled = false // LAN network removed/disabled
	if err := Reconcile(context.Background(), cf, singleSiteInv(), spokeSite()); err != nil {
		t.Fatalf("Reconcile after network removed: %v", err)
	}
	if len(fc.policies) != 0 {
		t.Fatalf("expected stale policies removed, got %+v", fc.policies)
	}
}

func TestReconcile_NeverTouchesUnmanagedPolicy(t *testing.T) {
	networks, zones := oneZoneConsole()
	fc := newFakeClient(networks, zones)
	fc.policies["human-1"] = unifi.FirewallPolicy{ID: "human-1", Name: "Block guests from IoT", Enabled: true}
	cf := func(site.Site) Client { return fc }

	if err := Reconcile(context.Background(), cf, singleSiteInv(), spokeSite()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if _, ok := fc.policies["human-1"]; !ok {
		t.Fatal("a human-created policy was deleted by reconciliation, it must never touch policies it doesn't manage")
	}
}

func TestReconcile_SubnetConflict_PausesAndErrors(t *testing.T) {
	networks, zones := oneZoneConsole()
	fc := newFakeClient(networks, zones)
	cf := func(site.Site) Client { return fc }

	target := spokeSite()
	target.LANSubnets = []string{"10.0.1.0/24"}
	other := site.Site{ID: "site-b", Role: site.RoleSpoke, LANSubnets: []string{"10.0.1.128/25"}} // overlaps
	inv := &site.Inventory{OverlayCIDR: testOverlayCIDR, Sites: []site.Site{target, other}}

	// A policy already exists from a prior, pre-conflict sync.
	fc.policies["p1"] = unifi.FirewallPolicy{ID: "p1", Name: managedNamePrefix + "tunnel-to-lan:zone-internal", Enabled: true}

	err := Reconcile(context.Background(), cf, inv, target)
	var conflictErr *site.ConflictError
	if !errors.As(err, &conflictErr) {
		t.Fatalf("expected a *site.ConflictError, got %T: %v", err, err)
	}
	if fc.policies["p1"].Enabled {
		t.Error("expected the existing managed policy to be paused (disabled), not left enabled")
	}
}

func TestReconcile_NoConflict_ProceedsNormally(t *testing.T) {
	networks, zones := oneZoneConsole()
	fc := newFakeClient(networks, zones)
	cf := func(site.Site) Client { return fc }

	target := spokeSite()
	target.LANSubnets = []string{"10.0.1.0/24"}
	other := site.Site{ID: "site-b", Role: site.RoleSpoke, LANSubnets: []string{"10.0.2.0/24"}} // no overlap
	inv := &site.Inventory{OverlayCIDR: testOverlayCIDR, Sites: []site.Site{target, other}}

	if err := Reconcile(context.Background(), cf, inv, target); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(fc.policies) != 1 {
		t.Fatalf("expected the normal 1 policy to be created, got %d", len(fc.policies))
	}
}

func TestPause_DisablesOnlyManagedPolicies(t *testing.T) {
	fc := newFakeClient(oneZoneConsole())
	cf := func(site.Site) Client { return fc }
	fc.policies["p1"] = unifi.FirewallPolicy{ID: "p1", Name: managedNamePrefix + "tunnel-to-lan:zone-internal", Enabled: true}
	fc.policies["human-1"] = unifi.FirewallPolicy{ID: "human-1", Name: "Block guests from IoT", Enabled: true}

	if err := Pause(context.Background(), cf, spokeSite()); err != nil {
		t.Fatalf("Pause: %v", err)
	}
	if fc.policies["p1"].Enabled {
		t.Error("expected the managed policy to be disabled")
	}
	if !fc.policies["human-1"].Enabled {
		t.Error("Pause must never touch a policy it doesn't manage")
	}
}

func TestCleanup_DeletesOnlyManagedPolicies(t *testing.T) {
	fc := newFakeClient(oneZoneConsole())
	cf := func(site.Site) Client { return fc }
	fc.policies["p1"] = unifi.FirewallPolicy{ID: "p1", Name: managedNamePrefix + "tunnel-to-lan:zone-internal", Enabled: true}
	fc.policies["human-1"] = unifi.FirewallPolicy{ID: "human-1", Name: "Block guests from IoT", Enabled: true}

	if err := Cleanup(context.Background(), cf, spokeSite()); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if _, ok := fc.policies["p1"]; ok {
		t.Error("expected the managed policy to be deleted, not just disabled")
	}
	if _, ok := fc.policies["human-1"]; !ok {
		t.Error("Cleanup must never touch a policy it doesn't manage")
	}
}

func TestCleanup_IsIdempotent(t *testing.T) {
	fc := newFakeClient(oneZoneConsole())
	cf := func(site.Site) Client { return fc }

	if err := Cleanup(context.Background(), cf, spokeSite()); err != nil {
		t.Fatalf("Cleanup on an already-clean console: %v", err)
	}
}

func TestReconcile_NoOpForHub(t *testing.T) {
	fc := newFakeClient(oneZoneConsole())
	cf := func(site.Site) Client { return fc }

	hub := site.Site{ID: "hub", Role: site.RoleHub}
	if err := Reconcile(context.Background(), cf, &site.Inventory{Sites: []site.Site{hub}}, hub); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(fc.policies) != 0 {
		t.Errorf("expected no policies touched for the hub, got %+v", fc.policies)
	}
}

func TestFirewallTunnelSources_IncludesFritzboxLANs(t *testing.T) {
	inv := &site.Inventory{
		OverlayCIDR: testOverlayCIDR,
		Sites: []site.Site{
			spokeSite(),
			{ID: "box1", Role: site.RoleSpoke, Kind: site.KindFritzbox, LANSubnets: []string{"192.168.178.0/24"}},
		},
	}
	got := firewallTunnelSources(inv)
	want := map[string]bool{testOverlayCIDR: true, "10.0.1.0/24": true, "192.168.178.0/24": true}
	if len(got) != len(want) {
		t.Fatalf("tunnel sources = %v, want overlay plus every site LAN", got)
	}
	for _, s := range got {
		if !want[s] {
			t.Errorf("unexpected tunnel source %q", s)
		}
	}
}

func TestReconcile_IncludesFritzboxLANInTunnelSourceFilter(t *testing.T) {
	networks, zones := oneZoneConsole()
	fc := newFakeClient(networks, zones)
	cf := func(site.Site) Client { return fc }

	target := spokeSite()
	box := site.Site{ID: "box1", Role: site.RoleSpoke, Kind: site.KindFritzbox, LANSubnets: []string{"192.168.178.0/24"}}
	inv := &site.Inventory{OverlayCIDR: testOverlayCIDR, Sites: []site.Site{target, box}}

	if err := Reconcile(context.Background(), cf, inv, target); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	found := false
	for _, p := range fc.policies {
		cidrs := trafficFilterCIDRList(p.Source.TrafficFilter)
		hasBox, hasOverlay := false, false
		for _, c := range cidrs {
			if c == "192.168.178.0/24" {
				hasBox = true
			}
			if c == testOverlayCIDR {
				hasOverlay = true
			}
		}
		if hasBox && hasOverlay {
			found = true
		}
	}
	if !found {
		t.Fatalf("tunnel->lan source filter must include the FRITZ!Box LAN (AVM sources from its LAN address) as well as the overlay; policies: %+v", fc.policies)
	}
}

func TestReconcile_NoOpForFritzbox(t *testing.T) {
	fc := newFakeClient(oneZoneConsole())
	cf := func(site.Site) Client { return fc }

	box := site.Site{ID: "box1", Role: site.RoleSpoke, Kind: site.KindFritzbox, LANSubnets: []string{"192.168.178.0/24"}}
	inv := &site.Inventory{OverlayCIDR: testOverlayCIDR, Sites: []site.Site{box}}
	if err := Reconcile(context.Background(), cf, inv, box); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(fc.policies) != 0 {
		t.Errorf("expected no policies touched for a FRITZ!Box (no console API), got %+v", fc.policies)
	}
}
