package routesync

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/hutchx86/diy-sdwan/internal/protocol/unifi"
	"github.com/hutchx86/diy-sdwan/internal/site"
)

// fakeClient is an in-memory stand-in for a console, keyed by route _id.
type fakeClient struct {
	routes       map[string]unifi.Routing
	nextID       int
	networkConfs []unifi.NetworkClientConf
}

// newFakeClient defaults networkConfs to one WireGuard client tunnel
// interface matching site-a's own overlay IP (10.100.0.2/32), every
// Reconcile-based test in this file uses site-a as target, and
// Reconcile now needs to resolve this before it can build any
// hub-and-spoke route at all (see resolveTunnelInterfaceID).
func newFakeClient() *fakeClient {
	return &fakeClient{
		routes: make(map[string]unifi.Routing),
		networkConfs: []unifi.NetworkClientConf{
			{ID: "iface-site-a", Purpose: "vpn-client", VPNType: "wireguard-client", IPSubnet: "10.100.0.2/32", Enabled: true},
		},
	}
}

func (f *fakeClient) ListNetworkConf(_ context.Context, _ string) ([]unifi.NetworkClientConf, error) {
	return f.networkConfs, nil
}

func (f *fakeClient) ListRouting(_ context.Context, _ string) ([]unifi.Routing, error) {
	var out []unifi.Routing
	for _, r := range f.routes {
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeClient) CreateRoute(_ context.Context, _ string, r unifi.Routing) (unifi.Routing, error) {
	f.nextID++
	r.ID = "route-" + strconv.Itoa(f.nextID)
	f.routes[r.ID] = r
	return r, nil
}

func (f *fakeClient) UpdateRoute(_ context.Context, _ string, r unifi.Routing) (unifi.Routing, error) {
	f.routes[r.ID] = r
	return r, nil
}

func (f *fakeClient) DeleteRoute(_ context.Context, _ string, id string) error {
	delete(f.routes, id)
	return nil
}

func hubSpokeInventory() *site.Inventory {
	return &site.Inventory{
		Topology: site.TopologyHubSpoke,
		Sites: []site.Site{
			{
				ID: "hub", Role: site.RoleHub,
				WireGuard: site.WireGuardConfig{OverlayIP: "10.100.0.1/32"},
			},
			{
				ID: "site-a", Role: site.RoleSpoke, UniFiSiteID: "default",
				LANSubnets: []string{"10.0.1.0/24"},
				WireGuard:  site.WireGuardConfig{OverlayIP: "10.100.0.2/32"},
			},
			{
				ID: "site-b", Role: site.RoleSpoke, UniFiSiteID: "default",
				LANSubnets: []string{"10.0.2.0/24"},
				WireGuard:  site.WireGuardConfig{OverlayIP: "10.100.0.3/32"},
			},
		},
	}
}

func TestDesired_HubAndSpoke_RoutesViaTunnelInterface(t *testing.T) {
	inv := hubSpokeInventory()
	target := *inv.Find("site-a")

	// Bound directly to the tunnel interface, not a nexthop IP, see
	// unifi.InterfaceRoute's doc comment for why a nexthop-route doesn't
	// reliably work for a WireGuard client tunnel.
	got, err := Desired(inv, target, "iface-site-a")
	if err != nil {
		t.Fatalf("Desired: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 route (site-b's LAN), got %d: %+v", len(got), got)
	}
	r := got[0]
	if r.StaticRouteNetwork != "10.0.2.0/24" {
		t.Errorf("network = %q, want 10.0.2.0/24", r.StaticRouteNetwork)
	}
	if r.StaticRouteType != "interface-route" {
		t.Errorf("static route type = %q, want interface-route", r.StaticRouteType)
	}
	if r.StaticRouteInterface != "iface-site-a" {
		t.Errorf("interface = %q, want iface-site-a", r.StaticRouteInterface)
	}
	if r.StaticRouteNexthop != "" {
		t.Errorf("nexthop = %q, want empty for an interface-route", r.StaticRouteNexthop)
	}
}

func TestDesired_HonorsEgress(t *testing.T) {
	inv := hubSpokeInventory()
	// site-a's egress no longer includes site-b's actual subnet (10.0.2.0/24).
	inv.Find("site-a").Exposure = &site.Exposure{
		Egress: []site.PeerExposure{{SiteID: "site-b", Subnets: []string{"10.0.9.0/24"}}},
	}
	got, err := Desired(inv, *inv.Find("site-a"), "iface-site-a")
	if err != nil {
		t.Fatalf("Desired: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected site-a's withheld egress to produce no routes, got %+v", got)
	}
}

func TestDesired_HonorsRemoteIngress(t *testing.T) {
	inv := hubSpokeInventory()
	// site-b will only let the hub reach it; site-a is left fully open.
	inv.Find("site-b").Exposure = &site.Exposure{
		Ingress: []site.PeerExposure{{SiteID: "hub"}},
	}
	got, err := Desired(inv, *inv.Find("site-a"), "iface-site-a")
	if err != nil {
		t.Fatalf("Desired: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected site-b's withheld ingress to block site-a's route, got %+v", got)
	}
}

func TestReachableSubnets_HonorsExposure(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("site-b").Exposure = &site.Exposure{
		Ingress: []site.PeerExposure{{SiteID: "hub"}},
	}
	got, err := ReachableSubnets(inv, *inv.Find("site-a"))
	if err != nil {
		t.Fatalf("ReachableSubnets: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("ReachableSubnets must agree with Desired about exposure, got %+v", got)
	}
}

func TestDesired_HubItselfHasNoDesiredRoutes(t *testing.T) {
	inv := hubSpokeInventory()
	got, err := Desired(inv, *inv.Hub(), "")
	if err != nil {
		t.Fatalf("Desired: %v", err)
	}
	if got != nil {
		t.Errorf("expected no routes for the hub (managed via wg0.conf, not this API), got %+v", got)
	}
}

func TestDesired_Mesh_RoutesDirectToPeer(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Topology = site.TopologyMesh
	target := *inv.Find("site-a")

	// Mesh ignores tunnelInterfaceID entirely, still nexthop-routed
	// straight to each remote peer's own overlay IP.
	got, err := Desired(inv, target, "")
	if err != nil {
		t.Fatalf("Desired: %v", err)
	}
	if len(got) != 1 || got[0].StaticRouteNexthop != "10.100.0.3" {
		t.Fatalf("expected one route straight to site-b's own overlay IP, got %+v", got)
	}
	if got[0].StaticRouteType != "nexthop-route" {
		t.Errorf("static route type = %q, want nexthop-route for mesh", got[0].StaticRouteType)
	}
}

func TestDesired_MissingOverlayIP_Errors(t *testing.T) {
	inv := hubSpokeInventory()
	hub := inv.Find("hub")
	hub.WireGuard.OverlayIP = "" // not allocated yet

	_, err := Desired(inv, *inv.Find("site-a"), "iface-site-a")
	if err == nil {
		t.Fatal("expected an error when the hub has no overlay IP yet, got nil")
	}
}

func TestResolveTunnelInterfaceID_ErrorsWhenNoMatch(t *testing.T) {
	inv := hubSpokeInventory()
	target := *inv.Find("site-a")
	fc := newFakeClient()
	fc.networkConfs = nil // no WireGuard client tunnel imported yet

	if _, err := resolveTunnelInterfaceID(context.Background(), fc, target); err == nil {
		t.Fatal("expected an error when no matching WireGuard client tunnel interface exists")
	}
}

func TestResolveTunnelInterfaceID_IgnoresOtherVPNClientTunnels(t *testing.T) {
	// A console can have more than one vpn-client tunnel (e.g. a separate
	// Pangolin WireGuard client, confirmed live 2026-09-09), matching
	// must key off IPSubnet, not just "any vpn-client wireguard-client".
	inv := hubSpokeInventory()
	target := *inv.Find("site-a")
	fc := newFakeClient()
	fc.networkConfs = []unifi.NetworkClientConf{
		{ID: "iface-other", Purpose: "vpn-client", VPNType: "wireguard-client", IPSubnet: "198.51.100.4/30", Enabled: false},
		{ID: "iface-site-a", Purpose: "vpn-client", VPNType: "wireguard-client", IPSubnet: "10.100.0.2/32", Enabled: true},
	}

	got, err := resolveTunnelInterfaceID(context.Background(), fc, target)
	if err != nil {
		t.Fatalf("resolveTunnelInterfaceID: %v", err)
	}
	if got != "iface-site-a" {
		t.Errorf("resolved interface = %q, want iface-site-a (matched by overlay IP, not the unrelated tunnel)", got)
	}
}

func TestDesired_MultipleSubnetsOnOneSite_UniquelyNamed(t *testing.T) {
	// Confirmed live 2026-09-09: naming a route by remote site ID alone
	// gave two subnets of the same site the identical name. Reconcile's
	// managed map is keyed by name, so the second subnet's route
	// silently collapsed onto the first's on the very next reconcile
	// pass, the rule for one subnet overwrote the other, leaving them
	// not concurrently routed.
	inv := hubSpokeInventory()
	inv.Find("site-b").LANSubnets = []string{"10.0.2.0/24", "10.0.20.0/24"}
	target := *inv.Find("site-a")

	got, err := Desired(inv, target, "iface-site-a")
	if err != nil {
		t.Fatalf("Desired: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 routes (one per subnet), got %d: %+v", len(got), got)
	}
	if got[0].Name == got[1].Name {
		t.Fatalf("both subnets got the same route name %q, they would collapse into one on the next Reconcile", got[0].Name)
	}
}

func TestReconcile_MultipleSubnetsOnOneSite_BothSurviveRepeatedReconcile(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("site-b").LANSubnets = []string{"10.0.2.0/24", "10.0.20.0/24"}
	target := *inv.Find("site-a")
	fc := newFakeClient()
	cf := func(site.Site) Client { return fc }

	if err := Reconcile(context.Background(), cf, inv, target); err != nil {
		t.Fatalf("first Reconcile: %v", err)
	}
	if len(fc.routes) != 2 {
		t.Fatalf("expected 2 routes created (one per subnet), got %d: %+v", len(fc.routes), fc.routes)
	}

	// A second, third pass must not collapse the two routes into one:
	// this is exactly what broke live: the bug only showed up on a
	// *subsequent* reconcile, not the first creation.
	for i := 0; i < 2; i++ {
		if err := Reconcile(context.Background(), cf, inv, target); err != nil {
			t.Fatalf("repeated Reconcile: %v", err)
		}
	}
	if len(fc.routes) != 2 {
		t.Fatalf("expected still 2 routes after repeated reconcile, got %d: %+v", len(fc.routes), fc.routes)
	}
	seen := map[string]bool{}
	for _, r := range fc.routes {
		seen[r.StaticRouteNetwork] = true
	}
	if !seen["10.0.2.0/24"] || !seen["10.0.20.0/24"] {
		t.Fatalf("expected routes for both subnets to still exist, got %+v", fc.routes)
	}
}

func TestReconcile_CreatesThenIsIdempotent(t *testing.T) {
	inv := hubSpokeInventory()
	target := *inv.Find("site-a")
	fc := newFakeClient()
	cf := func(site.Site) Client { return fc }

	if err := Reconcile(context.Background(), cf, inv, target); err != nil {
		t.Fatalf("first Reconcile: %v", err)
	}
	if len(fc.routes) != 1 {
		t.Fatalf("expected 1 route created, got %d", len(fc.routes))
	}

	// Re-running with no inventory change should not create a duplicate
	// or touch the existing route.
	if err := Reconcile(context.Background(), cf, inv, target); err != nil {
		t.Fatalf("second Reconcile: %v", err)
	}
	if len(fc.routes) != 1 {
		t.Fatalf("expected still 1 route after idempotent re-run, got %d", len(fc.routes))
	}
}

func TestReconcile_SelfHealsWhenConsoleDropsInterfaceBinding(t *testing.T) {
	// Confirmed live 2026-09-09: a real console can silently revert an
	// interface-route's own StaticRouteInterface back to empty on its
	// own reprovisioning (no code-side change at all), which sends
	// traffic out the WAN interface instead of the tunnel. Reconcile
	// must notice this drift and fix it on the very next sync, not just
	// on the route's initial creation.
	inv := hubSpokeInventory()
	target := *inv.Find("site-a")
	fc := newFakeClient()
	cf := func(site.Site) Client { return fc }

	if err := Reconcile(context.Background(), cf, inv, target); err != nil {
		t.Fatalf("initial Reconcile: %v", err)
	}

	for id, r := range fc.routes {
		r.StaticRouteInterface = "" // the console dropped its own binding
		fc.routes[id] = r
	}

	if err := Reconcile(context.Background(), cf, inv, target); err != nil {
		t.Fatalf("Reconcile after drift: %v", err)
	}
	for _, r := range fc.routes {
		if r.StaticRouteInterface != "iface-site-a" {
			t.Errorf("expected the interface binding to be restored, got %+v", r)
		}
	}
}

func TestReconcile_RemovesStaleRouteWhenSiteLeaves(t *testing.T) {
	inv := hubSpokeInventory()
	target := *inv.Find("site-a")
	fc := newFakeClient()
	cf := func(site.Site) Client { return fc }

	if err := Reconcile(context.Background(), cf, inv, target); err != nil {
		t.Fatalf("initial Reconcile: %v", err)
	}

	// site-b leaves the inventory.
	inv.Sites = []site.Site{*inv.Find("hub"), target}
	if err := Reconcile(context.Background(), cf, inv, target); err != nil {
		t.Fatalf("Reconcile after site-b left: %v", err)
	}
	if len(fc.routes) != 0 {
		t.Fatalf("expected the route to site-b's LAN to be removed, got %+v", fc.routes)
	}
}

func TestReachableSubnets_MatchesDesired(t *testing.T) {
	inv := hubSpokeInventory()
	target := *inv.Find("site-a")

	got, err := ReachableSubnets(inv, target)
	if err != nil {
		t.Fatalf("ReachableSubnets: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 reachable subnet (site-b's LAN), got %d: %+v", len(got), got)
	}
	if got[0].SiteID != "site-b" || got[0].CIDR != "10.0.2.0/24" {
		t.Errorf("got %+v, want site-b's 10.0.2.0/24", got[0])
	}
	if got[0].SiteName != "site-b" { // site-b has no Name set, should fall back to ID
		t.Errorf("SiteName = %q, want fallback to site ID %q", got[0].SiteName, "site-b")
	}

	// Must describe exactly what Desired would push, same computation,
	// different shape, so the UI can never show something as reachable
	// that isn't actually configured, or vice versa.
	desired, err := Desired(inv, target, "iface-site-a")
	if err != nil {
		t.Fatalf("Desired: %v", err)
	}
	if len(desired) != len(got) || desired[0].StaticRouteNetwork != got[0].CIDR {
		t.Errorf("ReachableSubnets and Desired disagree: %+v vs %+v", got, desired)
	}
}

func TestReachableSubnets_UsesFriendlyNameWhenSet(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("site-b").Name = "Branch B"
	target := *inv.Find("site-a")

	got, err := ReachableSubnets(inv, target)
	if err != nil {
		t.Fatalf("ReachableSubnets: %v", err)
	}
	if len(got) != 1 || got[0].SiteName != "Branch B" {
		t.Fatalf("expected the friendly site name, got %+v", got)
	}
}

func TestReachableSubnets_EmptyForHubItself(t *testing.T) {
	inv := hubSpokeInventory()
	got, err := ReachableSubnets(inv, *inv.Hub())
	if err != nil {
		t.Fatalf("ReachableSubnets: %v", err)
	}
	if got != nil {
		t.Errorf("expected no reachable subnets computed for the hub itself, got %+v", got)
	}
}

func TestDesired_DisabledPeer_PushedInactive(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("site-a").DisabledPeers = []string{"site-b"}

	got, err := Desired(inv, *inv.Find("site-a"), "iface-site-a")
	if err != nil {
		t.Fatalf("Desired: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("a manually disabled peer's route must still be generated (present but inactive), got %d: %+v", len(got), got)
	}
	if got[0].Enabled {
		t.Errorf("expected the route to disabled peer site-b to be pushed with Enabled=false, got %+v", got[0])
	}
}

func TestDisabledPeers_OnlyAffectsEgress(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("site-a").DisabledPeers = []string{"site-b"}

	// site-b's own route to site-a must be unaffected, disabling is
	// egress-only from the site whose DisabledPeers lists the peer.
	got, err := Desired(inv, *inv.Find("site-b"), "iface-site-b")
	if err != nil {
		t.Fatalf("Desired for site-b: %v", err)
	}
	if len(got) != 1 || !got[0].Enabled {
		t.Errorf("expected site-b's route to site-a to stay enabled, got %+v", got)
	}
}

func TestReachableSubnets_DisabledPeer_MarkedDisabled(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("site-a").DisabledPeers = []string{"site-b"}

	got, err := ReachableSubnets(inv, *inv.Find("site-a"))
	if err != nil {
		t.Fatalf("ReachableSubnets: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected the disabled subnet to still be listed (so the UI can mark it), got %+v", got)
	}
	if !got[0].Disabled {
		t.Errorf("expected the reachable subnet to be flagged Disabled, got %+v", got[0])
	}
}

func TestReconcile_DisabledPeer_DisablesThenRestores(t *testing.T) {
	inv := hubSpokeInventory()
	target := *inv.Find("site-a")
	fc := newFakeClient()
	cf := func(site.Site) Client { return fc }

	if err := Reconcile(context.Background(), cf, inv, target); err != nil {
		t.Fatalf("initial Reconcile: %v", err)
	}
	if len(fc.routes) != 1 {
		t.Fatalf("expected one managed route after an open reconcile, got %+v", fc.routes)
	}

	// Disabling the peer keeps the route on the console but inactive.
	inv.Find("site-a").DisabledPeers = []string{"site-b"}
	if err := Reconcile(context.Background(), cf, inv, *inv.Find("site-a")); err != nil {
		t.Fatalf("Reconcile after disabling: %v", err)
	}
	if len(fc.routes) != 1 {
		t.Fatalf("expected the route to remain (disabled), not be deleted, got %+v", fc.routes)
	}
	for _, r := range fc.routes {
		if r.Enabled {
			t.Errorf("expected the route to be disabled on the console, got %+v", r)
		}
	}

	// Clearing the override restores it in place.
	inv.Find("site-a").DisabledPeers = nil
	if err := Reconcile(context.Background(), cf, inv, *inv.Find("site-a")); err != nil {
		t.Fatalf("Reconcile after re-enabling: %v", err)
	}
	if len(fc.routes) != 1 {
		t.Fatalf("expected the same route to be re-enabled in place, got %+v", fc.routes)
	}
	for _, r := range fc.routes {
		if !r.Enabled {
			t.Errorf("expected the route to be re-enabled, got %+v", r)
		}
	}
}

func TestReconcile_TightenedExposureDeletesRoute(t *testing.T) {
	inv := hubSpokeInventory()
	target := *inv.Find("site-a")
	fc := newFakeClient()
	cf := func(site.Site) Client { return fc }

	if err := Reconcile(context.Background(), cf, inv, target); err != nil {
		t.Fatalf("initial Reconcile: %v", err)
	}
	if len(fc.routes) != 1 {
		t.Fatalf("expected one managed route after an open reconcile, got %+v", fc.routes)
	}

	// Tighten site-a's egress to allow none of site-b's subnets; the
	// previously-created route must be deleted, not left reachable.
	inv.Find("site-a").Exposure = &site.Exposure{
		Egress: []site.PeerExposure{{SiteID: "site-b"}}, // AllSubnets false, no subnets = none
	}
	if err := Reconcile(context.Background(), cf, inv, *inv.Find("site-a")); err != nil {
		t.Fatalf("Reconcile after tightening: %v", err)
	}
	for _, r := range fc.routes {
		if strings.HasPrefix(r.Name, managedNamePrefix) {
			t.Errorf("expected the managed route to site-b to be deleted once exposure tightened, got %+v", r)
		}
	}
}

func TestReconcile_InventoryConflict_PausesAndErrors(t *testing.T) {
	inv := hubSpokeInventory()
	// site-a's declared LAN now overlaps site-b's, a conflict already
	// present in inventory data (e.g. a hand-edited sites.json), not
	// something a human did directly on the console.
	inv.Find("site-a").LANSubnets = []string{"10.0.2.128/25"} // inside site-b's 10.0.2.0/24
	target := *inv.Find("site-a")
	fc := newFakeClient()
	cf := func(site.Site) Client { return fc }

	// A managed route already exists from a prior, pre-conflict sync.
	fc.routes["r1"] = unifi.Routing{ID: "r1", Name: managedNamePrefix + "site-b", Enabled: true, StaticRouteNetwork: "10.0.2.0/24", StaticRouteNexthop: "10.100.0.1"}

	err := Reconcile(context.Background(), cf, inv, target)
	var conflictErr *site.ConflictError
	if !errors.As(err, &conflictErr) {
		t.Fatalf("expected a *site.ConflictError, got %T: %v", err, err)
	}
	if fc.routes["r1"].Enabled {
		t.Error("expected the existing managed route to be paused (disabled), not left enabled")
	}
}

func TestReconcile_ManualRouteConflict_PausesAndErrors(t *testing.T) {
	inv := hubSpokeInventory()
	target := *inv.Find("site-a") // LAN 10.0.1.0/24, no inventory-level conflict
	fc := newFakeClient()
	cf := func(site.Site) Client { return fc }

	// A human created this route directly in the Network app UI, not
	// tagged with managedNamePrefix, and it happens to overlap site-b's
	// declared LAN (10.0.2.0/24).
	fc.routes["human-1"] = unifi.Routing{ID: "human-1", Name: "Some manual route", Enabled: true, StaticRouteNetwork: "10.0.2.64/26", StaticRouteNexthop: "192.168.1.1"}

	err := Reconcile(context.Background(), cf, inv, target)
	var conflictErr *site.ConflictError
	if !errors.As(err, &conflictErr) {
		t.Fatalf("expected a *site.ConflictError from the manually-created conflicting route, got %T: %v", err, err)
	}
	if len(conflictErr.Conflicts) != 1 || conflictErr.Conflicts[0].OtherSiteID != "site-b" {
		t.Errorf("Conflicts = %+v, want one conflict naming site-b", conflictErr.Conflicts)
	}
	// The conflict must name the pre-existing route and say to remove it,
	// not read as if site-a itself declared 10.0.2.64/26 as its LAN.
	if got := conflictErr.Conflicts[0].ExistingRoute; got != "Some manual route" {
		t.Errorf("ExistingRoute = %q, want the manual route's name", got)
	}
	if msg := conflictErr.Error(); !strings.Contains(msg, "remove that route") {
		t.Errorf("Error() = %q, want it to tell the operator to remove the existing route first", msg)
	}
	// The human's own route must never be touched.
	if !fc.routes["human-1"].Enabled {
		t.Error("the human-created route itself must never be disabled, only this sdwand's own managed routes")
	}
	// And no new managed route should have been pushed while conflicted.
	for _, r := range fc.routes {
		if r.ID != "human-1" {
			t.Errorf("expected no managed route to be created while a conflict blocks the sync, got %+v", r)
		}
	}
}

func TestReconcile_ConflictResolved_ResumesRoute(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("site-a").LANSubnets = []string{"10.0.2.128/25"} // overlaps site-b
	target := *inv.Find("site-a")
	fc := newFakeClient()
	cf := func(site.Site) Client { return fc }

	if err := Reconcile(context.Background(), cf, inv, target); err == nil {
		t.Fatal("expected the initial Reconcile to fail with a conflict")
	}
	// Fix the conflict.
	inv.Find("site-a").LANSubnets = []string{"10.0.1.0/24"}
	target = *inv.Find("site-a")

	if err := Reconcile(context.Background(), cf, inv, target); err != nil {
		t.Fatalf("Reconcile after fixing the conflict: %v", err)
	}
	var found bool
	for _, r := range fc.routes {
		if r.Name == managedNamePrefix+"site-b:10.0.2.0/24" {
			found = true
			if !r.Enabled {
				t.Error("expected the previously-paused route to be re-enabled once the conflict cleared")
			}
		}
	}
	if !found {
		t.Fatal("expected a route to site-b to exist after the conflict cleared")
	}
}

func TestPause_DisablesOnlyManagedRoutes(t *testing.T) {
	inv := hubSpokeInventory()
	target := *inv.Find("site-a")
	fc := newFakeClient()
	cf := func(site.Site) Client { return fc }

	fc.routes["r1"] = unifi.Routing{ID: "r1", Name: managedNamePrefix + "site-b", Enabled: true}
	fc.routes["human-1"] = unifi.Routing{ID: "human-1", Name: "Backup DC Link", Enabled: true}

	if err := Pause(context.Background(), cf, target); err != nil {
		t.Fatalf("Pause: %v", err)
	}
	if fc.routes["r1"].Enabled {
		t.Error("expected the managed route to be disabled")
	}
	if !fc.routes["human-1"].Enabled {
		t.Error("Pause must never touch a route it doesn't manage")
	}
}

func TestPause_IsIdempotent(t *testing.T) {
	inv := hubSpokeInventory()
	target := *inv.Find("site-a")
	fc := newFakeClient()
	cf := func(site.Site) Client { return fc }
	fc.routes["r1"] = unifi.Routing{ID: "r1", Name: managedNamePrefix + "site-b", Enabled: false}

	if err := Pause(context.Background(), cf, target); err != nil {
		t.Fatalf("Pause: %v", err)
	}
	if fc.routes["r1"].Enabled {
		t.Error("expected the already-disabled route to stay disabled")
	}
}

func TestCleanup_DeletesOnlyManagedRoutes(t *testing.T) {
	inv := hubSpokeInventory()
	target := *inv.Find("site-a")
	fc := newFakeClient()
	cf := func(site.Site) Client { return fc }

	fc.routes["r1"] = unifi.Routing{ID: "r1", Name: managedNamePrefix + "site-b", Enabled: true}
	fc.routes["human-1"] = unifi.Routing{ID: "human-1", Name: "Backup DC Link", Enabled: true}

	if err := Cleanup(context.Background(), cf, target); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if _, ok := fc.routes["r1"]; ok {
		t.Error("expected the managed route to be deleted, not just disabled")
	}
	if _, ok := fc.routes["human-1"]; !ok {
		t.Error("Cleanup must never touch a route it doesn't manage")
	}
}

func TestCleanup_IsIdempotent(t *testing.T) {
	inv := hubSpokeInventory()
	target := *inv.Find("site-a")
	fc := newFakeClient()
	cf := func(site.Site) Client { return fc }

	if err := Cleanup(context.Background(), cf, target); err != nil {
		t.Fatalf("Cleanup on an already-clean console: %v", err)
	}
}

func TestReconcile_NeverTouchesUnmanagedRoutes(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = []site.Site{*inv.Find("hub"), *inv.Find("site-a")} // no site-b at all
	target := *inv.Find("site-a")

	fc := newFakeClient()
	fc.routes["human-1"] = unifi.Routing{
		ID: "human-1", Name: "Backup DC Link", Enabled: true,
		StaticRouteNetwork: "192.168.50.0/24", StaticRouteNexthop: "192.168.1.1",
	}
	cf := func(site.Site) Client { return fc }

	if err := Reconcile(context.Background(), cf, inv, target); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if _, ok := fc.routes["human-1"]; !ok {
		t.Fatal("a human-created route was deleted by reconciliation, it must never touch routes it doesn't manage")
	}
}
