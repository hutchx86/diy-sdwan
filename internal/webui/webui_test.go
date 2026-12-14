package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/endpointwatch"
	"github.com/hutchx86/diy-sdwan/internal/firewallsync"
	"github.com/hutchx86/diy-sdwan/internal/hubwg"
	"github.com/hutchx86/diy-sdwan/internal/orchestrator"
	"github.com/hutchx86/diy-sdwan/internal/orchestrator/control"
	"github.com/hutchx86/diy-sdwan/internal/protocol/unifi"
	"github.com/hutchx86/diy-sdwan/internal/routesync"
	"github.com/hutchx86/diy-sdwan/internal/site"
	"github.com/hutchx86/diy-sdwan/internal/status"
	"github.com/hutchx86/diy-sdwan/internal/websession"
)

// fakeClient is a minimal routesync.Client that never errors, so tests can
// exercise the sync-trigger handler without a real console.
type fakeClient struct{ err error }

func (f *fakeClient) ListRouting(context.Context, string) ([]unifi.Routing, error) { return nil, f.err }
func (f *fakeClient) CreateRoute(context.Context, string, unifi.Routing) (unifi.Routing, error) {
	return unifi.Routing{ID: "r1"}, f.err
}
func (f *fakeClient) UpdateRoute(context.Context, string, unifi.Routing) (unifi.Routing, error) {
	return unifi.Routing{}, f.err
}
func (f *fakeClient) DeleteRoute(context.Context, string, string) error { return f.err }

// ListNetworkConf returns synthetic WireGuard client tunnel interfaces
// for every spoke overlay IP used across this file's fixtures (site-a
// and site-b), so routesync.Reconcile's interface-route resolution
// (see routesync.resolveTunnelInterfaceID) succeeds regardless of which
// site is being reconciled, this fake has no per-call knowledge of
// which target it's serving, only the site name routesync passes in.
func (f *fakeClient) ListNetworkConf(context.Context, string) ([]unifi.NetworkClientConf, error) {
	return []unifi.NetworkClientConf{
		{ID: "iface-site-a", Purpose: "vpn-client", VPNType: "wireguard-client", IPSubnet: "10.100.0.2/32", Enabled: true},
		{ID: "iface-site-b", Purpose: "vpn-client", VPNType: "wireguard-client", IPSubnet: "10.100.0.3/32", Enabled: true},
	}, f.err
}

// fakeFirewallClient is a firewallsync.Client stand-in that trivially
// succeeds: one "External" zone (where a WireGuard client tunnel's
// traffic actually lands, see firewallsync's package doc comment), no
// local networks, so Reconcile always finds nothing to do and never
// errors. webui's own tests are about the route-sync trigger path, not
// firewallsync's own logic (that's covered in internal/firewallsync):
// this just has to not panic or get in the way.
type fakeFirewallClient struct{}

func (f *fakeFirewallClient) ListNetworks(context.Context, string) ([]unifi.NetworkOverview, error) {
	return nil, nil
}
func (f *fakeFirewallClient) ListFirewallZones(context.Context, string) ([]unifi.FirewallZone, error) {
	return []unifi.FirewallZone{{ID: "external-zone", Name: "External"}}, nil
}
func (f *fakeFirewallClient) ListFirewallPolicies(context.Context, string) ([]unifi.FirewallPolicy, error) {
	return nil, nil
}
func (f *fakeFirewallClient) CreateFirewallPolicy(context.Context, string, unifi.FirewallPolicy) (unifi.FirewallPolicy, error) {
	return unifi.FirewallPolicy{}, nil
}
func (f *fakeFirewallClient) UpdateFirewallPolicy(context.Context, string, unifi.FirewallPolicy) (unifi.FirewallPolicy, error) {
	return unifi.FirewallPolicy{}, nil
}
func (f *fakeFirewallClient) DeleteFirewallPolicy(context.Context, string, string) error { return nil }

func newTestServer(t *testing.T, inv *site.Inventory, clientErr error) (*Server, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sites.json")
	if err := inv.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	return &Server{
		InvPath:               path,
		ClientFactory:         func(site.Site) routesync.Client { return &fakeClient{err: clientErr} },
		FirewallClientFactory: func(site.Site) firewallsync.Client { return &fakeFirewallClient{} },
		Status:                status.NewTracker(),
		// Tiny so live-stats tests don't pay the real one-second rate
		// interval waiting for their two counter readings.
		WGStatsInterval: time.Nanosecond,
	}, path
}

// deleteSpoke posts a site deletion with the required confirmation word,
// exactly as the delete-confirmation form would.
func deleteSpoke(t *testing.T, srv *Server, id string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"confirm": {deleteConfirmWord}}
	req := httptest.NewRequest(http.MethodPost, "/sites/"+id+"/delete", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	return rec
}

func hubSpokeInventory() *site.Inventory {
	return &site.Inventory{
		Topology:    site.TopologyHubSpoke,
		OverlayCIDR: site.DefaultOverlayCIDR,
		Sites: []site.Site{
			{
				ID: "hub", Role: site.RoleHub,
				WireGuard: site.WireGuardConfig{
					PublicKey: "hub-pub", OverlayIP: "10.100.0.1/32",
					AdvertisedEndpoint: "vpn.example.com:51820",
				},
			},
			{
				ID: "site-a", Name: "Site A", Role: site.RoleSpoke, UniFiSiteID: "default",
				ConsoleAddr: "10.0.0.9",
				LANSubnets:  []string{"10.0.1.0/24"},
				WireGuard: site.WireGuardConfig{
					PrivateKey: "site-a-priv", PublicKey: "site-a-pub", OverlayIP: "10.100.0.2/32",
				},
			},
		},
	}
}

func TestDashboard_ListsSitesAndNeverSyncedStatus(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"site-a", "hub-and-spoke", "never synced"} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard body missing %q; got:\n%s", want, body)
		}
	}
}

func TestDashboard_ShowsOnlyFirstLANWithShowMoreLink(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("site-a").LANSubnets = []string{"10.0.1.0/24", "10.0.2.0/24"}
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "10.0.1.0/24") {
		t.Errorf("expected the first LAN subnet to be shown; got:\n%s", body)
	}
	if strings.Contains(body, "10.0.2.0/24") {
		t.Errorf("only the first LAN subnet should be listed on the card; got:\n%s", body)
	}
	if !strings.Contains(body, "Show more") {
		t.Errorf("expected a 'Show more' link when a spoke has more than one LAN; got:\n%s", body)
	}
}

func TestDashboard_NoShowMoreLinkForSingleLAN(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil) // site-a has exactly one subnet
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites", nil))
	if strings.Contains(rec.Body.String(), "Show more") {
		t.Errorf("did not expect a 'Show more' link for a single-LAN spoke; got:\n%s", rec.Body.String())
	}
}

func TestDashboard_ShowsThroughputWhenConnected(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	var calls int
	srv.WGStatsRunner = func(context.Context, string) (string, error) {
		calls++
		rx := 1048576
		if calls > 1 {
			rx += 1048576
		}
		return fmt.Sprintf("hubPriv==\thubPub==\t51820\toff\n"+
			"site-a-pub\t(none)\t203.0.113.9:51820\t10.100.0.2/32\t1700000000\t%d\t%d\t25\n", rx, rx), nil
	}

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "Throughput") {
		t.Fatalf("expected a throughput row on the dashboard card; got:\n%s", body)
	}
	if !strings.Contains(body, "/s") {
		t.Errorf("expected a per-second rate; got:\n%s", body)
	}
}

func TestNewSiteForm_ShowsExposureWidget(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil) // hub + site-a
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/new", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"Site reachability", "site-a"} {
		if !strings.Contains(body, want) {
			t.Errorf("add-site form missing %q; got:\n%s", want, body)
		}
	}
	if strings.Contains(body, `name="site" value="hub"`) {
		t.Errorf("the hub must not be offered as an exposure peer; got:\n%s", body)
	}
}

func TestCreateSite_PersistsAndRedirects(t *testing.T) {
	srv, path := newTestServer(t, &site.Inventory{Topology: site.TopologyMesh, OverlayCIDR: site.DefaultOverlayCIDR}, nil)

	form := url.Values{
		"id": {"site-b"}, "name": {"Site B"}, "consoleAddr": {"10.0.0.9"},
		"apiKey": {"secret"}, "lanCIDR": {"10.0.9.0/24"}, "role": {"spoke"},
	}
	req := httptest.NewRequest(http.MethodPost, "/sites/new", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}

	inv, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if inv.Find("site-b") == nil {
		t.Fatal("expected site-b to be persisted to the inventory file")
	}
}

func TestCreateSite_AcceptsMultipleLANSubnets(t *testing.T) {
	srv, path := newTestServer(t, &site.Inventory{Topology: site.TopologyMesh, OverlayCIDR: site.DefaultOverlayCIDR}, nil)

	// url.Values.Add appends, producing repeated "lanCIDR" form fields:
	// exactly what the "+ add another subnet" button produces client-side.
	form := url.Values{"id": {"site-b"}, "name": {"Site B"}, "consoleAddr": {"10.0.0.9"}, "apiKey": {"secret"}, "role": {"spoke"}}
	form.Add("lanCIDR", "10.0.9.0/24")
	form.Add("lanCIDR", "10.0.10.0/24")

	req := httptest.NewRequest(http.MethodPost, "/sites/new", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}
	inv, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := inv.Find("site-b").LANSubnets
	if len(got) != 2 || got[0] != "10.0.9.0/24" || got[1] != "10.0.10.0/24" {
		t.Fatalf("LANSubnets = %v, want both submitted subnets", got)
	}
}

func TestCreateSite_PersistsConsoleCertURL(t *testing.T) {
	srv, path := newTestServer(t, &site.Inventory{Topology: site.TopologyMesh, OverlayCIDR: site.DefaultOverlayCIDR}, nil)

	form := url.Values{
		"id": {"site-b"}, "name": {"Site B"}, "consoleAddr": {"10.0.0.9"},
		"apiKey": {"secret"}, "lanCIDR": {"10.0.9.0/24"}, "role": {"spoke"},
		"consoleCertURL": {"https://pki.example.com/console.pem"},
	}
	req := httptest.NewRequest(http.MethodPost, "/sites/new", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}

	inv, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := inv.Find("site-b").ConsoleCertURL; got != "https://pki.example.com/console.pem" {
		t.Errorf("ConsoleCertURL = %q, want the submitted URL", got)
	}
}

func TestCreateSite_RejectsInvalidConsoleCertURL(t *testing.T) {
	srv, path := newTestServer(t, &site.Inventory{Topology: site.TopologyMesh, OverlayCIDR: site.DefaultOverlayCIDR}, nil)

	form := url.Values{
		"id": {"site-b"}, "name": {"Site B"}, "consoleAddr": {"10.0.0.9"},
		"apiKey": {"secret"}, "lanCIDR": {"10.0.9.0/24"}, "role": {"spoke"},
		"consoleCertURL": {"not a url"},
	}
	req := httptest.NewRequest(http.MethodPost, "/sites/new", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (re-rendered with an error)", rec.Code)
	}
	if inv, err := site.Load(path); err == nil && inv.Find("site-b") != nil {
		t.Error("an invalid cert URL must abort the whole add, not persist the site")
	}
}

func TestCreateSite_PersistsRestrictedExposure(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil) // hub + site-a (10.0.1.0/24)

	form := url.Values{
		"id": {"site-b"}, "name": {"Site B"}, "consoleAddr": {"10.0.0.9"},
		"apiKey": {"secret"}, "role": {"spoke"}, "exposure": {"1"},
	}
	form.Add("lanCIDR", "10.0.9.0/24")
	form.Add("site", "site-a")
	// egressAllSubnets / ingressAllSubnets deliberately omitted: pick subnets.
	form.Add("egressSubnet", "10.0.1.0/24")
	form.Add("ingressSubnet", "10.0.9.0/24")

	req := httptest.NewRequest(http.MethodPost, "/sites/new", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}

	inv, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	exp := inv.Find("site-b").Exposure
	if exp == nil || exp.EgressAll || exp.IngressAll {
		t.Fatalf("Exposure = %+v, want a restricted policy", exp)
	}
	if len(exp.Egress) != 1 || exp.Egress[0].SiteID != "site-a" || exp.Egress[0].AllSubnets ||
		len(exp.Egress[0].Subnets) != 1 || exp.Egress[0].Subnets[0] != "10.0.1.0/24" {
		t.Errorf("Egress = %+v, want site-a restricted to 10.0.1.0/24", exp.Egress)
	}
	if len(exp.Ingress) != 1 || exp.Ingress[0].SiteID != "site-a" || exp.Ingress[0].AllSubnets ||
		len(exp.Ingress[0].Subnets) != 1 || exp.Ingress[0].Subnets[0] != "10.0.9.0/24" {
		t.Errorf("Ingress = %+v, want 10.0.9.0/24 exposed to site-a", exp.Ingress)
	}
}

func TestCreateSite_ResyncsExistingSpokes(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil) // hub + site-a
	form := url.Values{
		"id": {"site-b"}, "name": {"Site B"}, "consoleAddr": {"10.0.0.9"},
		"apiKey": {"secret"}, "role": {"spoke"}, "lanCIDR": {"10.0.9.0/24"},
	}
	req := httptest.NewRequest(http.MethodPost, "/sites/new", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}
	// Adding a site changes what existing spokes must route, so they must be
	// re-synced, not just the new one.
	for _, id := range []string{"site-a", "site-b"} {
		if _, ok := srv.Status.Get(id); !ok {
			t.Errorf("expected %q to have been synced after adding site-b", id)
		}
	}
}

func TestCreateSite_FullyOpenExposureStored(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil)
	form := url.Values{
		"id": {"site-b"}, "name": {"Site B"}, "consoleAddr": {"10.0.0.9"},
		"apiKey": {"secret"}, "role": {"spoke"}, "exposure": {"1"}, "allSites": {"on"},
	}
	form.Add("lanCIDR", "10.0.9.0/24")
	req := httptest.NewRequest(http.MethodPost, "/sites/new", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}
	inv, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	exp := inv.Find("site-b").Exposure
	if exp == nil || !exp.EgressAll || !exp.IngressAll {
		t.Fatalf("Exposure = %+v, want fully open", exp)
	}
}

func TestExposureFromRequest_RestrictedWithNoSubnetsMeansNone(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke, LANSubnets: []string{"10.0.2.0/24"},
	})
	// "Expose all subnets" unchecked on both sides AND no subnet boxes ticked:
	// the operator explicitly unselected every subnet.
	form := url.Values{"exposure": {"1"}, "site": {"site-b"}}
	req := httptest.NewRequest(http.MethodPost, "/sites/site-a/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.ParseForm(); err != nil {
		t.Fatalf("ParseForm: %v", err)
	}
	inv.Find("site-a").Exposure = exposureFromRequest(inv, req)

	a := *inv.Find("site-a")
	if a.EgressAllows("site-b", "10.0.2.0/24") {
		t.Error("egress restricted to no subnets must not allow any subnet")
	}
	if a.IngressAllows("site-b", "10.0.1.0/24") {
		t.Error("ingress restricted to no subnets must not allow any subnet")
	}
}

func TestExposureViewFor_AsymmetricCollapsesToIntersection(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke, LANSubnets: []string{"10.0.2.0/24"},
	})
	symmetric := &site.Exposure{
		Egress:  []site.PeerExposure{{SiteID: "site-b", AllSubnets: true}},
		Ingress: []site.PeerExposure{{SiteID: "site-b", AllSubnets: true}},
	}
	cases := []struct {
		name      string
		e         *site.Exposure
		wantSites int
	}{
		{"egress only", &site.Exposure{Egress: []site.PeerExposure{{SiteID: "site-b", AllSubnets: true}}}, 0},
		{"ingress only", &site.Exposure{Ingress: []site.PeerExposure{{SiteID: "site-b", AllSubnets: true}}}, 0},
		{"egress all, ingress none", &site.Exposure{EgressAll: true}, 0},
		{"symmetric", symmetric, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := exposureViewFor(inv, "site-a", nil, tc.e)
			if v.AllSites {
				t.Fatal("expected a restricted view, got fully open")
			}
			if len(v.Sites) != tc.wantSites {
				t.Errorf("selected peers = %v, want %d (editor must never widen an asymmetric policy)", v.Sites, tc.wantSites)
			}
		})
	}
}

func TestExposureFromRequest_MarkerPresenceNotValue(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke, LANSubnets: []string{"10.0.2.0/24"},
	})
	// A non-"1" marker value still means the widget was present. It must be
	// parsed (here: restricted), not treated as an omitted widget and reset
	// to fully open.
	form := url.Values{"exposure": {"0"}, "site": {"site-b"}}
	req := httptest.NewRequest(http.MethodPost, "/sites/site-a/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.ParseForm(); err != nil {
		t.Fatalf("ParseForm: %v", err)
	}
	exp := exposureFromRequest(inv, req)
	if exp == nil {
		t.Fatal("a present exposure marker must not reset the policy to fully open")
	}
	inv.Find("site-a").Exposure = exp
	if inv.Find("site-a").EgressAllows("site-b", "10.0.2.0/24") {
		t.Error("marker-present restricted submission must not be fully open")
	}
}

func TestCreateSite_DuplicateIDShowsErrorWithoutRedirect(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil) // already has "hub"

	form := url.Values{"id": {"hub"}, "name": {"dup"}, "consoleAddr": {"x"}, "apiKey": {"x"}, "lanCIDR": {"10.0.0.0/24"}, "role": {"spoke"}}
	req := httptest.NewRequest(http.MethodPost, "/sites/new", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (re-rendered form with error)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "already exists") {
		t.Errorf("expected an 'already exists' error in the response body, got:\n%s", rec.Body.String())
	}
}

func TestSyncSite_RecordsStatusAndRedirects(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/sites/site-a/sync", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}

	s, ok := srv.Status.Get("site-a")
	if !ok || !s.OK {
		t.Fatalf("expected a recorded successful sync status, got %+v ok=%v", s, ok)
	}
}

func TestSyncSite_RecordsFailureFromClient(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), errFake)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/sites/site-a/sync", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302 (redirect happens regardless of sync outcome)", rec.Code)
	}

	s, ok := srv.Status.Get("site-a")
	if !ok || s.OK {
		t.Fatalf("expected a recorded failed sync status, got %+v ok=%v", s, ok)
	}
}

func TestSyncSite_ShowsPausedStatusOnSubnetConflict(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke, UniFiSiteID: "default",
		LANSubnets: []string{"10.0.1.128/25"}, // overlaps site-a's 10.0.1.0/24
		WireGuard:  site.WireGuardConfig{PublicKey: "site-b-pub", OverlayIP: "10.100.0.3/32"},
	})
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/sites/site-a/sync", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}

	s, ok := srv.Status.Get("site-a")
	if !ok || s.OK || !s.Paused {
		t.Fatalf("expected a recorded paused/conflict status, got %+v ok=%v", s, ok)
	}

	rec = httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))
	if !strings.Contains(rec.Body.String(), "Paused: conflict") {
		t.Errorf("expected the site detail page to show the conflict banner; got:\n%s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites", nil))
	if !strings.Contains(rec.Body.String(), "paused: conflict") {
		t.Errorf("expected the dashboard to show a paused/conflict pill; got:\n%s", rec.Body.String())
	}
}

func TestSiteDetail_PrefillsCurrentSubnets(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `value="10.0.1.0/24"`) {
		t.Errorf("expected the current LAN subnet prefilled; got:\n%s", rec.Body.String())
	}
}

func TestSiteDetail_ShowsExposureWidget(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke, UniFiSiteID: "default",
		LANSubnets: []string{"10.0.2.0/24"},
		WireGuard:  site.WireGuardConfig{PublicKey: "site-b-pub", OverlayIP: "10.100.0.3/32"},
	})
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"Site reachability", "site-b"} {
		if !strings.Contains(body, want) {
			t.Errorf("site page missing %q; got:\n%s", want, body)
		}
	}
}

func TestUpdateSite_PersistsExposure(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke, UniFiSiteID: "default",
		LANSubnets: []string{"10.0.2.0/24"},
		WireGuard:  site.WireGuardConfig{PublicKey: "site-b-pub", OverlayIP: "10.100.0.3/32"},
	})
	srv, path := newTestServer(t, inv, nil)

	form := url.Values{"lanCIDR": {"10.0.1.0/24"}, "exposure": {"1"}}
	form.Add("site", "site-b")
	form.Add("egressSubnet", "10.0.2.0/24")
	form.Add("ingressSubnet", "10.0.1.0/24")
	req := httptest.NewRequest(http.MethodPost, "/sites/site-a/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}

	invAfter, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	exp := invAfter.Find("site-a").Exposure
	if exp == nil || exp.EgressAll || exp.IngressAll {
		t.Fatalf("Exposure = %+v, want a restricted policy", exp)
	}
	if len(exp.Egress) != 1 || exp.Egress[0].SiteID != "site-b" || exp.Egress[0].AllSubnets ||
		len(exp.Egress[0].Subnets) != 1 || exp.Egress[0].Subnets[0] != "10.0.2.0/24" {
		t.Errorf("Egress = %+v, want site-b restricted to 10.0.2.0/24", exp.Egress)
	}
}

func TestToggleRoutes_DisablesAndReenables(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke, UniFiSiteID: "default",
		LANSubnets: []string{"10.0.2.0/24"},
		WireGuard:  site.WireGuardConfig{PublicKey: "site-b-pub", OverlayIP: "10.100.0.3/32"},
	})
	srv, path := newTestServer(t, inv, nil)

	post := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/sites/site-a/routes/site-b/toggle", nil))
		return rec
	}

	if rec := post(); rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}
	invAfter, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := invAfter.Find("site-a").DisabledPeers; len(got) != 1 || got[0] != "site-b" {
		t.Fatalf("DisabledPeers = %+v, want [site-b] after one toggle", got)
	}

	// A second POST to the same button turns them back on.
	if rec := post(); rec.Code != http.StatusFound {
		t.Fatalf("second toggle status = %d, want 302", rec.Code)
	}
	invAfter, err = site.Load(path)
	if err != nil {
		t.Fatalf("Load after second toggle: %v", err)
	}
	if got := invAfter.Find("site-a").DisabledPeers; got != nil {
		t.Errorf("DisabledPeers = %+v, want cleared after toggling back", got)
	}
}

func TestToggleRoutes_RejectsUnknownPeer(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke, UniFiSiteID: "default",
		LANSubnets: []string{"10.0.2.0/24"},
		WireGuard:  site.WireGuardConfig{PublicKey: "site-b-pub", OverlayIP: "10.100.0.3/32"},
	})
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/sites/site-a/routes/nope/toggle", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for an unknown peer", rec.Code)
	}
}

func TestWGConf_GroupsRoutesByDestinationWithToggle(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke, UniFiSiteID: "default",
		LANSubnets: []string{"10.0.2.0/24", "10.0.9.0/24"},
		WireGuard:  site.WireGuardConfig{PublicKey: "site-b-pub", OverlayIP: "10.100.0.3/32"},
	})
	// Disabled, so the toggle offers to turn the routes back ON: "Enable"
	// (green), not "Disable".
	inv.Find("site-a").DisabledPeers = []string{"site-b"}
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"Destination", "Site B", "10.0.2.0/24", "10.0.9.0/24",
		`class="routes-table"`, `action="/sites/site-a/routes/site-b/toggle"`,
		`class="ok"`, ">Enable<"} {
		if !strings.Contains(body, want) {
			t.Errorf("site page missing %q; got:\n%s", want, body)
		}
	}
	if strings.Contains(body, ">Disable<") {
		t.Errorf("a disabled peer's button must not also offer Disable; got:\n%s", body)
	}
}

func TestWGConf_ToggleButtonDisablesWhenEnabled(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke, UniFiSiteID: "default",
		LANSubnets: []string{"10.0.2.0/24"},
		WireGuard:  site.WireGuardConfig{PublicKey: "site-b-pub", OverlayIP: "10.100.0.3/32"},
	})
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))
	body := rec.Body.String()
	if !strings.Contains(body, `class="danger"`) || !strings.Contains(body, ">Disable<") {
		t.Errorf("an enabled peer should show a red Disable button; got:\n%s", body)
	}
}

func TestWGConf_HubHasNoToggleButton(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/hub/wgconf", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if body := rec.Body.String(); strings.Contains(body, "/routes/") {
		t.Errorf("the hub itself must not offer route toggles; got:\n%s", body)
	}
}

func TestSiteDetail_HubShowsOnlyHubSettings(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/hub/wgconf", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Advertised endpoint", `name="endpoint"`, "WireGuard server config", "Hub setup",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("hub page missing %q; got:\n%s", want, body)
		}
	}
	// None of these do anything for the hub: it is never synced over the API,
	// its exposure policy is unused, and routesync returns no reachable set.
	for _, unwanted := range []string{
		"Sync now", "Console address", "Console certificate", "Public certificate URL",
		"Site reachability", "Reachable through this tunnel", "never synced",
	} {
		if strings.Contains(body, unwanted) {
			t.Errorf("hub page should not show %q; got:\n%s", unwanted, body)
		}
	}
}

func TestUpdateSite_PersistsHubEndpoint(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil)
	form := url.Values{
		"lanCIDR":  {"10.9.0.0/24"},
		"endpoint": {"hub.example.net:51821"},
	}
	req := httptest.NewRequest(http.MethodPost, "/sites/hub/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != "/sites/hub/wgconf" {
		t.Errorf("Location = %q, want /sites/hub/wgconf", got)
	}

	inv, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := inv.Find("hub").WireGuard.AdvertisedEndpoint; got != "hub.example.net:51821" {
		t.Errorf("AdvertisedEndpoint = %q, want the submitted endpoint", got)
	}
}

func TestUpdateSite_RejectsInvalidHubEndpoint(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil)
	form := url.Values{
		"lanCIDR":  {"10.9.0.0/24"},
		"endpoint": {"not-a-host-port"},
	}
	req := httptest.NewRequest(http.MethodPost, "/sites/hub/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (re-rendered page with error)", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, "advertised endpoint must be host:port") {
		t.Errorf("expected an endpoint error in the response body; got:\n%s", body)
	}

	inv, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := inv.Find("hub").WireGuard.AdvertisedEndpoint; got != "vpn.example.com:51820" {
		t.Errorf("AdvertisedEndpoint = %q, want the original left untouched after a rejected update", got)
	}
}

func TestSetTheme_SetsCookieAndRedirects(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	form := url.Values{"accent": {"pink"}, "return": {"/sites"}}
	req := httptest.NewRequest(http.MethodPost, "/theme", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/sites" {
		t.Errorf("Location = %q, want /sites", got)
	}
	var found *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == accentCookie {
			found = c
		}
	}
	if found == nil || found.Value != "pink" {
		t.Fatalf("accent cookie = %+v, want pink", found)
	}
}

func TestSetTheme_RejectsUnknownAccent(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	form := url.Values{"accent": {"chartreuse"}}
	req := httptest.NewRequest(http.MethodPost, "/theme", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestRender_AccentFromCookie(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)

	// Default (no cookie) is indigo, matching diy-port and diy-key.
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if body := rec.Body.String(); !strings.Contains(body, `class="theme-indigo"`) {
		t.Errorf("expected the default indigo theme; got:\n%s", body)
	}

	// A cookie overrides it, and the picker marks that swatch selected.
	req := httptest.NewRequest(http.MethodGet, "/settings", nil)
	req.AddCookie(&http.Cookie{Name: accentCookie, Value: "indigo"})
	rec = httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	body := rec.Body.String()
	if !strings.Contains(body, `class="theme-indigo"`) {
		t.Errorf("expected the indigo theme from the cookie; got:\n%s", body)
	}
	if !strings.Contains(body, `value="indigo" class="chip chip-indigo selected"`) {
		t.Errorf("expected the indigo swatch to render selected; got:\n%s", body)
	}
}

func TestSiteDetail_HasSingleManageActionAndInlineConfigForm(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))
	body := rec.Body.String()
	if !strings.Contains(body, `action="/sites/site-a/edit"`) {
		t.Errorf("the site page should carry the edit form; got:\n%s", body)
	}
	if !strings.Contains(body, "Configuration") {
		t.Errorf("the site page should have a configuration panel; got:\n%s", body)
	}
	if strings.Contains(body, `href="/sites/site-a/edit"`) {
		t.Errorf("the site page should not link to a separate edit page; got:\n%s", body)
	}
}

func TestDashboard_ShowsDisabledRouteAlarm(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke, UniFiSiteID: "default",
		LANSubnets: []string{"10.0.2.0/24"},
		WireGuard:  site.WireGuardConfig{PublicKey: "site-b-pub", OverlayIP: "10.100.0.3/32"},
	})
	inv.Find("site-a").DisabledPeers = []string{"site-b"}
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Routes disabled.") {
		t.Errorf("dashboard missing the global disabled-route alarm; got:\n%s", body)
	}
	if !strings.Contains(body, "routes disabled") {
		t.Errorf("dashboard card missing the disabled-route pill; got:\n%s", body)
	}
}

func TestTopology_MarksDisabledRoutes(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke, UniFiSiteID: "default",
		LANSubnets: []string{"10.0.2.0/24"},
		WireGuard:  site.WireGuardConfig{PublicKey: "site-b-pub", OverlayIP: "10.100.0.3/32"},
	})
	inv.Find("site-a").DisabledPeers = []string{"site-b"}
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "node-warn") {
		t.Errorf("topology should mark involved spoke nodes as warn; got:\n%s", body)
	}
	if !strings.Contains(body, "routes disabled by hand") {
		t.Errorf("topology legend missing the disabled-route entry; got:\n%s", body)
	}
}

func TestEditSiteForm_RedirectsToSiteDetail(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/edit", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/sites/site-a/wgconf" {
		t.Errorf("Location = %q, want /sites/site-a/wgconf", got)
	}
}

func TestSiteDetail_NotFoundForUnknownSite(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/nope/wgconf", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestSiteDetail_PrefillsConsoleCertURL(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("site-a").ConsoleCertURL = "https://pki.example.com/console.pem"
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `value="https://pki.example.com/console.pem"`) {
		t.Errorf("expected the current cert URL prefilled; got:\n%s", rec.Body.String())
	}
}

func TestUpdateSite_PersistsConsoleCertURL(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil)

	form := url.Values{"lanCIDR": {"10.0.1.0/24"}, "consoleCertURL": {"https://pki.example.com/console.pem"}}
	req := httptest.NewRequest(http.MethodPost, "/sites/site-a/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}

	inv, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := inv.Find("site-a").ConsoleCertURL; got != "https://pki.example.com/console.pem" {
		t.Errorf("ConsoleCertURL = %q, want the submitted URL", got)
	}

	// Clearing round-trips too (an empty submitted value).
	form.Set("consoleCertURL", "")
	req = httptest.NewRequest(http.MethodPost, "/sites/site-a/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	inv, err = site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := inv.Find("site-a").ConsoleCertURL; got != "" {
		t.Errorf("ConsoleCertURL = %q, want cleared", got)
	}
}

func TestUpdateSite_PersistsNewSubnetsAndRedirects(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil)

	form := url.Values{}
	form.Add("lanCIDR", "10.0.1.0/24")
	form.Add("lanCIDR", "10.0.5.0/24")
	req := httptest.NewRequest(http.MethodPost, "/sites/site-a/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != "/sites/site-a/wgconf" {
		t.Errorf("Location = %q, want /sites/site-a/wgconf", got)
	}

	inv, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := inv.Find("site-a").LANSubnets
	if len(got) != 2 || got[0] != "10.0.1.0/24" || got[1] != "10.0.5.0/24" {
		t.Fatalf("LANSubnets = %v, want both submitted subnets", got)
	}
}

func TestUpdateSite_ResyncsEveryOtherSpoke(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke, UniFiSiteID: "default",
		LANSubnets: []string{"10.0.2.0/24"},
		WireGuard:  site.WireGuardConfig{PublicKey: "site-b-pub", OverlayIP: "10.100.0.3/32"},
	})
	srv, _ := newTestServer(t, inv, nil)

	form := url.Values{"lanCIDR": {"10.0.9.0/24"}}
	req := httptest.NewRequest(http.MethodPost, "/sites/site-a/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}
	// Both site-a (edited) and site-b (unedited, but its desired routes
	// depend on site-a's subnets) must show a synced status afterward.
	for _, id := range []string{"site-a", "site-b"} {
		if _, ok := srv.Status.Get(id); !ok {
			t.Errorf("expected %q to have been re-synced after site-a's subnets changed", id)
		}
	}
}

func TestUpdateSite_RejectsInvalidSubnetWithoutPersisting(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil)

	form := url.Values{"lanCIDR": {"not-a-cidr"}}
	req := httptest.NewRequest(http.MethodPost, "/sites/site-a/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (re-rendered form with error)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "invalid LAN subnet") {
		t.Errorf("expected an invalid-subnet error in the response body, got:\n%s", rec.Body.String())
	}

	inv, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := inv.Find("site-a").LANSubnets
	if len(got) != 1 || got[0] != "10.0.1.0/24" {
		t.Fatalf("LANSubnets = %v, want the original left untouched after a rejected update", got)
	}
}

func TestUpdateSite_RejectsConflictingSubnetWithoutPersisting(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke, UniFiSiteID: "default",
		LANSubnets: []string{"10.0.9.0/24"},
		WireGuard:  site.WireGuardConfig{PublicKey: "site-b-pub", OverlayIP: "10.100.0.3/32"},
	})
	srv, path := newTestServer(t, inv, nil)

	form := url.Values{"lanCIDR": {"10.0.9.128/25"}} // overlaps site-b's 10.0.9.0/24
	req := httptest.NewRequest(http.MethodPost, "/sites/site-a/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (re-rendered form with error)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "subnet conflict") {
		t.Errorf("expected a subnet-conflict error in the response body, got:\n%s", rec.Body.String())
	}

	invAfter, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := invAfter.Find("site-a").LANSubnets
	if len(got) != 1 || got[0] != "10.0.1.0/24" {
		t.Fatalf("LANSubnets = %v, want the original left untouched after a rejected conflicting edit", got)
	}
}

func TestUpdateSite_NotFoundForUnknownSite(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	form := url.Values{"lanCIDR": {"10.0.1.0/24"}}
	req := httptest.NewRequest(http.MethodPost, "/sites/nope/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestDeleteSite_RemovesSpokeAndRedirects(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil)

	rec := deleteSpoke(t, srv, "site-a")

	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/sites" {
		t.Fatalf("status=%d location=%q, want 302 to /sites", rec.Code, rec.Header().Get("Location"))
	}
	inv, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if inv.Find("site-a") != nil {
		t.Error("expected site-a to be removed from the inventory")
	}
}

func TestDeleteSite_RejectsTheHub(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/sites/hub/delete", nil))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	inv, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if inv.Find("hub") == nil {
		t.Error("hub should still be present after a rejected delete")
	}
}

func TestDeleteSite_NotFoundForUnknownSite(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/sites/nope/delete", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestDeleteSite_ResyncsEveryRemainingSpoke(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke, UniFiSiteID: "default",
		LANSubnets: []string{"10.0.2.0/24"},
		WireGuard:  site.WireGuardConfig{PublicKey: "site-b-pub", OverlayIP: "10.100.0.3/32"},
	})
	srv, _ := newTestServer(t, inv, nil)

	rec := deleteSpoke(t, srv, "site-a")
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}
	// site-b is the only spoke left after deleting site-a, it must have
	// been re-synced so its desired routes/policies drop site-a's subnet.
	if _, ok := srv.Status.Get("site-b"); !ok {
		t.Error("expected site-b to have been re-synced after site-a was deleted")
	}
}

func TestDeleteSite_SucceedsEvenWhenConsoleCleanupFails(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), errFake) // console unreachable for Cleanup too

	rec := deleteSpoke(t, srv, "site-a")

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302 (deletion must not block on best-effort console cleanup failing); body: %s", rec.Code, rec.Body.String())
	}
	inv, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if inv.Find("site-a") != nil {
		t.Error("expected site-a to be removed from the inventory regardless of the cleanup failure")
	}
}

// attachFakeHubWG wires a recording fake hubwg.Applier onto srv, as
// production code does only when -manage-hub-wg is enabled. Returns a
// pointer to the call log so tests can assert on what ran.
func attachFakeHubWG(t *testing.T, srv *Server) *[]string {
	t.Helper()
	var calls []string
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name == "ip" && len(args) > 0 && args[0] == "link" {
			return nil, errors.New("does not exist") // first bring-up path, keeps the fake simple
		}
		return nil, nil
	}
	srv.HubWGApplier = &hubwg.Applier{Iface: "wg0", ConfigDir: t.TempDir(), Run: run}
	srv.HubWGForwardRun = run
	srv.HubWGCache = hubwg.NewHashCache()
	srv.HubWGForwardingDropIn = filepath.Join(t.TempDir(), "forwarding.conf")
	return &calls
}

func TestCreateSite_ReappliesHubWG(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("hub").WireGuard.PrivateKey = "hub-priv"
	srv, _ := newTestServer(t, inv, nil)
	calls := attachFakeHubWG(t, srv)

	form := url.Values{"id": {"site-b"}, "name": {"Site B"}, "consoleAddr": {"10.0.0.9"}, "apiKey": {"secret"}, "lanCIDR": {"10.0.9.0/24"}, "role": {"spoke"}}
	req := httptest.NewRequest(http.MethodPost, "/sites/new", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}
	if len(*calls) == 0 {
		t.Error("expected adding a site to trigger a hub WireGuard re-apply")
	}
}

func TestUpdateSite_ReappliesHubWG(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("hub").WireGuard.PrivateKey = "hub-priv"
	srv, _ := newTestServer(t, inv, nil)
	calls := attachFakeHubWG(t, srv)

	form := url.Values{"lanCIDR": {"10.0.1.0/24", "10.0.5.0/24"}}
	req := httptest.NewRequest(http.MethodPost, "/sites/site-a/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}
	if len(*calls) == 0 {
		t.Error("expected editing a site's subnets to trigger a hub WireGuard re-apply")
	}
}

func TestDeleteSite_ReappliesHubWG(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("hub").WireGuard.PrivateKey = "hub-priv"
	srv, _ := newTestServer(t, inv, nil)
	calls := attachFakeHubWG(t, srv)

	rec := deleteSpoke(t, srv, "site-a")

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}
	if len(*calls) == 0 {
		t.Error("expected deleting a site to trigger a hub WireGuard re-apply")
	}
}

func TestCreateSite_NoHubWGCallsWhenNotConfigured(t *testing.T) {
	// The default test server (no HubWGApplier set) must not panic or
	// otherwise misbehave, matches every other optional-feature field's
	// nil-safety (WGStatsRunner, EndpointDrift...).
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	form := url.Values{"id": {"site-b"}, "name": {"Site B"}, "consoleAddr": {"10.0.0.9"}, "apiKey": {"secret"}, "lanCIDR": {"10.0.9.0/24"}, "role": {"spoke"}}
	req := httptest.NewRequest(http.MethodPost, "/sites/new", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}
}

func TestWGConf_RendersConfigForFullyConfiguredSpoke(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "PrivateKey = site-a-priv") {
		t.Errorf("expected the rendered page to contain the generated config; got:\n%s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `href="/sites/site-a/wgconf/download"`) {
		t.Errorf("expected a download link on the page; got:\n%s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "10.0.0.9") {
		t.Errorf("expected the console address to be shown; got:\n%s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "10.0.1.0/24") {
		t.Errorf("expected the site's own LAN subnet to be shown; got:\n%s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `action="/sites/site-a/sync"`) {
		t.Errorf("expected a sync form on the detail page; got:\n%s", rec.Body.String())
	}
}

func TestWGConf_ShowsLiveTunnelStatsWhenConnected(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	srv.WGInterface = "wg0"
	srv.WGStatsRunner = func(context.Context, string) (string, error) {
		return "hubPriv==\thubPub==\t51820\toff\n" +
			"site-a-pub\t(none)\t203.0.113.9:51820\t10.100.0.2/32\t1700000000\t1048576\t2097152\t25\n", nil
	}

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "Live tunnel status") {
		t.Errorf("expected a live tunnel status section; got:\n%s", body)
	}
	for _, want := range []string{"1.0 MiB", "2.0 MiB", "every 25s"} {
		if !strings.Contains(body, want) {
			t.Errorf("expected live stats to show %q; got:\n%s", want, body)
		}
	}
}

func TestWGConf_ShowsNotConnectedWhenNoHandshakeYet(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	srv.WGStatsRunner = func(context.Context, string) (string, error) {
		return "hubPriv==\thubPub==\t51820\toff\n", nil // no peer for site-a at all
	}

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))
	if !strings.Contains(rec.Body.String(), "not connected yet") {
		t.Errorf("expected a not-connected message; got:\n%s", rec.Body.String())
	}
}

func TestWGConf_ShowsFirstTimeSetupForSpokes(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("site-a").ConsoleCertFingerprint = "AA:BB:CC"
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))
	body := rec.Body.String()
	for _, want := range []string{"First-time setup", "External", "Gateway", "10.100.0.0/24", "Console certificate", "AA:BB:CC"} {
		if !strings.Contains(body, want) {
			t.Errorf("spoke detail page missing %q; got:\n%s", want, body)
		}
	}

	// The setup checklist is spoke-only; the hub isn't a console we manage
	// over the tunnel.
	rec = httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/hub/wgconf", nil))
	if strings.Contains(rec.Body.String(), "First-time setup") {
		t.Error("did not expect the first-time setup checklist on the hub's page")
	}
}

func TestWGConf_ShowsConsoleCertURL(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("site-a").ConsoleCertURL = "https://pki.example.com/console.pem"
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))
	if !strings.Contains(rec.Body.String(), "https://pki.example.com/console.pem") {
		t.Errorf("expected the console cert URL on the spoke page; got:\n%s", rec.Body.String())
	}
}

func TestWGConf_ShowsThroughputRate(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	// Two readings with a growing counter (the Sampler's minimum spacing is
	// a nanosecond here) so a real rate is derived.
	var calls int
	srv.WGStatsRunner = func(context.Context, string) (string, error) {
		calls++
		rx := 1048576
		if calls > 1 {
			rx += 1048576
		}
		return fmt.Sprintf("hubPriv==\thubPub==\t51820\toff\n"+
			"site-a-pub\t(none)\t203.0.113.9:51820\t10.100.0.2/32\t1700000000\t%d\t%d\t25\n", rx, rx), nil
	}

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "Current throughput") {
		t.Fatalf("expected a current-throughput line; got:\n%s", body)
	}
	if !strings.Contains(body, "/s") {
		t.Errorf("expected a per-second rate; got:\n%s", body)
	}
}

func TestTopology_SizeStableAcrossThroughputChanges(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	// One request makes two counter readings, so the first request sees a
	// zero delta ("0 B/s") and later ones a large delta (a long "MiB/s"+
	// caption). The star map's viewBox must not follow that.
	var calls int
	srv.WGStatsRunner = func(context.Context, string) (string, error) {
		calls++
		rx := 1048576
		if calls > 2 {
			rx += 1048576
		}
		return fmt.Sprintf("hubPriv==\thubPub==\t51820\toff\n"+
			"site-a-pub\t(none)\t203.0.113.9:51820\t10.100.0.2/32\t1700000000\t%d\t%d\t25\n", rx, rx), nil
	}
	viewBox := func() string {
		rec := httptest.NewRecorder()
		srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		const marker = `viewBox="`
		body := rec.Body.String()
		i := strings.Index(body, marker)
		if i < 0 {
			t.Fatalf("no viewBox rendered; got:\n%s", body)
		}
		rest := body[i+len(marker):]
		return rest[:strings.Index(rest, `"`)]
	}

	first := viewBox()
	if second := viewBox(); second != first {
		t.Errorf("star map resized across refreshes: viewBox %q -> %q", first, second)
	}
}

func TestTopology_MapTightlyFramedWithInfoPanel(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rec.Body.String()
	if !strings.Contains(body, `class="topo-layout"`) || !strings.Contains(body, `class="card info-card"`) {
		t.Fatalf("expected the map + info-panel layout; got:\n%s", body)
	}
	if strings.Contains(body, "aspect-ratio") {
		t.Errorf("the map card must not force a square aspect; got:\n%s", body)
	}

	// The viewBox is cropped to the drawn content, not the old padded
	// square starting at the origin, so the map fills its box.
	m := regexp.MustCompile(`viewBox="([0-9.eE+-]+) ([0-9.eE+-]+) ([0-9.eE+-]+) ([0-9.eE+-]+)"`)
	g := m.FindStringSubmatch(body)
	if g == nil {
		t.Fatalf("could not parse the svg viewBox; got:\n%s", body)
	}
	minX, _ := strconv.ParseFloat(g[1], 64)
	minY, _ := strconv.ParseFloat(g[2], 64)
	w, _ := strconv.ParseFloat(g[3], 64)
	h, _ := strconv.ParseFloat(g[4], 64)
	if minX == 0 && minY == 0 {
		t.Errorf("expected a content-cropped viewBox, got %q", g[0])
	}
	if w <= 0 || h <= 0 {
		t.Errorf("viewBox has a non-positive size: %q", g[0])
	}
	if !strings.Contains(body, "height:auto") {
		t.Errorf("expected the svg to scale with height:auto; got:\n%s", body)
	}
}

func TestTopoLabelsClearTheNodeCircles(t *testing.T) {
	// The real layout constants (see handleTopology): a spoke's captions must
	// not overlap the spoke's own circle (radius 30, stroke 5).
	const radius, nodeR, strokeHalf = 270.0, 36.0, 2.5
	const labelGap, lineGap = 66.0, 16.0
	const rate = "↓ 999.9 MiB/s ↑ 999.9 MiB/s"

	boxDist := func(x0, y0, x1, y1, px, py float64) float64 {
		dx := math.Max(math.Max(x0-px, 0), px-x1)
		dy := math.Max(math.Max(y0-py, 0), py-y1)
		return math.Hypot(dx, dy)
	}

	for n := 1; n <= 8; n++ {
		for i := 0; i < n; i++ {
			angle := -math.Pi/2 + float64(i)*(2*math.Pi/float64(n))
			ux, uy := math.Cos(angle), math.Sin(angle)
			x, y := 500+radius*ux, 500+radius*uy
			nx, ny, ax, ay, rx, ry, anchor := topoLabelPositions(x, y, ux, uy, labelGap, lineGap)
			for _, cap := range []struct {
				name    string
				lx, ly  float64
				w, font float64
			}{
				{"name", nx, ny, float64(len("Branch UDM")) * 7, 12},
				{"addr", ax, ay, float64(len("172.16.129.1")) * 7, 10},
				{"rate", rx, ry, float64(len(rate)) * 7, 10},
			} {
				x0, x1 := cap.lx, cap.lx+cap.w
				switch anchor {
				case "end":
					x0, x1 = cap.lx-cap.w, cap.lx
				case "middle":
					x0, x1 = cap.lx-cap.w/2, cap.lx+cap.w/2
				}
				y0, y1 := cap.ly-cap.font/2, cap.ly+cap.font/2
				if d := boxDist(x0, y0, x1, y1, x, y); d < nodeR+strokeHalf {
					t.Errorf("n=%d spoke %d: %s caption comes within %.1f of the node circle (want ≥ %.1f)",
						n, i, cap.name, d, nodeR+strokeHalf)
				}
			}
		}
	}
}

func TestTopoLabelPositions_SitOutsideTheHubLine(t *testing.T) {
	const x, y, gap, lineGap = 100.0, 50.0, 32.0, 16.0
	cases := []struct {
		name       string
		ux, uy     float64
		wantAnchor string
	}{
		{"top", 0, -1, "middle"},
		{"bottom", 0, 1, "middle"},
		{"right", 1, 0, "start"},
		{"left", -1, 0, "end"},
		{"upper-right", 0.866, -0.5, "start"},
		{"upper-left", -0.866, -0.5, "end"},
		{"lower-right", 0.707, 0.707, "middle"},
		{"lower-left", -0.707, 0.707, "middle"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nameX, nameY, addrX, addrY, rateX, rateY, anchor := topoLabelPositions(x, y, tc.ux, tc.uy, gap, lineGap)
			if anchor != tc.wantAnchor {
				t.Errorf("anchor = %q, want %q", anchor, tc.wantAnchor)
			}
			// A caption is safe only if it projects strictly outward of the
			// node along the hub->node direction, that's what guarantees it
			// can't sit on the connecting line.
			for _, p := range [][2]float64{{nameX, nameY}, {addrX, addrY}, {rateX, rateY}} {
				if proj := (p[0]-x)*tc.ux + (p[1]-y)*tc.uy; proj <= 0 {
					t.Errorf("caption point (%.1f,%.1f) is not outward of the node (projection %.2f)", p[0], p[1], proj)
				}
			}
		})
	}
}

func TestMonitoringPagesPollThroughput(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	for _, path := range []string{"/", "/topology", "/sites"} {
		rec := httptest.NewRecorder()
		srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status %d, want 200", path, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `data-throughput-poll-ms="2000"`) {
			t.Errorf("GET %s: missing throughput poll marker; got:\n%s", path, rec.Body.String())
		}
	}

	// The site page carries the config text, so it stays manual: polling
	// only the rate would be fine, but the page has no live rate row when
	// stats are unavailable, and a partial update is not needed there.
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /sites/site-a/wgconf: status %d, want 200", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "data-throughput-poll-ms") {
		t.Errorf("site config page must not poll; got:\n%s", rec.Body.String())
	}
}

func TestThroughputEndpointReturnsJSON(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	var calls int
	srv.WGStatsRunner = func(context.Context, string) (string, error) {
		calls++
		rx := 1048576
		if calls > 1 {
			rx += 1048576
		}
		return fmt.Sprintf("hubPriv==\thubPub==\t51820\toff\n"+
			"site-a-pub\t(none)\t203.0.113.9:51820\t10.100.0.2/32\t1700000000\t%d\t%d\t25\n", rx, rx), nil
	}

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/throughput", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body:\n%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}

	var got struct {
		Total struct {
			Known bool   `json:"known"`
			Rx    string `json:"rx"`
		} `json:"total"`
		Sites map[string]struct {
			Known bool   `json:"known"`
			Rx    string `json:"rx"`
		} `json:"sites"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decoding response: %v; body:\n%s", err, rec.Body.String())
	}
	if !got.Total.Known || got.Total.Rx == "" {
		t.Errorf("total = %+v, want a known rate", got.Total)
	}
	site, ok := got.Sites["site-a"]
	if !ok || !site.Known || site.Rx == "" {
		t.Errorf("sites[site-a] = %+v (present %v), want a known rate", site, ok)
	}
}

func TestTopology_ShowsHubThroughput(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	var calls int
	srv.WGStatsRunner = func(context.Context, string) (string, error) {
		calls++
		rx := 1048576
		if calls > 1 {
			rx += 1048576
		}
		return fmt.Sprintf("hubPriv==\thubPub==\t51820\toff\n"+
			"site-a-pub\t(none)\t203.0.113.9:51820\t10.100.0.2/32\t1700000000\t%d\t0\t25\n", rx), nil
	}

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/topology", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "Hub throughput") {
		t.Errorf("expected hub throughput on the topology page; got:\n%s", body)
	}
	// Per-spoke throughput now lives in the info panel beside the map (it was
	// the widest thing on the map, so it moved off it); the map itself shows
	// only static captions.
	if !strings.Contains(body, "Tunnel throughput") || !strings.Contains(body, "↓") {
		t.Errorf("expected per-spoke throughput in the info panel; got:\n%s", body)
	}
	if strings.Contains(body, `class="site-address">↓`) {
		t.Errorf("throughput captions should no longer be on the map itself; got:\n%s", body)
	}
}

func TestWGConf_ShowsLiveStatsErrorWithoutFailingThePage(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	srv.WGStatsRunner = func(context.Context, string) (string, error) {
		return "", errors.New("wg: command not found")
	}

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (a live-stats failure shouldn't break the page)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "wg: command not found") {
		t.Errorf("expected the live-stats error to be shown; got:\n%s", rec.Body.String())
	}
}

func TestWGConf_NoLiveSectionWhenRunnerUnset(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil) // WGStatsRunner left nil, as most tests do
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))
	if strings.Contains(rec.Body.String(), "Live tunnel status") {
		t.Error("did not expect a live tunnel section when WGStatsRunner is unset")
	}
}

func TestWGConf_NoLiveSectionForTheHubSiteItself(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	called := false
	srv.WGStatsRunner = func(context.Context, string) (string, error) {
		called = true
		return "", nil
	}

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/hub/wgconf", nil))
	if called {
		t.Error("WGStatsRunner should not be called for the hub site itself, only spokes have a peer entry")
	}
	if strings.Contains(rec.Body.String(), "Live tunnel status") {
		t.Error("did not expect a live tunnel section on the hub's own detail page")
	}
}

func TestWGConf_RendersHubServerConfig(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("hub").WireGuard.PrivateKey = "hub-priv"
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/hub/wgconf", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"PrivateKey = hub-priv", "PublicKey = site-a-pub", "[Peer]"} {
		if !strings.Contains(body, want) {
			t.Errorf("expected the hub's server config to contain %q; got:\n%s", want, body)
		}
	}
	if !strings.Contains(body, `href="/sites/hub/wgconf/download"`) {
		t.Errorf("expected a download link on the hub's page too; got:\n%s", body)
	}
}

func TestWGConfDownload_ServesHubServerConfig(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("hub").WireGuard.PrivateKey = "hub-priv"
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/hub/wgconf/download", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Disposition"); got != `attachment; filename="hub.conf"` {
		t.Errorf("Content-Disposition = %q", got)
	}
	if !strings.Contains(rec.Body.String(), "PrivateKey = hub-priv") {
		t.Errorf("expected the downloaded file to contain the hub's server config; got:\n%s", rec.Body.String())
	}
}

func TestWGConf_ShowsReachableSubnetsFromOtherSites(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, site.Site{
		ID: "site-b", Name: "Site B", Role: site.RoleSpoke, UniFiSiteID: "default",
		LANSubnets: []string{"10.0.2.0/24"},
		WireGuard:  site.WireGuardConfig{PublicKey: "site-b-pub", OverlayIP: "10.100.0.3/32"},
	})
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))

	body := rec.Body.String()
	if !strings.Contains(body, "10.0.2.0/24") || !strings.Contains(body, "Site B") {
		t.Errorf("expected site-b's subnet to be listed as reachable from site-a; got:\n%s", body)
	}
}

func TestSyncSite_RedirectsBackToReturnPath(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)

	req := httptest.NewRequest(http.MethodPost, "/sites/site-a/sync", strings.NewReader("return=%2Fsites%2Fsite-a%2Fwgconf"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if got := rec.Header().Get("Location"); got != "/sites/site-a/wgconf" {
		t.Errorf("Location = %q, want /sites/site-a/wgconf", got)
	}
}

func TestSyncSite_RejectsUnsafeReturnPath(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)

	req := httptest.NewRequest(http.MethodPost, "/sites/site-a/sync", strings.NewReader("return=%2F%2Fevil.example.com"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if got := rec.Header().Get("Location"); got != "/" {
		t.Errorf("Location = %q, want / (protocol-relative return values must be rejected)", got)
	}
}

func TestWGConfDownload_ServesFileWithCorrectHeaders(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf/download", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Disposition"); got != `attachment; filename="site-a.conf"` {
		t.Errorf("Content-Disposition = %q, want an attachment named site-a.conf", got)
	}
	if !strings.Contains(rec.Body.String(), "PrivateKey = site-a-priv") {
		t.Errorf("expected the downloaded file to contain the generated config; got:\n%s", rec.Body.String())
	}
}

func TestWGConfDownload_UnprocessableWhenGenerationFails(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("hub").WireGuard.AdvertisedEndpoint = ""
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf/download", nil))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", rec.Code)
	}
}

func TestWGConfDownload_NotFoundForUnknownSite(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/nope/wgconf/download", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestWGConf_ShowsErrorWhenHubIncomplete(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Find("hub").WireGuard.AdvertisedEndpoint = ""
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (error rendered in-page, not an HTTP error)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "advertised endpoint") {
		t.Errorf("expected an error about the missing advertised endpoint; got:\n%s", rec.Body.String())
	}
}

func TestSettings_NoTopologySelector(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, unwanted := range []string{`id="topology"`, "Save topology", "mesh"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("settings page still contains %q; got:\n%s", unwanted, body)
		}
	}
}

type fakeReporter struct {
	status   orchestrator.Status
	updated  *orchestrator.Config
	disabled bool
	err      error
	retried  int
}

func (f *fakeReporter) Status() orchestrator.Status { return f.status }

func (f *fakeReporter) ReportNow() { f.retried++ }

func (f *fakeReporter) Update(cfg orchestrator.Config) error {
	if f.err != nil {
		return f.err
	}
	f.updated = &cfg
	f.status.Enabled = true
	f.status.Source = orchestrator.SourceUI
	f.status.Endpoint = cfg.Endpoint
	f.status.Interval = cfg.Interval
	f.status.HTTPPolicy = cfg.HTTPPolicy
	f.status.CAFile = cfg.CAFile
	if cfg.Key != "" {
		f.status.KeySet = true
	}
	return nil
}

func (f *fakeReporter) Disable() error {
	if f.err != nil {
		return f.err
	}
	f.disabled = true
	f.status.Enabled = false
	f.status.KeySet = false
	return nil
}

func TestSettings_ShowsReporterForm(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	srv.Reporter = &fakeReporter{status: orchestrator.Status{
		Enabled:  true,
		Source:   orchestrator.SourceUI,
		Endpoint: "https://orchestrator.example/api/v1/report",
		Interval: 30 * time.Second,
		KeySet:   true,
	}}

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Orchestrator reporter",
		`action="/settings/reporter"`,
		"https://orchestrator.example/api/v1/report",
		"leave blank to keep the current key",
		`type="password"`,
		`name="enabled" checked`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page missing %q; got:\n%s", want, body)
		}
	}
	if strings.Contains(body, "Configured by the service environment") {
		t.Errorf("UI-managed reporter should not render the environment notice")
	}
}

func TestSettings_ReporterReadOnlyEnvironment(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	srv.Reporter = &fakeReporter{status: orchestrator.Status{
		Enabled:  true,
		Source:   orchestrator.SourceEnvironment,
		Endpoint: "https://orchestrator.example/api/v1/report",
		Interval: 30 * time.Second,
		KeySet:   true,
		ReadOnly: true,
	}}

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/settings", nil))
	body := rec.Body.String()
	for _, want := range []string{
		"Configured by the service environment",
		"DIYSDWAN_ORCHESTRATOR_*",
		"https://orchestrator.example/api/v1/report",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("read-only settings page missing %q; got:\n%s", want, body)
		}
	}
	if strings.Contains(body, `action="/settings/reporter"`) {
		t.Errorf("environment-managed reporter must not render the edit form")
	}
}

func TestSettings_UpdatesReporter(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	fake := &fakeReporter{}
	srv.Reporter = fake
	const key = "diyo_secret_value"

	form := url.Values{
		"enabled":  {"on"},
		"endpoint": {"https://orchestrator.example/api/v1/report"},
		"interval": {"45"},
		"caFile":   {"/tmp/orchestrator-ca.pem"},
		"key":      {key},
	}
	req := httptest.NewRequest(http.MethodPost, "/settings/reporter", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body:\n%s", rec.Code, rec.Body.String())
	}
	if fake.updated == nil {
		t.Fatal("reporter Update was not called")
	}
	if fake.updated.Key != key {
		t.Error("reporter received the wrong key")
	}
	if fake.updated.Endpoint != "https://orchestrator.example/api/v1/report" {
		t.Errorf("endpoint = %q", fake.updated.Endpoint)
	}
	if fake.updated.Interval != 45*time.Second {
		t.Errorf("interval = %s, want 45s", fake.updated.Interval)
	}
	if fake.updated.CAFile != "/tmp/orchestrator-ca.pem" {
		t.Errorf("CA file = %q", fake.updated.CAFile)
	}
	if strings.Contains(rec.Body.String(), key) {
		t.Errorf("response echoed the report key")
	}
}

func TestSettings_AdoptsTokenAndSavesBothKeys(t *testing.T) {
	enroll := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/enroll" {
			t.Errorf("path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{
			"schema":"diy.enroll/v1",
			"project":{"id":"p1","name":"sdwan","kind":"diy-sdwan"},
			"report_endpoint":"` + "http://" + r.Host + `/api/v1/report",
			"report_key":"diyo_report",
			"control_key":"diyo_control",
			"interval_seconds":15
		}`))
	}))
	defer enroll.Close()

	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	fake := &fakeReporter{}
	srv.Reporter = fake
	srv.ControlKeyPath = filepath.Join(t.TempDir(), "control.json")
	ctl := &fakeControl{}
	srv.Control = ctl

	form := url.Values{
		"endpoint":  {enroll.URL + "/api/v1/report"},
		"token":     {"diyoe_test_token"},
		"allowHTTP": {"private"},
	}
	rec := postSettings(t, srv, "/settings/adopt", form)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, body:\n%s", rec.Code, rec.Body.String())
	}
	if fake.updated == nil || fake.updated.Key != "diyo_report" ||
		fake.updated.Endpoint != enroll.URL+"/api/v1/report" ||
		fake.updated.Interval != 15*time.Second {
		t.Fatalf("updated reporter = %+v", fake.updated)
	}
	key, err := control.LoadKeyFile(srv.ControlKeyPath)
	if err != nil || key != "diyo_control" {
		t.Fatalf("control key = %q, err = %v", key, err)
	}
	if len(ctl.calls) != 1 {
		t.Fatalf("control loop reconfigured %d times, want 1", len(ctl.calls))
	}
}

func TestSettings_AdoptReconfiguresControlWhenKeySaveFails(t *testing.T) {
	enroll := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{
			"schema":"diy.enroll/v1",
			"project":{"id":"p1","name":"sdwan","kind":"diy-sdwan"},
			"report_endpoint":"` + "http://" + r.Host + `/api/v1/report",
			"report_key":"diyo_report",
			"control_key":"diyo_control",
			"interval_seconds":15
		}`))
	}))
	defer enroll.Close()

	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	fake := &fakeReporter{}
	srv.Reporter = fake
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.ControlKeyPath = filepath.Join(blocker, "control.json")
	ctl := &fakeControl{}
	srv.Control = ctl

	form := url.Values{
		"endpoint":  {enroll.URL + "/api/v1/report"},
		"token":     {"diyoe_test_token"},
		"allowHTTP": {"private"},
	}
	rec := postSettings(t, srv, "/settings/adopt", form)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body:\n%s", rec.Code, rec.Body.String())
	}
	if fake.updated == nil || fake.updated.Endpoint != enroll.URL+"/api/v1/report" {
		t.Fatalf("reporter was not updated: %+v", fake.updated)
	}
	if len(ctl.calls) != 1 {
		t.Fatalf("control loop reconfigured %d times after a failed key save, want 1", len(ctl.calls))
	}
}

func TestSettings_ReporterPassesHTTPPolicy(t *testing.T) {
	post := func(srv *Server, allow string) *httptest.ResponseRecorder {
		form := url.Values{
			"enabled":   {"on"},
			"endpoint":  {"http://10.100.0.2:8080/api/v1/report"},
			"key":       {"diyo_k"},
			"allowHTTP": {allow},
		}
		req := httptest.NewRequest(http.MethodPost, "/settings/reporter", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.Routes().ServeHTTP(rec, req)
		return rec
	}

	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	fake := &fakeReporter{}
	srv.Reporter = fake
	if rec := post(srv, "private"); rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if fake.updated == nil || fake.updated.HTTPPolicy != orchestrator.HTTPPrivate {
		t.Fatalf("reporter got %+v, want the private http policy", fake.updated)
	}

	fake.updated = nil
	rec := post(srv, "sometimes")
	if fake.updated != nil {
		t.Fatal("an unknown http policy reached the reporter")
	}
	if !strings.Contains(rec.Body.String(), "unknown http policy") {
		t.Errorf("expected an unknown-policy error on the page")
	}
}

func TestSettings_DisablesReporter(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	fake := &fakeReporter{status: orchestrator.Status{Enabled: true, KeySet: true}}
	srv.Reporter = fake

	req := httptest.NewRequest(http.MethodPost, "/settings/reporter", strings.NewReader(url.Values{}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if !fake.disabled {
		t.Error("reporter Disable was not called")
	}
}

func TestSettings_ReporterErrorDoesNotEchoKey(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	fake := &fakeReporter{err: errors.New("key is required")}
	srv.Reporter = fake
	const key = "diyo_secret_value"

	form := url.Values{
		"enabled":  {"on"},
		"endpoint": {"https://orchestrator.example/api/v1/report"},
		"interval": {"30"},
		"key":      {key},
	}
	req := httptest.NewRequest(http.MethodPost, "/settings/reporter", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (re-rendered)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "key is required") {
		t.Errorf("expected the validation error; got:\n%s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), key) {
		t.Errorf("error page echoed the report key")
	}
}

func TestSettings_SavesControlKey(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	srv.ControlKeyPath = filepath.Join(t.TempDir(), "control.json")
	srv.Reporter = &fakeReporter{status: orchestrator.Status{
		Enabled: true, Endpoint: "https://orchestrator.example/api/v1/report",
	}}
	form := url.Values{"controlKey": {"diyo_test_key"}}
	req := httptest.NewRequest(http.MethodPost, "/settings/control", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	key, err := control.LoadKeyFile(srv.ControlKeyPath)
	if err != nil || key != "diyo_test_key" {
		t.Fatalf("stored key = %q, %v", key, err)
	}

	page := httptest.NewRecorder()
	srv.Routes().ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/settings", nil))
	body := page.Body.String()
	if !strings.Contains(body, "Orchestrator control") || !strings.Contains(body, "clear control key") {
		t.Errorf("settings page is missing the control key form")
	}
}

func TestSettings_HidesReporterWhenNotWired(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if strings.Contains(rec.Body.String(), "Orchestrator reporter") {
		t.Errorf("reporter section should be absent when not wired; got:\n%s", rec.Body.String())
	}
}

func TestTopology_RendersStarForHubAndSpoke(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/topology", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"<svg", "node-hub", "Site A", "10.0.0.9", `href="/sites/site-a/wgconf"`} {
		if !strings.Contains(body, want) {
			t.Errorf("topology page missing %q; got:\n%s", want, body)
		}
	}
}

func TestTopology_SyncedCardCountsSpokesOutOfTotal(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/topology", nil))
	body := rec.Body.String()
	if strings.Contains(body, "spokes plus hub") || strings.Contains(body, `<div class="k">Sites</div>`) {
		t.Errorf("overview should not render the Sites KPI card; got:\n%s", body)
	}
	if !strings.Contains(body, "0 out of 1") {
		t.Errorf("Synced card should show 0 out of 1 before any sync; got:\n%s", body)
	}

	srv.Status.Record("site-a", nil) // simulate a successful sync
	rec = httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/topology", nil))
	if !strings.Contains(rec.Body.String(), "1 out of 1") {
		t.Errorf("Synced card should show 1 out of 1 after the only spoke syncs; got:\n%s", rec.Body.String())
	}
}

func TestTopology_UnknownStatusBeforeAnySync(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/topology", nil))

	if !strings.Contains(rec.Body.String(), "node-unknown") {
		t.Errorf("expected an unknown-status node before any sync has run; got:\n%s", rec.Body.String())
	}
}

func TestTopology_ReflectsSyncStatusColor(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	srv.Status.Record("site-a", nil) // simulate a successful sync

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/topology", nil))
	if !strings.Contains(rec.Body.String(), "node-ok") {
		t.Errorf("expected an ok-status node after a successful sync; got:\n%s", rec.Body.String())
	}

	srv.Status.Record("site-a", errFake) // now simulate a failure
	rec = httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/topology", nil))
	if !strings.Contains(rec.Body.String(), "node-fail") {
		t.Errorf("expected a fail-status node after a failed sync; got:\n%s", rec.Body.String())
	}
}

func TestTopology_UnsupportedForMeshTopology(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Topology = site.TopologyMesh
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/topology", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (message rendered in-page, not an HTTP error)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "needs hub-and-spoke topology") {
		t.Errorf("expected a message explaining star view needs hub-and-spoke; got:\n%s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "<svg") {
		t.Errorf("should not render the graph at all for mesh topology; got:\n%s", rec.Body.String())
	}
}

func TestTopology_NoHubYet(t *testing.T) {
	inv := &site.Inventory{Topology: site.TopologyHubSpoke, OverlayCIDR: site.DefaultOverlayCIDR}
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/topology", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "No hub site yet") {
		t.Errorf("expected a no-hub message; got:\n%s", rec.Body.String())
	}
}

func TestRender_ShowsHubEndpointDriftBanner(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	srv.EndpointDrift = endpointwatch.NewTracker()
	srv.EndpointDrift.Set(endpointwatch.Status{
		Checked: true, Stale: true, Advertised: "203.0.113.5", Current: "198.51.100.9",
	})

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rec.Body.String()
	for _, want := range []string{"Hub endpoint drifted", "203.0.113.5", "198.51.100.9"} {
		if !strings.Contains(body, want) {
			t.Errorf("expected the drift banner to mention %q; got:\n%s", want, body)
		}
	}
}

func TestRender_NoBannerWhenEndpointNotStale(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	srv.EndpointDrift = endpointwatch.NewTracker()
	srv.EndpointDrift.Set(endpointwatch.Status{Checked: true, Stale: false, Advertised: "203.0.113.5", Current: "203.0.113.5"})

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if strings.Contains(rec.Body.String(), "Hub endpoint drifted") {
		t.Error("did not expect a drift banner when the endpoint is not stale")
	}
}

func TestRender_NoBannerWhenEndpointDriftUnset(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil) // EndpointDrift left nil, as most tests do
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (nil EndpointDrift must not panic render)", rec.Code)
	}
}

var errFake = &fakeSyncError{}

type fakeSyncError struct{}

func (*fakeSyncError) Error() string { return "simulated console unreachable" }

func TestPinCert_StoresFingerprintAndRedirects(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil)
	srv.PinCert = func(context.Context, string) (string, error) { return "AA:BB:CC", nil }

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/sites/site-a/pin-cert", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); loc != "/sites/site-a/wgconf" {
		t.Errorf("Location = %q, want /sites/site-a/wgconf", loc)
	}

	inv, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := inv.Find("site-a").ConsoleCertFingerprint; got != "AA:BB:CC" {
		t.Errorf("ConsoleCertFingerprint = %q, want AA:BB:CC", got)
	}
}

func TestPinCert_FailureShowsErrorOnTheSitePage(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	srv.PinCert = func(context.Context, string) (string, error) { return "", errors.New("dial tcp: refused") }

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/sites/site-a/pin-cert", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.Contains(loc, "cert_error=") {
		t.Fatalf("Location = %q, want a cert_error redirect", loc)
	}

	rec = httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, loc, nil))
	if !strings.Contains(rec.Body.String(), "dial tcp: refused") {
		t.Errorf("expected the pin error on the site page; got:\n%s", rec.Body.String())
	}
}

func TestPinCert_UnavailableWithoutFetcher(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil) // PinCert left nil
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/sites/site-a/pin-cert", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}

func TestWGConf_ShowsPinButtonForSpokesOnly(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/wgconf", nil))
	if !strings.Contains(rec.Body.String(), `action="/sites/site-a/pin-cert"`) {
		t.Errorf("expected a pin button on the spoke page; got:\n%s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/hub/wgconf", nil))
	if strings.Contains(rec.Body.String(), "pin-cert") {
		t.Error("did not expect a pin button on the hub's page")
	}
}

func TestDeleteConfirmForm_RendersAndAsksForTypedConfirmation(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/site-a/delete", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"site-a", `name="confirm"`, "Delete"} {
		if !strings.Contains(body, want) {
			t.Errorf("delete confirmation page missing %q; got:\n%s", want, body)
		}
	}
}

func TestDeleteConfirmForm_RejectsTheHub(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/hub/delete", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for the hub", rec.Code)
	}
}

func TestDeleteSite_WrongConfirmationDoesNotDelete(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil)

	form := url.Values{"confirm": {"delete"}} // wrong case, must be exact
	req := httptest.NewRequest(http.MethodPost, "/sites/site-a/delete", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (re-rendered confirmation with an error)", rec.Code)
	}
	inv, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if inv.Find("site-a") == nil {
		t.Error("site-a must not be deleted unless the confirmation word matches exactly")
	}
}

func TestDashboard_HubCardOmitsNeverSynced(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites", nil))

	// Only the unsynced spoke shows it; the hub is skipped by sync entirely.
	if n := strings.Count(rec.Body.String(), "never synced"); n != 1 {
		t.Errorf("expected 'never synced' once (the spoke), found %d occurrences", n)
	}
}

func TestDashboard_AllCardActionsAreButtons(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`class="btn" href="/sites/site-a/wgconf"`,
		`class="btn danger" href="/sites/site-a/delete"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard action missing %q; got:\n%s", want, body)
		}
	}
	// One Manage button replaces the separate Details and Edit pair.
	if strings.Contains(body, `href="/sites/site-a/edit"`) {
		t.Errorf("dashboard should not link to a separate edit page; got:\n%s", body)
	}
}

func TestDashboard_HubCardSpansTheGrid(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites", nil))
	if body := rec.Body.String(); !strings.Contains(body, `class="site-card hub-card"`) {
		t.Errorf("the hub should render with the full-width hub-card class; got:\n%s", body)
	}
}

// fullInventory builds an inventory where every site has the credentials
// ValidateSecrets requires (AddSite generates them), so it can be exported
// and restored standalone.
func fullInventory(t *testing.T) *site.Inventory {
	t.Helper()
	inv := &site.Inventory{Topology: site.TopologyHubSpoke, OverlayCIDR: site.DefaultOverlayCIDR}
	if _, err := inv.AddSite("hub", "Hub", "10.0.0.1", "hub-key", []string{"10.9.0.0/24"}, site.RoleHub); err != nil {
		t.Fatalf("AddSite hub: %v", err)
	}
	if _, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", []string{"10.0.1.0/24"}, site.RoleSpoke); err != nil {
		t.Fatalf("AddSite site-a: %v", err)
	}
	return inv
}

func bundleBytes(t *testing.T, inv *site.Inventory, redact bool) []byte {
	t.Helper()
	data, err := site.NewBundle(inv, redact).Marshal()
	if err != nil {
		t.Fatalf("Marshal bundle: %v", err)
	}
	return data
}

// postImport uploads data as the import form's file field, with the given
// checkbox fields present (any non-empty value means "checked").
func postImport(t *testing.T, srv *Server, data []byte, fields map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	fw, err := w.CreateFormFile("bundle", "bundle.json")
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatalf("writing form file: %v", err)
	}
	for k, v := range fields {
		if err := w.WriteField(k, v); err != nil {
			t.Fatalf("WriteField: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("closing multipart writer: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/import", &body)
	req.Header.Set("Content-Type", w.FormDataContentType())
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	return rec
}

func TestExport_DownloadsParsableBundle(t *testing.T) {
	srv, _ := newTestServer(t, fullInventory(t), nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/export", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Errorf("Content-Disposition = %q, want an attachment download", cd)
	}
	b, err := site.ParseBundle(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("exported body is not a parsable bundle: %v", err)
	}
	if b.Redacted {
		t.Error("plain export should not be redacted")
	}
	if len(b.Inventory.Sites) != 2 {
		t.Errorf("exported %d sites, want 2", len(b.Inventory.Sites))
	}
	if b.Inventory.Find("site-a").APIKey != "key-a" {
		t.Error("plain export dropped the API key")
	}
}

func TestExport_RedactedStripsSecrets(t *testing.T) {
	srv, _ := newTestServer(t, fullInventory(t), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/export?redact=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	b, err := site.ParseBundle(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	if !b.Redacted {
		t.Fatal("?redact=1 bundle is not marked redacted")
	}
	if got := b.Inventory.Find("site-a").APIKey; got != "" {
		t.Errorf("redacted export still carries an API key (%q)", got)
	}
}

func TestImport_ReplacesInventoryWithForce(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil)
	replacement := fullInventory(t) // hub + site-a, but with real credentials

	rec := postImport(t, srv, bundleBytes(t, replacement, false), map[string]string{"force": "on"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body:\n%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Inventory replaced") {
		t.Errorf("expected a replacement confirmation, got:\n%s", rec.Body.String())
	}
	got, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got.Sites) != 2 || got.Find("site-a").APIKey != "key-a" {
		t.Errorf("restored inventory = %+v, want the bundle's contents", got.Sites)
	}
}

func TestImport_RefusesNonEmptyWithoutForce(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil)
	replacement := fullInventory(t)

	rec := postImport(t, srv, bundleBytes(t, replacement, false), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (re-rendered with an error)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "replace anyway") {
		t.Errorf("expected the form to ask for confirmation, got:\n%s", rec.Body.String())
	}
	got, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got.Sites) != 2 || got.Find("site-a").WireGuard.PrivateKey != "site-a-priv" {
		t.Error("a refused import must not have changed the inventory")
	}
}

func TestImport_MergeAddsNewSite(t *testing.T) {
	srv, path := newTestServer(t, fullInventory(t), nil)

	src := fullInventory(t)
	if _, err := src.AddSite("site-b", "Site B", "10.0.0.3", "key-b", []string{"10.0.2.0/24"}, site.RoleSpoke); err != nil {
		t.Fatalf("AddSite site-b: %v", err)
	}

	rec := postImport(t, srv, bundleBytes(t, src, false), map[string]string{"merge": "on"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body:\n%s", rec.Code, rec.Body.String())
	}
	got, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Find("site-b") == nil {
		t.Error("merge did not add site-b")
	}
	if got.Find("site-a").APIKey != "key-a" {
		t.Error("merge clobbered an existing site without -overwrite")
	}
}

func TestImport_RedactedCannotReplace(t *testing.T) {
	srv, path := newTestServer(t, hubSpokeInventory(), nil)
	// A redacted bundle can't stand alone; attempt a replace.
	rec := postImport(t, srv, bundleBytes(t, fullInventory(t), true), map[string]string{"force": "on"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (re-rendered with an error)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "redacted") {
		t.Errorf("expected the redacted-replace error, got:\n%s", rec.Body.String())
	}
	got, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Find("site-a").WireGuard.PrivateKey != "site-a-priv" {
		t.Error("a rejected redacted replace changed the inventory")
	}
}

func TestImport_RejectsUnparsableUpload(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := postImport(t, srv, []byte("not a bundle"), map[string]string{"force": "on"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (re-rendered with an error)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "parsing bundle") {
		t.Errorf("expected a parse error on the page, got:\n%s", rec.Body.String())
	}
}

func TestSettings_ShowsBackupAndRestoreLinks(t *testing.T) {
	srv, _ := newTestServer(t, fullInventory(t), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/settings", nil))
	body := rec.Body.String()
	for _, want := range []string{`href="/export"`, `href="/export?redact=1"`, `href="/import"`} {
		if !strings.Contains(body, want) {
			t.Errorf("settings missing %q; got:\n%s", want, body)
		}
	}
}

func fritzboxSite() site.Site {
	return site.Site{
		ID: "box1", Name: "Box 1", Role: site.RoleSpoke, Kind: site.KindFritzbox,
		LANSubnets: []string{"192.168.178.0/24"},
		WireGuard:  site.WireGuardConfig{PrivateKey: "box1-priv", PublicKey: "box1-pub"},
		Fritzbox:   &site.Fritzbox{LANAddress: "192.168.178.1"},
	}
}

func TestNewSiteForm_HasKindSelector(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/new", nil))
	body := rec.Body.String()
	for _, want := range []string{`name="kind"`, `value="fritzbox"`, `name="lanAddress"`} {
		if !strings.Contains(body, want) {
			t.Errorf("add-site form missing %q; got:\n%s", want, body)
		}
	}
}

func TestCreateSite_FritzboxPersists(t *testing.T) {
	srv, path := newTestServer(t, &site.Inventory{Topology: site.TopologyMesh, OverlayCIDR: site.DefaultOverlayCIDR}, nil)

	form := url.Values{
		"id": {"box1"}, "name": {"Box 1"}, "kind": {"fritzbox"},
		"lanCIDR": {"192.168.178.0/24"}, "lanAddress": {"192.168.178.1"},
	}
	req := httptest.NewRequest(http.MethodPost, "/sites/new", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body: %s", rec.Code, rec.Body.String())
	}
	inv, err := site.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	box := inv.Find("box1")
	if box == nil || !box.IsFritzbox() {
		t.Fatalf("expected a persisted FRITZ!Box site, got %+v", box)
	}
	if box.Fritzbox.LANAddress != "192.168.178.1" {
		t.Errorf("LAN address = %q, want 192.168.178.1", box.Fritzbox.LANAddress)
	}
}

func TestWGConf_FritzboxPageAndConfig(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, fritzboxSite())
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites/box1/wgconf", nil))
	body := rec.Body.String()
	for _, want := range []string{
		"Address = 192.168.178.1/24",
		"DNS = fritz.box",
		"FRITZ!Box LAN address",
		"Import this into box1",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("FRITZ!Box detail page missing %q; got:\n%s", want, body)
		}
	}
	// Console-only affordances must not appear for a FRITZ!Box.
	if strings.Contains(body, "pin-cert") {
		t.Errorf("did not expect a console pin button on a FRITZ!Box page; got:\n%s", body)
	}
	if strings.Contains(body, "sync now") {
		t.Errorf("did not expect a sync button on a FRITZ!Box page; got:\n%s", body)
	}
}

func TestDashboard_FritzboxCard(t *testing.T) {
	inv := hubSpokeInventory()
	inv.Sites = append(inv.Sites, fritzboxSite())
	srv, _ := newTestServer(t, inv, nil)

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sites", nil))
	body := rec.Body.String()
	for _, want := range []string{"fritzbox", "AVM FRITZ!Box", "192.168.178.1"} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard FRITZ!Box card missing %q; got:\n%s", want, body)
		}
	}
}

func TestRedirectTarget_RejectsOffSiteTargets(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "/"},
		{"/sites", "/sites"},
		{"/sites?x=1", "/sites?x=1"},
		{"//evil.example", "/"},
		{"https://evil.example", "/"},
		{"http://evil.example", "/"},
		{`/\evil.example`, "/"},
		{"/%5Cevil.example", "/"},
		{"javascript:alert(1)", "/"},
	}
	for _, tc := range cases {
		form := url.Values{"return": {tc.in}}
		r := httptest.NewRequest(http.MethodPost, "/theme", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if got := redirectTarget(r); got != tc.want {
			t.Errorf("redirectTarget(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRender_IncludesSessionCSRFToken(t *testing.T) {
	inv := hubSpokeInventory()
	srv, _ := newTestServer(t, inv, nil)

	session := websession.Session{Subject: "admin", CSRF: "csrf-123", Expiry: time.Now().Add(time.Hour)}
	req := httptest.NewRequest(http.MethodGet, "/sites", nil)
	req = req.WithContext(websession.WithSession(req.Context(), session))
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	if !strings.Contains(rec.Body.String(), `name="csrf_token" value="csrf-123"`) {
		t.Errorf("rendered page is missing the session CSRF token; got:\n%s", rec.Body.String())
	}
}

type fakeControl struct {
	calls []orchestrator.Status
	loop  control.LoopStatus
}

func (f *fakeControl) Reconfigure(st orchestrator.Status) error {
	f.calls = append(f.calls, st)
	return nil
}

func (f *fakeControl) Status() control.LoopStatus { return f.loop }

func postSettings(t *testing.T, srv *Server, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	return rec
}

func TestSettings_RefusesControlKeyTheLoopCannotUse(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	srv.ControlKeyPath = filepath.Join(t.TempDir(), "control.json")
	ctl := &fakeControl{}
	srv.Control = ctl
	// The fake reporter allows what the real one would refuse, standing in
	// for a reporter configured before the http policy existed.
	srv.Reporter = &fakeReporter{status: orchestrator.Status{
		Enabled: true, Endpoint: "http://orchestrator.example/api/v1/report",
	}}
	rec := postSettings(t, srv, "/settings/control", url.Values{"controlKey": {"diyo_test_key"}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "https") {
		t.Fatalf("status = %d, want the settings page with the scheme error; body:\n%s", rec.Code, rec.Body.String())
	}
	if key, _ := control.LoadKeyFile(srv.ControlKeyPath); key != "" {
		t.Fatalf("unusable key was stored: %q", key)
	}
	if len(ctl.calls) != 0 {
		t.Fatalf("control loop reconfigured after a refused key")
	}
}

func TestSettings_ReconfiguresControlLoop(t *testing.T) {
	srv, _ := newTestServer(t, hubSpokeInventory(), nil)
	srv.ControlKeyPath = filepath.Join(t.TempDir(), "control.json")
	ctl := &fakeControl{loop: control.LoopStatus{Error: "control: loop broke"}}
	srv.Control = ctl
	srv.Reporter = &fakeReporter{status: orchestrator.Status{
		Enabled: true, Endpoint: "https://orchestrator.example/api/v1/report",
	}}

	if rec := postSettings(t, srv, "/settings/control", url.Values{"controlKey": {"diyo_test_key"}}); rec.Code != http.StatusFound {
		t.Fatalf("save key: status = %d", rec.Code)
	}
	if rec := postSettings(t, srv, "/settings/reporter", url.Values{
		"enabled": {"1"}, "endpoint": {"https://other.example/api/v1/report"}, "key": {"diyr_x"},
	}); rec.Code != http.StatusFound {
		t.Fatalf("update reporter: status = %d, body:\n%s", rec.Code, rec.Body.String())
	}
	if rec := postSettings(t, srv, "/settings/reporter", url.Values{}); rec.Code != http.StatusFound {
		t.Fatalf("disable reporter: status = %d", rec.Code)
	}
	if rec := postSettings(t, srv, "/settings/control", url.Values{"clear": {"1"}}); rec.Code != http.StatusFound {
		t.Fatalf("clear key: status = %d", rec.Code)
	}
	if len(ctl.calls) != 4 {
		t.Fatalf("control loop reconfigured %d times, want 4", len(ctl.calls))
	}
	if got := ctl.calls[1].Endpoint; got != "https://other.example/api/v1/report" {
		t.Fatalf("reconfigured with endpoint %q, want the new one", got)
	}

	page := httptest.NewRecorder()
	srv.Routes().ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if !strings.Contains(page.Body.String(), "control: loop broke") {
		t.Errorf("settings page does not show the control loop error")
	}
}
