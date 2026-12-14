package unifi

import (
	"context"
	"fmt"
)

// Routing is the legacy REST `routing` resource. No documented Integration
// API equivalent exists, so this is the only way to push a static route.
// Field names and tags follow the go-unifi SDK and are confirmed against a
// real console.
type Routing struct {
	ID     string `json:"_id,omitempty"`
	SiteID string `json:"site_id,omitempty"`

	Enabled              bool   `json:"enabled"`
	Name                 string `json:"name,omitempty"`
	Type                 string `json:"type,omitempty"`              // expect "static-route"
	StaticRouteType      string `json:"static-route_type,omitempty"` // "nexthop-route" | "interface-route" | "blackhole"
	StaticRouteNetwork   string `json:"static-route_network,omitempty"`
	StaticRouteNexthop   string `json:"static-route_nexthop"`
	StaticRouteInterface string `json:"static-route_interface"`
	StaticRouteDistance  int    `json:"static-route_distance,omitempty"`
}

// NexthopRoute builds a Routing for the "route via a specific nexthop
// IP" case, used only for mesh topology (a direct WireGuard peer per
// remote site, each with its own routable overlay IP as nexthop). Never
// used for hub-and-spoke's routes over the WireGuard *client* tunnel to
// the hub, see InterfaceRoute's doc comment for why that specifically
// needs a different route type.
func NexthopRoute(name, destinationCIDR, nexthopIP string) Routing {
	return Routing{
		Enabled:            true,
		Name:               name,
		Type:               "static-route",
		StaticRouteType:    "nexthop-route",
		StaticRouteNetwork: destinationCIDR,
		StaticRouteNexthop: nexthopIP,
	}
}

// InterfaceRoute builds a Routing bound directly to a local interface:
// the correct route type for a WireGuard *client* tunnel. A WireGuard
// interface is point-to-point with no ARP-resolvable nexthop, so a
// "nexthop-route" (naming the hub's overlay IP as gateway) only worked
// opportunistically: UniFi resolves such a
// route's actual interface by matching the nexthop IP at creation time,
// then can silently lose that resolution later on its own reprovisioning
// (observed reverting to routing via the WAN interface with no code
// change on this project's side at all, meaning it can revert again at
// any time). Binding directly to the tunnel's own interface id has no
// such resolution step to lose. The console's own UI, given the choice
// of "Next Hop" / "Interface" / "Black Hole" for a static route, uses
// "Interface" for exactly this WireGuard-client case.
func InterfaceRoute(name, destinationCIDR, interfaceID string) Routing {
	return Routing{
		Enabled:              true,
		Name:                 name,
		Type:                 "static-route",
		StaticRouteType:      "interface-route",
		StaticRouteNetwork:   destinationCIDR,
		StaticRouteInterface: interfaceID,
	}
}

// NetworkClientConf is one entry from the legacy REST `networkconf`
// resource. No documented Integration API equivalent exists for a WireGuard
// client tunnel's own interface object, same as the `routing` resource.
// Only used to resolve
// the interface id InterfaceRoute needs: IPSubnet is the tunnel's own
// local address as configured in its imported `[Interface] Address =`
// line (e.g. "10.100.0.1/32"), which matches a spoke's own
// site.WireGuardConfig.OverlayIP exactly, that's the join key, since
// nothing else on this object (not even its name) is guaranteed stable
// or sdwand-controlled.
type NetworkClientConf struct {
	ID       string `json:"_id"`
	Name     string `json:"name"`
	Purpose  string `json:"purpose"`   // "vpn-client" for a WireGuard client tunnel, among other purposes this project doesn't touch
	VPNType  string `json:"vpn_type"`  // "wireguard-client"
	IPSubnet string `json:"ip_subnet"` // the tunnel's own local address, e.g. "10.100.0.1/32"
	Enabled  bool   `json:"enabled"`
}

// ListNetworkConf reads a site's `networkconf` entries, networks, WAN
// configs, and VPN client/server tunnels alike; callers filter by
// Purpose/VPNType themselves.
func (c *Client) ListNetworkConf(ctx context.Context, siteName string) ([]NetworkClientConf, error) {
	var resp legacyRestEnvelope[NetworkClientConf]
	path := fmt.Sprintf("/proxy/network/api/s/%s/rest/networkconf", siteName)
	err := c.do(ctx, "GET", path, nil, &resp)
	return resp.Data, err
}

type legacyRestEnvelope[T any] struct {
	Data []T `json:"data"`
}

// ListRouting reads all routing entries for a site (legacy REST uses the
// console's own internal site name, e.g. "default", not the Integration
// API's site ID).
func (c *Client) ListRouting(ctx context.Context, siteName string) ([]Routing, error) {
	var resp legacyRestEnvelope[Routing]
	path := fmt.Sprintf("/proxy/network/api/s/%s/rest/routing", siteName)
	err := c.do(ctx, "GET", path, nil, &resp)
	return resp.Data, err
}

// CreateRoute POSTs a new routing entry. Returns the created entry
// (including its assigned _id) as reported back by the console.
func (c *Client) CreateRoute(ctx context.Context, siteName string, r Routing) (Routing, error) {
	var resp legacyRestEnvelope[Routing]
	path := fmt.Sprintf("/proxy/network/api/s/%s/rest/routing", siteName)
	err := c.do(ctx, "POST", path, r, &resp)
	if err != nil || len(resp.Data) == 0 {
		return Routing{}, err
	}
	return resp.Data[0], nil
}

// UpdateRoute PUTs a full replacement of an existing routing entry,
// identified by r.ID (its `_id`, as returned by CreateRoute/ListRouting).
// PUT-by-id is the standard legacy REST update pattern and is confirmed
// against a real console.
func (c *Client) UpdateRoute(ctx context.Context, siteName string, r Routing) (Routing, error) {
	if r.ID == "" {
		return Routing{}, fmt.Errorf("unifi: UpdateRoute requires r.ID to be set")
	}
	var resp legacyRestEnvelope[Routing]
	path := fmt.Sprintf("/proxy/network/api/s/%s/rest/routing/%s", siteName, r.ID)
	err := c.do(ctx, "PUT", path, r, &resp)
	if err != nil || len(resp.Data) == 0 {
		return Routing{}, err
	}
	return resp.Data[0], nil
}

// DeleteRoute removes a routing entry by its `_id`.
func (c *Client) DeleteRoute(ctx context.Context, siteName, id string) error {
	path := fmt.Sprintf("/proxy/network/api/s/%s/rest/routing/%s", siteName, id)
	return c.do(ctx, "DELETE", path, nil, nil)
}
