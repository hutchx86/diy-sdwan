// Package routesync computes and pushes the static routes each spoke
// console needs so its LAN can reach every other site's LAN over the
// WireGuard overlay.
package routesync

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/hutchx86/diy-sdwan/internal/protocol/unifi"
	"github.com/hutchx86/diy-sdwan/internal/site"
)

// managedNamePrefix tags every route this daemon creates, so
// reconciliation only ever touches its own routes, anything a human
// added by hand through the Network app UI is left alone. The value is
// frozen at the pre-rename name: routes already exist on live consoles
// with it, and changing it would orphan them and duplicate every route.
const managedNamePrefix = "orchestrator: "

// lockName keys the per-console lock around every change to managed routes.
const lockName = "routes"

// Client is the subset of *unifi.Client routesync needs, so tests can
// substitute a fake console instead of a real one.
type Client interface {
	ListRouting(ctx context.Context, siteName string) ([]unifi.Routing, error)
	CreateRoute(ctx context.Context, siteName string, r unifi.Routing) (unifi.Routing, error)
	UpdateRoute(ctx context.Context, siteName string, r unifi.Routing) (unifi.Routing, error)
	DeleteRoute(ctx context.Context, siteName, id string) error
	ListNetworkConf(ctx context.Context, siteName string) ([]unifi.NetworkClientConf, error)
}

// ClientFactory builds the Client used to reach a given site. Production
// code points this at unifi.New; tests substitute their own.
type ClientFactory func(s site.Site) Client

// remoteRoute is one (remote site, one of its LAN CIDRs, the nexthop to
// reach it) tuple, the single computation behind both Desired (API push
// objects) and ReachableSubnets (display objects), so the two can never
// disagree about who's actually reachable from whom.
type remoteRoute struct {
	RemoteSiteID   string
	RemoteSiteName string
	CIDR           string
	Nexthop        string
	// Disabled is true when the target site has administratively disabled
	// routes to this remote (see site.Site.DisabledPeers). The route is
	// still generated, so it exists on the console and can be flipped back
	// but pushed with Enabled=false.
	Disabled bool
}

func remoteRoutes(inv *site.Inventory, target site.Site) ([]remoteRoute, error) {
	if target.Role == site.RoleHub {
		return nil, nil
	}

	var hubNexthop string
	if inv.Topology == site.TopologyHubSpoke {
		hub := inv.Hub()
		if hub == nil {
			return nil, fmt.Errorf("routesync: hub-and-spoke topology but no hub site in inventory")
		}
		ip, err := overlayAddr(hub.WireGuard.OverlayIP)
		if err != nil {
			return nil, fmt.Errorf("routesync: hub %q: %w", hub.ID, err)
		}
		hubNexthop = ip
	}

	var out []remoteRoute
	for _, remote := range inv.Sites {
		if remote.ID == target.ID || remote.Role == site.RoleHub {
			continue
		}

		nexthop := hubNexthop
		if inv.Topology == site.TopologyMesh {
			ip, err := overlayAddr(remote.WireGuard.OverlayIP)
			if err != nil {
				return nil, fmt.Errorf("routesync: site %q: %w", remote.ID, err)
			}
			nexthop = ip
		}

		name := remote.Name
		if name == "" {
			name = remote.ID
		}
		for _, cidr := range remote.LANSubnets {
			// Reachability is the intersection of the two sites' exposure
			// policies: target must be willing to reach remote's subnet and
			// remote must be willing to be reached by target. A withheld
			// route on target is the actual enforcement point, the
			// destination's firewall stays overlay-wide (see site.Exposure).
			if !target.EgressAllows(remote.ID, cidr) || !remote.IngressAllows(target.ID, cidr) {
				continue
			}
			out = append(out, remoteRoute{
				RemoteSiteID:   remote.ID,
				RemoteSiteName: name,
				CIDR:           cidr,
				Nexthop:        nexthop,
				Disabled:       target.PeerDisabled(remote.ID),
			})
		}
	}
	return out, nil
}

// Desired returns the static routes target needs so its LAN can reach the
// other sites it is allowed to reach. A route requires both target's egress
// and the remote's ingress to allow the subnet. A peer in DisabledPeers
// still gets a route, but with Enabled=false. The hub is never a target; its
// routing lives in wg0.conf.
//
// tunnelInterfaceID is target's WireGuard client tunnel interface. Binding
// routes to it avoids a nexthop, which UniFi can silently lose. Mesh, if
// implemented, would use a nexthop per remote site and ignore it.
func Desired(inv *site.Inventory, target site.Site, tunnelInterfaceID string) ([]unifi.Routing, error) {
	rrs, err := remoteRoutes(inv, target)
	if err != nil {
		return nil, err
	}
	var routes []unifi.Routing
	for _, rr := range rrs {
		// Keyed by (remote site, CIDR), not just remote site, a site can
		// declare more than one LAN subnet, and UniFi's routing resource
		// holds exactly one CIDR per route object. Naming by site ID
		// alone gave every subnet of the same site the identical name;
		// Reconcile's managed map is keyed by name, so the second subnet
		// silently collapsed onto the first on the very next reconcile
		// pass instead of getting its own route, which was confirmed against a
		// console with two LAN subnets.
		name := fmt.Sprintf("%s%s:%s", managedNamePrefix, rr.RemoteSiteID, rr.CIDR)
		var r unifi.Routing
		if inv.Topology == site.TopologyMesh {
			r = unifi.NexthopRoute(name, rr.CIDR, rr.Nexthop)
		} else {
			r = unifi.InterfaceRoute(name, rr.CIDR, tunnelInterfaceID)
		}
		// A manually disabled peer's route is still pushed, just disabled:
		// present on the console, instantly re-enableable, and the alarm in
		// the web UI is driven by the inventory's DisabledPeers, not this
		// route's state.
		if rr.Disabled {
			r.Enabled = false
		}
		routes = append(routes, r)
	}
	return routes, nil
}

// resolveTunnelInterfaceID finds target's own WireGuard client tunnel
// interface object on its console, matching by IPSubnet against target's
// own overlay address, the one field guaranteed to identify it (see
// unifi.NetworkClientConf's doc comment).
func resolveTunnelInterfaceID(ctx context.Context, c Client, target site.Site) (string, error) {
	want, err := overlayAddr(target.WireGuard.OverlayIP)
	if err != nil {
		return "", fmt.Errorf("routesync: %q: %w", target.ID, err)
	}
	confs, err := c.ListNetworkConf(ctx, target.UniFiSiteID)
	if err != nil {
		return "", fmt.Errorf("routesync: listing network configs on %q: %w", target.ID, err)
	}
	for _, nc := range confs {
		if nc.Purpose != "vpn-client" || nc.VPNType != "wireguard-client" {
			continue
		}
		got, err := overlayAddr(nc.IPSubnet)
		if err != nil {
			continue
		}
		if got == want {
			return nc.ID, nil
		}
	}
	return "", fmt.Errorf("routesync: no WireGuard client tunnel interface found on %q matching overlay address %s (has the WireGuard config been imported into this console yet?)", target.ID, want)
}

// ReachableSubnet is one remote site's LAN CIDR that target's tunnel makes
// reachable, for display (e.g. the web UI), not for pushing to a
// console; see Desired for that.
type ReachableSubnet struct {
	SiteID   string
	SiteName string
	CIDR     string
	// Disabled is true when the target site has administratively disabled
	// routes to this subnet's site (site.Site.DisabledPeers), the route
	// exists but is inactive, so display should show it as disabled rather
	// than reachable.
	Disabled bool
}

// ReachableSubnets returns, for display, every remote subnet target's
// tunnel makes reachable, exactly the set Desired would push as routes,
// computed the same way, just without the UniFi API's Routing shape.
// Subnets whose peer target has manually disabled are included with
// Disabled set, rather than omitted, so the UI can show them as disabled.
func ReachableSubnets(inv *site.Inventory, target site.Site) ([]ReachableSubnet, error) {
	rrs, err := remoteRoutes(inv, target)
	if err != nil {
		return nil, err
	}
	var out []ReachableSubnet
	for _, rr := range rrs {
		out = append(out, ReachableSubnet{
			SiteID:   rr.RemoteSiteID,
			SiteName: rr.RemoteSiteName,
			CIDR:     rr.CIDR,
			Disabled: rr.Disabled,
		})
	}
	return out, nil
}

func overlayAddr(overlayIP string) (string, error) {
	ip, _, err := net.ParseCIDR(overlayIP)
	if err != nil {
		return "", fmt.Errorf("no overlay IP assigned yet (%q): %w", overlayIP, err)
	}
	return ip.String(), nil
}

// conflicts returns every subnet conflict blocking target's sync: both
// this sdwand's own inventory data (target's declared LANSubnets
// vs. every other site's) and every *unmanaged* existing route on target's
// own console whose destination network overlaps another site's declared
// LAN. The latter is easy to hit when a console is re-used: it already
// carries static routes to the other sites' LANs, and without this
// distinction each one looked like target itself claimed that subnet (see
// Conflict.ExistingRoute). These are tagged with the offending route's
// name so the surfaced error says the route must be removed first instead
// of implying target owns a subnet it never had.
func conflicts(inv *site.Inventory, target site.Site, existing []unifi.Routing) []site.Conflict {
	out := inv.SubnetConflicts(target.ID, target.LANSubnets)
	for _, r := range existing {
		if strings.HasPrefix(r.Name, managedNamePrefix) || r.StaticRouteNetwork == "" {
			continue
		}
		name := r.Name
		if name == "" {
			name = r.ID
		}
		for _, other := range inv.Sites {
			if other.ID == target.ID {
				continue
			}
			for _, o := range other.LANSubnets {
				if overlap, err := site.SubnetsOverlap(r.StaticRouteNetwork, o); err == nil && overlap {
					out = append(out, site.Conflict{
						SiteID: target.ID, CIDR: r.StaticRouteNetwork,
						OtherSiteID: other.ID, OtherCIDR: o,
						ExistingRoute: name,
					})
				}
			}
		}
	}
	return out
}

// Cleanup deletes (not merely disables, contrast Pause) every route
// this sdwand manages on target's console. For when target itself
// is being removed from the inventory entirely (site.DeleteSite), not
// paused due to a subnet conflict, there's no reason to leave disabled
// routes behind for a site that no longer exists in the inventory at
// all. Best-effort by design: callers (webui's delete-site flow) should
// not block the deletion itself on this succeeding, since the console
// may already be unreachable or decommissioned by the time a site is
// removed.
func Cleanup(ctx context.Context, cf ClientFactory, target site.Site) error {
	defer target.LockSync(lockName)()
	c := cf(target)
	existing, err := c.ListRouting(ctx, target.UniFiSiteID)
	if err != nil {
		return fmt.Errorf("routesync: listing routes on %q: %w", target.ID, err)
	}
	for _, r := range existing {
		if !strings.HasPrefix(r.Name, managedNamePrefix) {
			continue
		}
		if err := c.DeleteRoute(ctx, target.UniFiSiteID, r.ID); err != nil {
			return fmt.Errorf("routesync: deleting route %q on %q: %w", r.Name, target.ID, err)
		}
	}
	return nil
}

// Pause disables (never deletes) every route this sdwand manages
// for target, without touching anything else on the console. This is the
// closest thing to "pause the tunnel" achievable through the console API:
// the WireGuard client tunnel resource itself is read-only, even in the
// undocumented legacy REST API, so there is no way to disable the tunnel
// proper. Disabling the routes
// that make a conflicting subnet reachable through it has the same
// practical effect for the one thing that matters here: traffic for the
// disputed address range stops flowing through this sdwand's
// managed routes. Idempotent, a route already disabled is left alone.
func Pause(ctx context.Context, cf ClientFactory, target site.Site) error {
	defer target.LockSync(lockName)()
	c := cf(target)
	existing, err := c.ListRouting(ctx, target.UniFiSiteID)
	if err != nil {
		return fmt.Errorf("routesync: listing routes on %q: %w", target.ID, err)
	}
	return pauseExisting(ctx, c, target, existing)
}

func pauseExisting(ctx context.Context, c Client, target site.Site, existing []unifi.Routing) error {
	for _, r := range existing {
		if !strings.HasPrefix(r.Name, managedNamePrefix) || !r.Enabled {
			continue
		}
		r.Enabled = false
		if _, err := c.UpdateRoute(ctx, target.UniFiSiteID, r); err != nil {
			return fmt.Errorf("routesync: pausing route %q on %q: %w", r.Name, target.ID, err)
		}
	}
	return nil
}

// Reconcile computes target's desired routes and pushes them to its
// console, creating, updating, or deleting only routes this sdwand
// manages (tagged with managedNamePrefix). If a subnet conflict blocks
// the sync (see conflicts), it pauses target's managed routes instead and
// returns a *site.ConflictError, callers should check for that with
// errors.As, since it means "fix the overlapping subnet, don't retry
// blindly" rather than a transient failure.
func Reconcile(ctx context.Context, cf ClientFactory, inv *site.Inventory, target site.Site) error {
	if target.Role == site.RoleHub {
		return nil
	}
	// A FRITZ!Box has no console API to push routes to, its reachable
	// subnets come entirely from the AllowedIPs frozen into its one-time
	// AVM config import (see wgconf.FritzboxConfig). It is still a
	// *remote* for every other site's desired routes, handled by
	// remoteRoutes; it is never a sync target.
	if target.IsFritzbox() {
		return nil
	}

	defer target.LockSync(lockName)()
	c := cf(target)
	existing, err := c.ListRouting(ctx, target.UniFiSiteID)
	if err != nil {
		return fmt.Errorf("routesync: listing routes on %q: %w", target.ID, err)
	}

	if cs := conflicts(inv, target, existing); len(cs) > 0 {
		if err := pauseExisting(ctx, c, target, existing); err != nil {
			return err
		}
		return &site.ConflictError{Conflicts: cs}
	}

	var tunnelInterfaceID string
	if inv.Topology != site.TopologyMesh {
		tunnelInterfaceID, err = resolveTunnelInterfaceID(ctx, c, target)
		if err != nil {
			return err
		}
	}

	desired, err := Desired(inv, target, tunnelInterfaceID)
	if err != nil {
		return err
	}

	managed := make(map[string]unifi.Routing, len(existing))
	for _, r := range existing {
		if !strings.HasPrefix(r.Name, managedNamePrefix) {
			continue
		}
		if _, dup := managed[r.Name]; dup {
			// Only one route per name is kept in step with the inventory, so
			// an extra would stay enabled after its peer is disabled.
			if err := c.DeleteRoute(ctx, target.UniFiSiteID, r.ID); err != nil {
				return fmt.Errorf("routesync: deleting duplicate route %q on %q: %w", r.Name, target.ID, err)
			}
			continue
		}
		managed[r.Name] = r
	}

	seen := make(map[string]bool, len(desired))
	for _, want := range desired {
		seen[want.Name] = true
		have, exists := managed[want.Name]
		if !exists {
			if _, err := c.CreateRoute(ctx, target.UniFiSiteID, want); err != nil {
				return fmt.Errorf("routesync: creating route %q on %q: %w", want.Name, target.ID, err)
			}
			continue
		}
		if have.StaticRouteType == want.StaticRouteType &&
			have.StaticRouteNetwork == want.StaticRouteNetwork &&
			have.StaticRouteNexthop == want.StaticRouteNexthop &&
			have.StaticRouteInterface == want.StaticRouteInterface &&
			have.Enabled == want.Enabled {
			continue // already correct
		}
		want.ID = have.ID
		if _, err := c.UpdateRoute(ctx, target.UniFiSiteID, want); err != nil {
			return fmt.Errorf("routesync: updating route %q on %q: %w", want.Name, target.ID, err)
		}
	}

	for name, have := range managed {
		if seen[name] {
			continue
		}
		if err := c.DeleteRoute(ctx, target.UniFiSiteID, have.ID); err != nil {
			return fmt.Errorf("routesync: deleting stale route %q on %q: %w", name, target.ID, err)
		}
	}
	return nil
}
