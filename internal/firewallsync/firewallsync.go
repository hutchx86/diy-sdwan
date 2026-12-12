// Package firewallsync opens the firewall so routesync's routes actually
// pass traffic. UniFi uses zone-based firewalling: traffic from the tunnel
// zone back into the LAN zone is blocked by default, while the LAN to
// tunnel direction is already allowed by the stock zone matrix. Only the
// return leg is created here.
//
// A manually imported WireGuard client tunnel lands in the system-defined
// External zone, not a zone named "VPN", so the zone is matched by the name
// "external". Every policy is scoped to the overlay on the tunnel side and
// the site's declared LAN subnets on the local side; a whole-zone match on
// External would allow the internet into the site's LAN.
//
// Zones are read-only inputs. This package creates and edits policies only,
// never zones.
package firewallsync

import (
	"context"
	"fmt"
	"strings"

	"github.com/hutchx86/diy-sdwan/internal/protocol/unifi"
	"github.com/hutchx86/diy-sdwan/internal/site"
)

// managedNamePrefix tags every policy this daemon creates, so
// reconciliation only ever touches its own policies, and anything a human
// added by hand through the Network app UI is left alone. The value is
// frozen at the pre-rename name: policies already exist on live consoles
// with it, and changing it would orphan them and duplicate every policy.
// Matches routesync's convention.
const managedNamePrefix = "orchestrator: "

// lockName keys the per-console lock around every change to managed policies.
const lockName = "firewall"

// tunnelZoneNameHint is how the firewall zone carrying the WireGuard
// client tunnel's traffic is found: matched case-insensitively against the
// zone name, since no stable ID or "system-defined" flag is exposed.
// "external", not "vpn": a manually imported WireGuard client tunnel lands
// in UniFi's External zone. If a console's External zone is renamed,
// Reconcile fails loudly rather than guessing at a fallback.
const tunnelZoneNameHint = "external"

// Client is the subset of *unifi.Client firewallsync needs, so tests can
// substitute a fake console instead of a real one.
type Client interface {
	ListNetworks(ctx context.Context, siteID string) ([]unifi.NetworkOverview, error)
	ListFirewallZones(ctx context.Context, siteID string) ([]unifi.FirewallZone, error)
	ListFirewallPolicies(ctx context.Context, siteID string) ([]unifi.FirewallPolicy, error)
	CreateFirewallPolicy(ctx context.Context, siteID string, p unifi.FirewallPolicy) (unifi.FirewallPolicy, error)
	UpdateFirewallPolicy(ctx context.Context, siteID string, p unifi.FirewallPolicy) (unifi.FirewallPolicy, error)
	DeleteFirewallPolicy(ctx context.Context, siteID, id string) error
}

// ClientFactory builds the Client used to reach a given site. Production
// code points this at unifi.New; tests substitute their own.
type ClientFactory func(s site.Site) Client

// desiredPolicy pairs the policy content with the deterministic name it's
// tracked under, so Reconcile can diff by name without recomputing it.
type desiredPolicy struct {
	name string
	unifi.FirewallPolicy
}

// desired returns the one ALLOW policy per local zone: tunnel zone to that
// zone, for return traffic from the overlay. The LAN to tunnel direction is
// already allowed by UniFi's stock zone matrix, so it is not created here.
// Both sides are subnet-scoped, with tunnelSources covering the overlay and
// FRITZ!Box LANs (AVM sources traffic from its LAN address) and lanSubnets
// limited to the site's declared networks so other VLANs in the same zone
// stay untouched. The name is derived from the zone ID for idempotency.
func desired(networks []unifi.NetworkOverview, zones []unifi.FirewallZone, tunnelSources []string, lanSubnets []string) ([]desiredPolicy, error) {
	var tunnelZone *unifi.FirewallZone
	for i := range zones {
		if strings.Contains(strings.ToLower(zones[i].Name), tunnelZoneNameHint) {
			if tunnelZone != nil {
				return nil, fmt.Errorf("firewallsync: multiple firewall zones match %q (%q and %q), ambiguous, none touched", tunnelZoneNameHint, tunnelZone.Name, zones[i].Name)
			}
			tunnelZone = &zones[i]
		}
	}
	if tunnelZone == nil {
		return nil, fmt.Errorf("firewallsync: no firewall zone matching %q found, the WireGuard client tunnel's traffic has nowhere to be allowed from/to (has a VPN client/tunnel ever been configured on this console?)", tunnelZoneNameHint)
	}
	if len(lanSubnets) == 0 {
		// Nothing declared to scope the local-zone side to. A nil
		// TrafficFilter means "match the whole zone" (see
		// unifi.FirewallPolicyZoneRef's doc comment), creating a policy
		// here would silently fall back to that whole-zone match, the
		// exact thing subnet-scoping exists to avoid. No subnets, no
		// policy, rather than an accidentally-too-broad one.
		return nil, nil
	}

	// Only the site's own default network's zone, not every enabled
	// network's zone. Confirmed against a real console: it also has
	// its own Hotspot/guest and Dmz networks, each in their own zone;
	// matching on "any enabled network" wrongly generated lan-to-tunnel/
	// tunnel-to-lan pairs for those zones too, even though lanSubnets (a
	// site's own declared LAN, nothing to do with its guest or DMZ
	// networks) has no relationship to them at all.
	localZoneIDs := make(map[string]bool)
	for _, n := range networks {
		if n.Enabled && n.Default && n.ZoneID != "" && n.ZoneID != tunnelZone.ID {
			localZoneIDs[n.ZoneID] = true
		}
	}

	var out []desiredPolicy
	for zoneID := range localZoneIDs {
		// Only the return leg. Internal -> External is already ALLOWed by
		// UniFi's own default zone matrix (the same default that lets any
		// LAN device reach the internet with no extra rule at all), a
		// "lan-to-tunnel" policy here was pure redundant clutter, not
		// something actually needed on a real console. External -> Gateway (the console's own management
		// API) is a separate, deliberately-manual rule per console, not
		// created here either, see this package's doc comment.
		tunnelToLANName := fmt.Sprintf("%stunnel-to-lan:%s", managedNamePrefix, zoneID)
		out = append(out, desiredPolicy{
			name:           tunnelToLANName,
			FirewallPolicy: unifi.AllowScopedZonePolicy(tunnelToLANName, tunnelZone.ID, tunnelSources, zoneID, lanSubnets),
		})
	}
	return out, nil
}

// firewallTunnelSources returns every address range traffic entering a
// site's LAN over the WireGuard tunnel can legitimately originate from:
// the overlay CIDR (the hub and every UniFi spoke's tunnel IP), plus every
// site's declared LAN ranges. A console may source LAN-device traffic from
// the originating LAN instead of NATing it to the overlay; a FRITZ!Box
// always does. Listing the LANs is harmless when the console NATs and is
// required when it does not.
func firewallTunnelSources(inv *site.Inventory) []string {
	overlayCIDR := inv.OverlayCIDR
	if overlayCIDR == "" {
		overlayCIDR = site.DefaultOverlayCIDR
	}
	out := []string{overlayCIDR}
	seen := map[string]bool{overlayCIDR: true}
	for _, s := range inv.Sites {
		for _, cidr := range s.LANSubnets {
			if seen[cidr] {
				continue
			}
			seen[cidr] = true
			out = append(out, cidr)
		}
	}
	return out
}

// trafficFilterEqual compares two traffic filters for the "already
// correct, nothing to update" check in Reconcile, nil-safe (a policy
// with no filter at all vs. one with an empty item list are both "no
// filter", not a mismatch) and order-independent (a subnet list that got
// reordered on the console side, e.g. by UniFi's own UI, shouldn't look
// like a drift Reconcile needs to fix every cycle).
func trafficFilterEqual(a, b *unifi.FirewallPolicyTrafficFilter) bool {
	aCIDRs, bCIDRs := trafficFilterCIDRs(a), trafficFilterCIDRs(b)
	if len(aCIDRs) != len(bCIDRs) {
		return false
	}
	for cidr := range aCIDRs {
		if !bCIDRs[cidr] {
			return false
		}
	}
	return true
}

func trafficFilterCIDRs(f *unifi.FirewallPolicyTrafficFilter) map[string]bool {
	out := map[string]bool{}
	if f == nil || f.IPAddressFilter == nil {
		return out
	}
	for _, item := range f.IPAddressFilter.Items {
		out[item.Value] = true
	}
	return out
}

// Cleanup deletes (not merely disables, contrast Pause) every firewall
// policy this sdwand manages on target's console. Same reasoning
// as routesync.Cleanup: for when target is being removed from the
// inventory entirely (site.DeleteSite), and best-effort by design, a
// caller deleting a site shouldn't block on this succeeding if the
// console is already unreachable.
func Cleanup(ctx context.Context, cf ClientFactory, target site.Site) error {
	defer target.LockSync(lockName)()
	c := cf(target)
	existing, err := c.ListFirewallPolicies(ctx, target.UniFiSiteID)
	if err != nil {
		return fmt.Errorf("firewallsync: listing firewall policies on %q: %w", target.ID, err)
	}
	for _, p := range existing {
		if !strings.HasPrefix(p.Name, managedNamePrefix) {
			continue
		}
		if err := c.DeleteFirewallPolicy(ctx, target.UniFiSiteID, p.ID); err != nil && !unifi.IsNotFound(err) {
			return fmt.Errorf("firewallsync: deleting policy %q on %q: %w", p.Name, target.ID, err)
		}
	}
	return nil
}

// Pause disables (never deletes) every firewall policy this sdwand
// manages for target. See routesync.Pause's doc comment for why
// "disable the policy" is the actual mechanism behind "pause the
// tunnel", there's no confirmed API to touch the tunnel resource
// itself. Idempotent.
func Pause(ctx context.Context, cf ClientFactory, target site.Site) error {
	defer target.LockSync(lockName)()
	return pause(ctx, cf, target)
}

// pause is Pause for a caller that already holds the lock.
func pause(ctx context.Context, cf ClientFactory, target site.Site) error {
	c := cf(target)
	existing, err := c.ListFirewallPolicies(ctx, target.UniFiSiteID)
	if err != nil {
		return fmt.Errorf("firewallsync: listing firewall policies on %q: %w", target.ID, err)
	}
	for _, p := range existing {
		if !strings.HasPrefix(p.Name, managedNamePrefix) || !p.Enabled {
			continue
		}
		p.Enabled = false
		if _, err := c.UpdateFirewallPolicy(ctx, target.UniFiSiteID, p); err != nil {
			return fmt.Errorf("firewallsync: pausing policy %q on %q: %w", p.Name, target.ID, err)
		}
	}
	return nil
}

// Reconcile ensures target has exactly the firewall policies needed for its
// LAN and the WireGuard client tunnel to exchange traffic, touching only
// policies tagged with managedNamePrefix. It is a no-op for the hub.
//
// inv supplies the inventory-level subnet-conflict check and the overlay
// CIDR that scopes every tunnel-side filter. firewallsync cannot see
// manually created routes, so callers pause it separately for that case.
func Reconcile(ctx context.Context, cf ClientFactory, inv *site.Inventory, target site.Site) error {
	if target.Role == site.RoleHub {
		return nil
	}
	// A FRITZ!Box has no console API to push policies to; its firewall is
	// whatever the AVM UI has. Handled as a remote tunnel source instead:
	// see firewallTunnelSources.
	if target.IsFritzbox() {
		return nil
	}

	defer target.LockSync(lockName)()

	if cs := inv.SubnetConflicts(target.ID, target.LANSubnets); len(cs) > 0 {
		if err := pause(ctx, cf, target); err != nil {
			return err
		}
		return &site.ConflictError{Conflicts: cs}
	}

	c := cf(target)

	networks, err := c.ListNetworks(ctx, target.UniFiSiteID)
	if err != nil {
		return fmt.Errorf("firewallsync: listing networks on %q: %w", target.ID, err)
	}
	zones, err := c.ListFirewallZones(ctx, target.UniFiSiteID)
	if err != nil {
		return fmt.Errorf("firewallsync: listing firewall zones on %q: %w", target.ID, err)
	}
	want, err := desired(networks, zones, firewallTunnelSources(inv), target.LANSubnets)
	if err != nil {
		return fmt.Errorf("firewallsync: %q: %w", target.ID, err)
	}

	existing, err := c.ListFirewallPolicies(ctx, target.UniFiSiteID)
	if err != nil {
		return fmt.Errorf("firewallsync: listing firewall policies on %q: %w", target.ID, err)
	}
	managed := make(map[string]unifi.FirewallPolicy, len(existing))
	for _, p := range existing {
		if !strings.HasPrefix(p.Name, managedNamePrefix) {
			continue
		}
		if _, dup := managed[p.Name]; dup {
			// Only one policy per name is kept in step with the inventory,
			// so an extra would keep allowing whatever it was created with.
			if err := c.DeleteFirewallPolicy(ctx, target.UniFiSiteID, p.ID); err != nil && !unifi.IsNotFound(err) {
				return fmt.Errorf("firewallsync: deleting duplicate policy %q on %q: %w", p.Name, target.ID, err)
			}
			continue
		}
		managed[p.Name] = p
	}

	seen := make(map[string]bool, len(want))
	for _, w := range want {
		seen[w.name] = true
		have, exists := managed[w.name]
		if !exists {
			if _, err := c.CreateFirewallPolicy(ctx, target.UniFiSiteID, w.FirewallPolicy); err != nil {
				return fmt.Errorf("firewallsync: creating policy %q on %q: %w", w.name, target.ID, err)
			}
			continue
		}
		if have.Enabled == w.Enabled &&
			have.Action.Type == w.Action.Type &&
			have.Source.ZoneID == w.Source.ZoneID &&
			have.Destination.ZoneID == w.Destination.ZoneID &&
			trafficFilterEqual(have.Source.TrafficFilter, w.Source.TrafficFilter) &&
			trafficFilterEqual(have.Destination.TrafficFilter, w.Destination.TrafficFilter) {
			continue // already correct
		}
		next := w.FirewallPolicy
		next.ID = have.ID
		if _, err := c.UpdateFirewallPolicy(ctx, target.UniFiSiteID, next); err != nil {
			return fmt.Errorf("firewallsync: updating policy %q on %q: %w", w.name, target.ID, err)
		}
	}

	for name, have := range managed {
		if seen[name] {
			continue
		}
		if err := c.DeleteFirewallPolicy(ctx, target.UniFiSiteID, have.ID); err != nil && !unifi.IsNotFound(err) {
			return fmt.Errorf("firewallsync: deleting stale policy %q on %q: %w", name, target.ID, err)
		}
	}
	return nil
}
