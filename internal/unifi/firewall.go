package unifi

import (
	"context"
	"fmt"
)

// NetworkOverview is one entry from GET /v1/sites/{siteId}/networks, used
// by firewallsync only for its ZoneID, to find which firewall zone(s) a
// site's LAN networks belong to. ZoneID is only populated for
// gateway-managed networks (the discriminated "management": "GATEWAY"
// variant), the only kind this sdwand deals with (a UDM/UCG/UXG
// managing its own LAN), so it's flattened directly onto this struct rather
// than modeling the full discriminated union.
type NetworkOverview struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Default bool   `json:"default"`
	Enabled bool   `json:"enabled"`
	ZoneID  string `json:"zoneId,omitempty"`
}

type networkOverviewPage struct {
	Data []NetworkOverview `json:"data"`
}

// ListNetworks reads a site's networks (VLANs), used to map them to their
// firewall zone.
func (c *Client) ListNetworks(ctx context.Context, siteID string) ([]NetworkOverview, error) {
	id, err := c.resolveSiteID(ctx, siteID)
	if err != nil {
		return nil, err
	}
	var resp networkOverviewPage
	path := fmt.Sprintf("%s/sites/%s/networks", integrationBase, id)
	err = c.do(ctx, "GET", path, nil, &resp)
	return resp.Data, err
}

// FirewallZone is one entry from GET /v1/sites/{siteId}/firewall/zones.
// System-defined zones (e.g. "Internal", "External", "VPN") always exist;
// this sdwand only ever reads them, never creates/edits/deletes a
// zone itself, see firewallsync's doc comment for why.
type FirewallZone struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	NetworkIDs []string `json:"networkIds"`
}

type firewallZonePage struct {
	Data []FirewallZone `json:"data"`
}

func (c *Client) ListFirewallZones(ctx context.Context, siteID string) ([]FirewallZone, error) {
	id, err := c.resolveSiteID(ctx, siteID)
	if err != nil {
		return nil, err
	}
	var resp firewallZonePage
	path := fmt.Sprintf("%s/sites/%s/firewall/zones", integrationBase, id)
	err = c.do(ctx, "GET", path, nil, &resp)
	return resp.Data, err
}

// FirewallPolicyAction is the "action" sub-object of a firewall policy.
// Only ALLOW is used by this sdwand; BLOCK/REJECT are documented but
// unused here. AllowReturnTraffic must be explicitly present in the
// request ("action.allowReturnTraffic must
// not be null"; Go's zero value for bool serializes as `false`, not
// omitted, so this needs no special handling beyond the field existing).
// Left false: firewallsync already creates the reverse-direction policy
// explicitly for each zone pair (see desired's lan-to-vpn/vpn-to-lan
// pair), so relying on this console-side auto-return-traffic shortcut
// instead would be redundant with what this package already manages.
type FirewallPolicyAction struct {
	Type               string `json:"type"` // "ALLOW" | "BLOCK" | "REJECT"
	AllowReturnTraffic bool   `json:"allowReturnTraffic"`
}

// FirewallPolicyIPProtocolScope is the "ipProtocolScope" sub-object. This
// sdwand only deals in IPv4 overlay/LAN addressing, so only IPV4 is
// used.
type FirewallPolicyIPProtocolScope struct {
	IPVersion string `json:"ipVersion"` // "IPV4" | "IPV4_AND_IPV6" | "IPV6"
}

// FirewallPolicyIPAddressItem is one entry in an IP_ADDRESS traffic
// filter's item list, either a single host or a CIDR range. Shape
// confirmed against a real console's own existing policies
// (e.g. its system "Isolated Networks" rule), not from the spec summary
// alone: `{"type":"SUBNET","value":"192.0.2.0/24"}` for a range,
// `{"type":"IP_ADDRESS","value":"192.0.2.12"}` for a single host.
type FirewallPolicyIPAddressItem struct {
	Type  string `json:"type"` // "SUBNET" | "IP_ADDRESS"
	Value string `json:"value"`
}

// FirewallPolicyIPAddressFilter is the "ipAddressFilter" sub-object of a
// traffic filter of type IP_ADDRESS.
type FirewallPolicyIPAddressFilter struct {
	Type          string                        `json:"type"` // "IP_ADDRESSES", the only variant this project builds; "TRAFFIC_MATCHING_LIST" also exists on a real console but isn't used here
	MatchOpposite bool                          `json:"matchOpposite"`
	Items         []FirewallPolicyIPAddressItem `json:"items"`
}

// FirewallPolicyTrafficFilter narrows a FirewallPolicyZoneRef to specific
// addresses within its zone, rather than matching the whole zone. Only
// the IP_ADDRESS variant is modeled, PORT and other discriminants exist
// on a real console (seen live) but this project has no use for them.
type FirewallPolicyTrafficFilter struct {
	Type            string                         `json:"type"` // "IP_ADDRESS"
	IPAddressFilter *FirewallPolicyIPAddressFilter `json:"ipAddressFilter,omitempty"`
}

// SubnetTrafficFilter builds the IP_ADDRESS traffic filter for a list of
// CIDRs, the shape every AllowedIPs-style subnet list in this project
// needs to become when scoping a zone-pair policy down to specific
// addresses instead of the whole zone.
func SubnetTrafficFilter(cidrs []string) *FirewallPolicyTrafficFilter {
	if len(cidrs) == 0 {
		return nil
	}
	items := make([]FirewallPolicyIPAddressItem, len(cidrs))
	for i, c := range cidrs {
		items[i] = FirewallPolicyIPAddressItem{Type: "SUBNET", Value: c}
	}
	return &FirewallPolicyTrafficFilter{
		Type:            "IP_ADDRESS",
		IPAddressFilter: &FirewallPolicyIPAddressFilter{Type: "IP_ADDRESSES", Items: items},
	}
}

// FirewallPolicyZoneRef is the "source"/"destination" sub-object.
// TrafficFilter is optional, omitted, it matches the *whole* zone;
// present, it narrows to specific addresses within that zone. Whole-zone
// matching is only safe for a zone containing nothing but fully-trusted
// local networks; a zone that also carries WAN/internet-equivalent
// traffic (a manually-imported WireGuard
// *client* tunnel's traffic lands in UniFi's "External" zone, not a
// "VPN" zone, see firewallsync's package doc comment) must always be
// scoped with a TrafficFilter, never left matching the whole zone.
type FirewallPolicyZoneRef struct {
	ZoneID        string                       `json:"zoneId"`
	TrafficFilter *FirewallPolicyTrafficFilter `json:"trafficFilter,omitempty"`
}

// FirewallPolicy is a firewall policy, as read back from the API
// (`GET`/list responses include ID; create/update requests omit it, see
// firewallPolicyRequest).
type FirewallPolicy struct {
	ID              string                        `json:"id,omitempty"`
	Name            string                        `json:"name"`
	Enabled         bool                          `json:"enabled"`
	LoggingEnabled  bool                          `json:"loggingEnabled"`
	Action          FirewallPolicyAction          `json:"action"`
	IPProtocolScope FirewallPolicyIPProtocolScope `json:"ipProtocolScope"`
	Source          FirewallPolicyZoneRef         `json:"source"`
	Destination     FirewallPolicyZoneRef         `json:"destination"`
}

// AllowScopedZonePolicy builds the one shape of FirewallPolicy this
// sdwand creates: allow IPv4 traffic from specific addresses
// (sourceCIDRs) in one zone to specific addresses (destCIDRs) in
// another. Always subnet-scoped on both sides, never a bare whole-zone
// match, see FirewallPolicyZoneRef's doc comment for why that matters
// once a zone (like UniFi's "External") can carry more than just the
// traffic this project cares about.
func AllowScopedZonePolicy(name, sourceZoneID string, sourceCIDRs []string, destZoneID string, destCIDRs []string) FirewallPolicy {
	return FirewallPolicy{
		Name:            name,
		Enabled:         true,
		LoggingEnabled:  false,
		Action:          FirewallPolicyAction{Type: "ALLOW"},
		IPProtocolScope: FirewallPolicyIPProtocolScope{IPVersion: "IPV4"},
		Source:          FirewallPolicyZoneRef{ZoneID: sourceZoneID, TrafficFilter: SubnetTrafficFilter(sourceCIDRs)},
		Destination:     FirewallPolicyZoneRef{ZoneID: destZoneID, TrafficFilter: SubnetTrafficFilter(destCIDRs)},
	}
}

// firewallPolicyRequest is the create/update request body shape, the
// "Create or update firewall policy" schema, which (unlike the response)
// has no id/index/metadata fields.
type firewallPolicyRequest struct {
	Name            string                        `json:"name"`
	Enabled         bool                          `json:"enabled"`
	LoggingEnabled  bool                          `json:"loggingEnabled"`
	Action          FirewallPolicyAction          `json:"action"`
	IPProtocolScope FirewallPolicyIPProtocolScope `json:"ipProtocolScope"`
	Source          FirewallPolicyZoneRef         `json:"source"`
	Destination     FirewallPolicyZoneRef         `json:"destination"`
}

func toFirewallPolicyRequest(p FirewallPolicy) firewallPolicyRequest {
	return firewallPolicyRequest{
		Name:            p.Name,
		Enabled:         p.Enabled,
		LoggingEnabled:  p.LoggingEnabled,
		Action:          p.Action,
		IPProtocolScope: p.IPProtocolScope,
		Source:          p.Source,
		Destination:     p.Destination,
	}
}

type firewallPolicyPage struct {
	Data []FirewallPolicy `json:"data"`
}

// ListFirewallPolicies reads all firewall policies for a site.
func (c *Client) ListFirewallPolicies(ctx context.Context, siteID string) ([]FirewallPolicy, error) {
	id, err := c.resolveSiteID(ctx, siteID)
	if err != nil {
		return nil, err
	}
	var resp firewallPolicyPage
	path := fmt.Sprintf("%s/sites/%s/firewall/policies", integrationBase, id)
	err = c.do(ctx, "GET", path, nil, &resp)
	return resp.Data, err
}

// CreateFirewallPolicy creates a new firewall policy. Returns the created
// policy (including its assigned id) as reported back by the console.
func (c *Client) CreateFirewallPolicy(ctx context.Context, siteID string, p FirewallPolicy) (FirewallPolicy, error) {
	id, err := c.resolveSiteID(ctx, siteID)
	if err != nil {
		return FirewallPolicy{}, err
	}
	var resp FirewallPolicy
	path := fmt.Sprintf("%s/sites/%s/firewall/policies", integrationBase, id)
	err = c.do(ctx, "POST", path, toFirewallPolicyRequest(p), &resp)
	return resp, err
}

// UpdateFirewallPolicy replaces an existing firewall policy, identified by
// p.ID.
func (c *Client) UpdateFirewallPolicy(ctx context.Context, siteID string, p FirewallPolicy) (FirewallPolicy, error) {
	if p.ID == "" {
		return FirewallPolicy{}, fmt.Errorf("unifi: UpdateFirewallPolicy requires p.ID to be set")
	}
	id, err := c.resolveSiteID(ctx, siteID)
	if err != nil {
		return FirewallPolicy{}, err
	}
	var resp FirewallPolicy
	path := fmt.Sprintf("%s/sites/%s/firewall/policies/%s", integrationBase, id, p.ID)
	err = c.do(ctx, "PUT", path, toFirewallPolicyRequest(p), &resp)
	return resp, err
}

// DeleteFirewallPolicy removes a firewall policy by id.
func (c *Client) DeleteFirewallPolicy(ctx context.Context, siteID, policyID string) error {
	id, err := c.resolveSiteID(ctx, siteID)
	if err != nil {
		return err
	}
	path := fmt.Sprintf("%s/sites/%s/firewall/policies/%s", integrationBase, id, policyID)
	return c.do(ctx, "DELETE", path, nil, nil)
}
