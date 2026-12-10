// Package wgconf generates the WireGuard config text imported by hand into
// each spoke console, plus the hub's server config. The client import is the
// one step no console API can automate.
package wgconf

import (
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"unicode"

	"github.com/hutchx86/diy-sdwan/internal/site"
)

// fritzboxPresharedKey is the all-zero 32-byte key AVM's WireGuard importer
// emits and accepts. WireGuard treats an all-zero preshared key as "none",
// and the hub side configures none, so the value is inert, it exists only
// to satisfy AVM's parser, which rejects a config with no PresharedKey
// line. Computed rather than written out so the byte count can't drift.
var fritzboxPresharedKey = base64.StdEncoding.EncodeToString(make([]byte, 32))

// privateUseSupernets are the three RFC1918 blocks. Used in place of
// enumerating each site's exact LAN CIDR in a spoke's AllowedIPs, see
// SpokeConfig's comment for why.
var privateUseSupernets = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}

// SpokeConfig renders the wg-quick-style client config for a spoke to
// import. Only hub-and-spoke is implemented, where a spoke peers only with
// the hub. Direct mesh peering needs a separate config per pair.
func SpokeConfig(inv *site.Inventory, spoke site.Site) (string, error) {
	if err := checkValues(inv, spoke); err != nil {
		return "", err
	}
	if inv.Topology != site.TopologyHubSpoke {
		return "", fmt.Errorf("wgconf: SpokeConfig only supports hub-and-spoke topology, inventory is %q", inv.Topology)
	}
	if spoke.Role != site.RoleSpoke {
		return "", fmt.Errorf("wgconf: %q is not a spoke (role %q)", spoke.ID, spoke.Role)
	}
	if spoke.WireGuard.PrivateKey == "" || spoke.WireGuard.OverlayIP == "" {
		return "", fmt.Errorf("wgconf: %q has no WireGuard identity yet (add it via AddSite first)", spoke.ID)
	}

	hub := inv.Hub()
	if hub == nil {
		return "", fmt.Errorf("wgconf: hub-and-spoke topology but no hub site in inventory")
	}
	if hub.WireGuard.PublicKey == "" || hub.WireGuard.OverlayIP == "" {
		return "", fmt.Errorf("wgconf: hub %q has no WireGuard identity yet", hub.ID)
	}
	if hub.WireGuard.AdvertisedEndpoint == "" {
		return "", fmt.Errorf("wgconf: hub %q has no advertised endpoint set yet, needed so spokes know where to dial", hub.ID)
	}

	overlayCIDR := inv.OverlayCIDR
	if overlayCIDR == "" {
		overlayCIDR = site.DefaultOverlayCIDR
	}

	// AllowedIPs is the overlay range plus the three RFC1918 blocks, not each
	// peer's exact LAN. There is no API to update an imported client config,
	// so exact subnets would force re-importing every spoke whenever a site is
	// added or a subnet changes. This widens routing only; access control is
	// firewallsync's per-subnet filter on the console.
	allowed := append([]string{overlayCIDR}, privateUseSupernets...)
	// The console's own management IP is added explicitly. UniFi derives its
	// system routes from AllowedIPs and does not expose the management service
	// through a broader covering CIDR alone.
	if consoleIP := spoke.ConsoleManagementIP(); consoleIP != "" {
		allowed = append(allowed, consoleIP+"/32")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", spoke.WireGuard.PrivateKey)
	fmt.Fprintf(&b, "Address = %s\n", spoke.WireGuard.OverlayIP)
	// UniFi's own WireGuard-client import rejects a config with no DNS
	// line at all ("invalid DNS in [Interface]. Use DNS = IP Address"):
	// omitting it entirely, which is valid wg-quick syntax, isn't valid
	// enough for UniFi's importer specifically. The value itself is
	// functionally inert here: AllowedIPs below is scoped to the overlay
	// and other sites' LANs, not 0.0.0.0/0, so this interface never
	// becomes this site's default DNS path, it only needs to be *a*
	// valid IP to satisfy the importer.
	fmt.Fprintf(&b, "DNS = 1.1.1.1\n\n")
	fmt.Fprintf(&b, "[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", hub.WireGuard.PublicKey)
	fmt.Fprintf(&b, "Endpoint = %s\n", hub.WireGuard.AdvertisedEndpoint)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(allowed, ", "))
	fmt.Fprintf(&b, "PersistentKeepalive = 25\n")
	return b.String(), nil
}

// FritzboxConfig renders the AVM-flavoured WireGuard config for a
// KindFritzbox client. Like SpokeConfig this is a one-time manual import,
// and the box peers only with the hub. AVM differs in three ways:
//
//  1. The [Interface] Address is the box's own LAN address, not a dedicated
//     tunnel address, so no overlay IP is allocated.
//  2. A PresharedKey line is required, but an all-zero key means "none".
//  3. DNS lists the box's LAN address plus configured resolvers, then
//     "fritz.box". AVM rejects a config with no DNS line.
//
// AllowedIPs are the overlay plus every other site's LANs, listed
// explicitly: the box's own LAN is inside 192.168.0.0/16, so a supernet
// would route the box's own LAN into the tunnel.
func FritzboxConfig(inv *site.Inventory, client site.Site) (string, error) {
	if err := checkValues(inv, client); err != nil {
		return "", err
	}
	if inv.Topology != site.TopologyHubSpoke {
		return "", fmt.Errorf("wgconf: FritzboxConfig only supports hub-and-spoke topology, inventory is %q", inv.Topology)
	}
	if !client.IsFritzbox() {
		return "", fmt.Errorf("wgconf: %q is not a FRITZ!Box (kind %q)", client.ID, client.Kind)
	}
	if client.Role != site.RoleSpoke {
		return "", fmt.Errorf("wgconf: %q is not a spoke (role %q)", client.ID, client.Role)
	}
	if client.WireGuard.PrivateKey == "" || client.WireGuard.PublicKey == "" {
		return "", fmt.Errorf("wgconf: %q has no WireGuard identity yet (add it via AddFritzbox first)", client.ID)
	}
	if client.Fritzbox == nil || client.Fritzbox.LANAddress == "" {
		return "", fmt.Errorf("wgconf: %q has no FRITZ!Box LAN address set", client.ID)
	}
	if len(client.LANSubnets) == 0 {
		return "", fmt.Errorf("wgconf: %q has no LAN subnets declared", client.ID)
	}

	hub := inv.Hub()
	if hub == nil {
		return "", fmt.Errorf("wgconf: hub-and-spoke topology but no hub site in inventory")
	}
	if hub.WireGuard.PublicKey == "" {
		return "", fmt.Errorf("wgconf: hub %q has no WireGuard identity yet", hub.ID)
	}
	if hub.WireGuard.AdvertisedEndpoint == "" {
		return "", fmt.Errorf("wgconf: hub %q has no advertised endpoint set yet, needed so the FRITZ!Box knows where to dial", hub.ID)
	}

	// Address: the box's LAN IP plus the prefix of whichever declared LAN
	// subnet contains it (AVM's odd requirement, see this function's doc).
	ip := net.ParseIP(client.Fritzbox.LANAddress)
	if ip == nil || ip.To4() == nil {
		return "", fmt.Errorf("wgconf: %q has an invalid FRITZ!Box LAN address %q", client.ID, client.Fritzbox.LANAddress)
	}
	prefix := -1
	for _, sn := range client.LANSubnets {
		if _, ipnet, err := net.ParseCIDR(sn); err == nil && ipnet.Contains(ip) {
			prefix, _ = ipnet.Mask.Size()
			break
		}
	}
	if prefix < 0 {
		return "", fmt.Errorf("wgconf: %q's LAN address %s isn't inside any of its LAN subnets (%s)", client.ID, ip, strings.Join(client.LANSubnets, ", "))
	}

	overlayCIDR := inv.OverlayCIDR
	if overlayCIDR == "" {
		overlayCIDR = site.DefaultOverlayCIDR
	}
	// Every other site's LAN subnets, explicitly (see this function's doc),
	// plus the overlay range so the box can reach the hub and any site's
	// overlay address.
	allowed := []string{overlayCIDR}
	seen := map[string]bool{overlayCIDR: true}
	for _, other := range inv.Sites {
		if other.ID == client.ID {
			continue
		}
		for _, cidr := range other.LANSubnets {
			if seen[cidr] {
				continue
			}
			seen[cidr] = true
			allowed = append(allowed, cidr)
		}
	}

	dns := []string{client.Fritzbox.LANAddress}
	for _, d := range client.Fritzbox.DNS {
		if d != "" && d != client.Fritzbox.LANAddress {
			dns = append(dns, d)
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", client.WireGuard.PrivateKey)
	fmt.Fprintf(&b, "Address = %s/%d\n", ip.String(), prefix)
	fmt.Fprintf(&b, "DNS = %s\n", strings.Join(dns, ","))
	fmt.Fprintf(&b, "DNS = fritz.box\n\n")
	fmt.Fprintf(&b, "[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", hub.WireGuard.PublicKey)
	fmt.Fprintf(&b, "PresharedKey = %s\n", fritzboxPresharedKey)
	fmt.Fprintf(&b, "Endpoint = %s\n", hub.WireGuard.AdvertisedEndpoint)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(allowed, ", "))
	fmt.Fprintf(&b, "PersistentKeepalive = 25\n")
	return b.String(), nil
}

// HubConfig renders the wg-quick-style server config for the hub itself.
// Unlike SpokeConfig this is not a one-time import: adding or removing a
// spoke, or changing its LAN subnets, changes the hub's peer list, so the
// config is regenerated and re-applied repeatedly.
func HubConfig(inv *site.Inventory, hub site.Site) (string, error) {
	if err := checkValues(inv, hub); err != nil {
		return "", err
	}
	if inv.Topology != site.TopologyHubSpoke {
		return "", fmt.Errorf("wgconf: HubConfig only supports hub-and-spoke topology, inventory is %q", inv.Topology)
	}
	if hub.Role != site.RoleHub {
		return "", fmt.Errorf("wgconf: %q is not the hub (role %q)", hub.ID, hub.Role)
	}
	if hub.WireGuard.PrivateKey == "" || hub.WireGuard.OverlayIP == "" {
		return "", fmt.Errorf("wgconf: %q has no WireGuard identity yet (add it via AddSite first)", hub.ID)
	}

	listenPort := hub.WireGuard.ListenPort
	if listenPort == 0 {
		if hub.WireGuard.AdvertisedEndpoint == "" {
			return "", fmt.Errorf("wgconf: hub %q has no listen port set, and no advertised endpoint to fall back to, set one via set-endpoint (host:port) or set WireGuard.ListenPort directly", hub.ID)
		}
		_, portStr, err := net.SplitHostPort(hub.WireGuard.AdvertisedEndpoint)
		if err != nil {
			return "", fmt.Errorf("wgconf: hub %q's advertised endpoint %q isn't host:port: %w", hub.ID, hub.WireGuard.AdvertisedEndpoint, err)
		}
		var p int
		if _, err := fmt.Sscanf(portStr, "%d", &p); err != nil || p <= 0 {
			return "", fmt.Errorf("wgconf: hub %q's advertised endpoint port %q isn't a valid port", hub.ID, portStr)
		}
		listenPort = p
	}

	var spokes []site.Site
	for _, s := range inv.Sites {
		if s.Role != site.RoleSpoke {
			continue
		}
		if s.WireGuard.PublicKey == "" {
			continue // not fully set up yet, skip rather than fail the whole config
		}
		// A FRITZ!Box client has no overlay IP (AVM sources traffic from
		// its LAN address), so only UniFi spokes must have one.
		if s.IsUniFi() && s.WireGuard.OverlayIP == "" {
			continue
		}
		spokes = append(spokes, s)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", hub.WireGuard.PrivateKey)
	fmt.Fprintf(&b, "Address = %s\n", hub.WireGuard.OverlayIP)
	fmt.Fprintf(&b, "ListenPort = %d\n", listenPort)
	for _, sp := range spokes {
		// Each peer's AllowedIPs is that peer's own addresses only, on
		// the server side these double as WireGuard's per-peer routing
		// table, so they must not overlap between peers (site's own
		// subnet-conflict check is what keeps LANSubnets from overlapping
		// across sites in the first place).
		var allowed []string
		if sp.IsFritzbox() {
			// A FRITZ!Box sources traffic from its LAN address, so its
			// AllowedIPs are exactly its LAN subnets, no overlay /32.
			allowed = append(allowed, sp.LANSubnets...)
		} else {
			// A UniFi spoke's AllowedIPs are its overlay /32 plus its
			// declared LAN subnets.
			allowed = append([]string{sp.WireGuard.OverlayIP}, sp.LANSubnets...)
			// The console's own management IP is already covered by its LAN
			// subnet CIDR above (it's just one address within that range),
			// but UniFi's own routing/zone handling for the WireGuard peer
			// evidently treats an explicit /32 for it differently than
			// relying on containment within the broader subnet entry alone:
			// routesync couldn't reach the
			// console's API at all until its management IP was added as its
			// own explicit AllowedIPs entry, even though the subnet already
			// listed it). Redundant at the plain-IP-routing level, required
			// in practice for this console's API to actually answer.
			if consoleIP := sp.ConsoleManagementIP(); consoleIP != "" {
				allowed = append(allowed, consoleIP+"/32")
			}
		}
		if len(allowed) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n[Peer]\n")
		fmt.Fprintf(&b, "# %s\n", displayName(sp))
		fmt.Fprintf(&b, "PublicKey = %s\n", sp.WireGuard.PublicKey)
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(allowed, ", "))
	}
	return b.String(), nil
}

// checkValues refuses to render from values that could add config lines. The
// inventory is validated when saved but not when loaded, so a file written by
// an older build is checked again here.
func checkValues(inv *site.Inventory, target site.Site) error {
	if site.HasControlChar(inv.OverlayCIDR) {
		return fmt.Errorf("wgconf: overlay CIDR %q contains a control character", inv.OverlayCIDR)
	}
	for _, s := range append([]site.Site{target}, inv.Sites...) {
		if err := s.CheckConfigValues(); err != nil {
			return fmt.Errorf("wgconf: %w", err)
		}
	}
	return nil
}

// displayName is only used in a config comment. Control characters become
// spaces so a name cannot end the comment, and a bad name already on disk
// does not stop the hub config from being applied.
func displayName(s site.Site) string {
	name := s.Name
	if name == "" {
		name = s.ID
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, name)
}
