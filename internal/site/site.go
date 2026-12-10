// Package site models the sdwand's flat-file site inventory: the
// UniFi consoles it manages and the WireGuard overlay tying them together.
package site

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/hutchx86/diy-sdwan/internal/wgkeys"
)

// DefaultOverlayCIDR is the WireGuard overlay address range a fresh
// Inventory allocates OverlayIPs from unless told otherwise. Arbitrary but
// must not collide with any site's real LAN.
const DefaultOverlayCIDR = "10.100.0.0/24"

var siteIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// endpointHostPattern is a dot-separated DNS name. Underscores are allowed
// because some dynamic DNS names use them.
var endpointHostPattern = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$`)

// ValidID reports whether id is a safe site identifier. The same value is
// used in URLs, route names, filenames and the console-visible route
// prefix, so it is deliberately limited to lowercase letters, digits,
// hyphen and underscore.
func ValidID(id string) bool { return siteIDPattern.MatchString(id) }

// DefaultUniFiSiteID is the console-internal site name AddSite assumes:
// "default" is what a UDM/UCG/UXG reports until an admin explicitly
// creates additional sites on it, which the overwhelming majority never
// do. A console with real multiple sites needs this overridden by hand in
// the inventory file; there is no UI or CLI for it.
const DefaultUniFiSiteID = "default"

// Role is a site's position in the overlay topology.
type Role string

const (
	RoleHub   Role = "hub"
	RoleSpoke Role = "spoke"
)

// Topology is the overlay shape for the whole inventory.
type Topology string

const (
	TopologyMesh     Topology = "mesh"
	TopologyHubSpoke Topology = "hub-and-spoke"
)

// Kind discriminates how a site's far end is managed. The zero value
// means KindUniFi, so an inventory written before this field existed
// loads and behaves exactly as it always did.
type Kind string

const (
	// KindUniFi is a UniFi console managed through its local Integration
	// API, the original, and still the only API-managed, kind.
	KindUniFi Kind = "unifi"
	// KindFritzbox is an AVM FRITZ!Box. It is a WireGuard client of the
	// sdwand's own hub, exactly like a spoke, but has no console
	// API: its config is a one-time manual import into the AVM UI, and its
	// tunnel identity comes from the operator (Fritzbox.LANAddress plus
	// LANSubnets) rather than from a console. See wgconf.FritzboxConfig
	// for the AVM-specific config quirks.
	KindFritzbox Kind = "fritzbox"
)

// Implemented reports whether t is actually supported end-to-end today.
// Only hub-and-spoke is: mesh has a routesync code path but no WireGuard
// config generation at all (see wgconf's package doc), so a mesh inventory
// cannot actually be brought up. Kept as a method rather than deleting the
// mesh constant so the type stays ready for a future implementation, and so
// callers have one place to ask "can this actually run?" instead of each
// hardcoding their own topology check.
func (t Topology) Implemented() bool { return t == TopologyHubSpoke }

// WireGuardConfig is a site's overlay identity.
type WireGuardConfig struct {
	PrivateKey string `json:"privateKey"`
	PublicKey  string `json:"publicKey"`
	OverlayIP  string `json:"overlayIP"` // e.g. "10.100.0.2/32"
	ListenPort int    `json:"listenPort,omitempty"`
	// AdvertisedEndpoint is "host:port" as told to peers: the hub's public
	// address, which may differ from where it actually listens. Only
	// meaningful on the hub site; spokes dial out and do not advertise an
	// endpoint of their own.
	AdvertisedEndpoint string `json:"advertisedEndpoint,omitempty"`
}

// Fritzbox is the AVM-specific identity of a KindFritzbox site.
type Fritzbox struct {
	// LANAddress is the FRITZ!Box's own LAN IP, e.g. "192.168.178.1". AVM's
	// WireGuard uses the box's LAN address itself as the tunnel interface
	// address (see wgconf.FritzboxConfig), so this is a required part of
	// the tunnel config, not merely a management address. It must fall
	// inside one of the site's LANSubnets. Derived from the first LAN
	// subnet's first usable host when left blank.
	LANAddress string `json:"lanAddress,omitempty"`
	// DNS lists extra resolvers (beyond the box's own LAN address, which
	// is always included) for the AVM config's [Interface] DNS line. The
	// reference deployment also pointed this at the remote gateway's
	// tunnel address.
	DNS []string `json:"dns,omitempty"`
}

// Site is one UniFi console the sdwand manages.
type Site struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	ConsoleAddr string   `json:"consoleAddr"` // host or host:port, no scheme
	APIKey      string   `json:"apiKey"`      // local Integration API key; never log this
	UniFiSiteID string   `json:"unifiSiteId"` // the console's own internal site id (usually "default")
	LANSubnets  []string `json:"lanSubnets"`
	Role        Role     `json:"role"`
	// Kind is how this site's far end is managed. Empty means KindUniFi
	// (backward compatible with inventories predating this field).
	Kind      Kind            `json:"kind,omitempty"`
	WireGuard WireGuardConfig `json:"wireguard"`
	// Fritzbox carries the AVM-specific identity for a KindFritzbox site;
	// nil for every other kind.
	Fritzbox *Fritzbox `json:"fritzbox,omitempty"`
	// ConsoleCertFingerprint pins the console's HTTPS leaf certificate by
	// SHA-256 (set via `sdwand pin-site`). Empty means no pin, see
	// unifi.TLSOptions for the other verification modes. Stock consoles are
	// self-signed, so a pin (or an explicit opt-out) is usually required.
	ConsoleCertFingerprint string `json:"consoleCertFingerprint,omitempty"`
	// ConsoleCertURL, when set, serves the console's public certificate as
	// PEM. It is fetched at the start of every sync and added to the trust
	// pool, which survives certificate rotation without pinning an exact
	// leaf. Empty means only the host trust store verifies the console.
	ConsoleCertURL string `json:"consoleCertURL,omitempty"`
	// Exposure controls which other spokes this site may reach and which
	// may reach it. Nil means fully open (every site, every subnet), the
	// behaviour every site had before this existed, and what a hand-edited
	// or legacy inventory still gets.
	Exposure *Exposure `json:"exposure,omitempty"`
	// DisabledPeers lists peer IDs whose routes out of this site are
	// administratively disabled. The route stays on the console with
	// Enabled=false, so it can be re-enabled instantly and the web UI can
	// raise an alarm. Only egress routes are affected; the peer's own
	// DisabledPeers controls the reverse direction. Peers must be non-hub.
	DisabledPeers []string `json:"disabledPeers,omitempty"`
}

// IsFritzbox reports whether the site is an AVM FRITZ!Box (KindFritzbox).
func (s Site) IsFritzbox() bool { return s.Kind == KindFritzbox }

// IsUniFi reports whether the site is managed through a UniFi console's
// local Integration API, every kind except KindFritzbox, including the
// zero Kind of an inventory written before the field existed.
func (s Site) IsUniFi() bool { return !s.IsFritzbox() }

// ConsoleManagementIP returns the console's management IPv4 address from
// ConsoleAddr (host or host:port), or "" for a hostname or IPv6 address.
// wgconf adds it explicitly to the peer's AllowedIPs, so address sets that
// must mirror WireGuard's routing, such as the hub firewall, have to use the
// same extraction.
func (s Site) ConsoleManagementIP() string {
	host := s.ConsoleAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return ""
	}
	// Canonical dotted form: an IPv4-mapped spelling such as ::ffff:10.0.0.1
	// would otherwise become an IPv6 AllowedIPs entry and an IPv6 iptables
	// rule, which iptables refuses.
	return ip.To4().String()
}

// PeerDisabled reports whether routes from s to peerID are administratively
// disabled (see Site.DisabledPeers).
func (s Site) PeerDisabled(peerID string) bool {
	for _, id := range s.DisabledPeers {
		if id == peerID {
			return true
		}
	}
	return false
}

// PeerExposure is one peer's entry within an Exposure direction.
// AllSubnets is "every subnet that peer declares"; otherwise only the
// listed Subnets are allowed, and an empty list means *none*, not the
// same thing, which is why AllSubnets is an explicit flag rather than
// inferring "all" from an empty list (a UI that lets the operator uncheck
// every subnet must be able to express that, not silently fall back to
// allowing everything).
type PeerExposure struct {
	SiteID     string   `json:"siteId"`
	AllSubnets bool     `json:"allSubnets,omitempty"`
	Subnets    []string `json:"subnets,omitempty"`
}

// Exposure is a site's reachability policy, split by direction because the
// questions are independent. Traffic from A to B's subnet is allowed only
// when A.Egress permits it and B.Ingress permits A. The destination
// firewall stays overlay-wide; withholding the source's route is the
// enforcement point.
//
// The web UI writes a symmetric policy, but the directions are stored
// separately so an asymmetric editor needs no schema change. A hand-edited
// asymmetric policy is honoured; the editor renders its intersection, so
// editing can only narrow access.
type Exposure struct {
	// Egress: sites this site may reach, and which of *their* subnets.
	EgressAll bool           `json:"egressAll"`
	Egress    []PeerExposure `json:"egress,omitempty"`
	// Ingress: sites that may reach this site, and which of *this site's
	// own* subnets they may reach.
	IngressAll bool           `json:"ingressAll"`
	Ingress    []PeerExposure `json:"ingress,omitempty"`
}

// EgressAllows reports whether s may reach remoteID's subnet. True when s
// has no policy at all (fully open), when egress is all-open, or when
// remoteID is listed with AllSubnets or with subnet in its Subnets list.
// An entry with AllSubnets false and an empty Subnets list allows *nothing*
// see PeerExposure's doc comment for why that must not be read as "all".
func (s Site) EgressAllows(remoteID, subnet string) bool {
	if s.Exposure == nil || s.Exposure.EgressAll {
		return true
	}
	return peerAllows(s.Exposure.Egress, remoteID, subnet)
}

// IngressAllows reports whether remoteID may reach s's own subnet. The
// mirror of EgressAllows, over the ingress half of the policy.
func (s Site) IngressAllows(remoteID, subnet string) bool {
	if s.Exposure == nil || s.Exposure.IngressAll {
		return true
	}
	return peerAllows(s.Exposure.Ingress, remoteID, subnet)
}

func peerAllows(peers []PeerExposure, remoteID, subnet string) bool {
	for _, p := range peers {
		if p.SiteID != remoteID {
			continue
		}
		if p.AllSubnets {
			return true
		}
		for _, sn := range p.Subnets {
			if sn == subnet {
				return true
			}
		}
		return false
	}
	return false
}

// Inventory is the whole sdwand config: topology choice + all sites.
type Inventory struct {
	Topology    Topology `json:"topology"`
	OverlayCIDR string   `json:"overlayCIDR"`
	Sites       []Site   `json:"sites"`
	// Warnings carries non-fatal notices from the last mutation, such as
	// exposure entries remapped after a LAN change. It is not persisted.
	Warnings []string `json:"-"`
}

// Load reads an Inventory from a JSON file. A missing file is not an
// error, it returns an empty Inventory defaulting to hub-and-spoke (the
// only topology actually Implemented, see Topology.Implemented; defaulting
// to mesh left a fresh deployment silently stuck in a topology with no
// WireGuard config generation until someone found /settings). A file saved
// before OverlayCIDR existed loads with it defaulted, not blank.
func Load(path string) (*Inventory, error) {
	file, err := os.Open(path)
	if os.IsNotExist(err) {
		return &Inventory{Topology: TopologyHubSpoke, OverlayCIDR: DefaultOverlayCIDR}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("site: reading %s: %w", path, err)
	}
	defer file.Close()
	// Check the mode on the opened file, so it is the file that is read.
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("site: stat %s: %w", path, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("site: %s must not be readable by group or others (mode %04o)", path, info.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(file, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("site: reading %s: %w", path, err)
	}
	var inv Inventory
	if err := json.Unmarshal(data, &inv); err != nil {
		return nil, fmt.Errorf("site: parsing %s: %w", path, err)
	}
	if inv.OverlayCIDR == "" {
		inv.OverlayCIDR = DefaultOverlayCIDR
	}
	// Same reasoning as OverlayCIDR: a file written before Topology existed
	// (or one that omits it) loads as hub-and-spoke, the only topology
	// actually Implemented, rather than as an empty string that later fails
	// validation and can't be exported/restored.
	if inv.Topology == "" {
		inv.Topology = TopologyHubSpoke
	}
	return &inv, nil
}

// Save writes the Inventory back to its JSON file, pretty-printed.
// Contains API keys and WireGuard private keys in plaintext, caller is
// responsible for file permissions (Save always writes 0600).
//
// Writes via a temp file + rename rather than truncating path in place, so
// a crash or power loss mid-write can never leave a corrupted, half-written
// inventory behind, rename is atomic on the same filesystem, so the
// result is always either the old file or the fully-written new one.
func (inv *Inventory) Save(path string) error {
	data, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return fmt.Errorf("site: encoding inventory: %w", err)
	}
	return writeFileAtomic(path, data, 0o600)
}

// writeFileAtomic writes data to path crash-atomically (temp file in the
// same directory + fsync + rename), so a power loss mid-write leaves
// either the old file or the fully-written new one, never a half-written
// one. Shared by Save and the inventory bundle writer (see bundle.go) so
// there's one implementation of this rather than one per file format.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	// Prefix with the target's base name so concurrent writers to
	// different files in one directory don't clash, and a leftover temp
	// file is obviously attributable to its target.
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("site: creating temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) // no-op once the rename below succeeds

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("site: writing temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("site: syncing temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("site: closing temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return fmt.Errorf("site: setting permissions on temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("site: renaming into place at %s: %w", path, err)
	}
	// The rename above is atomic, but without fsyncing the containing
	// directory the rename itself can still be lost on a crash/power
	// loss, the file data is durable, the directory entry pointing at
	// it may not be. Best-effort: some filesystems return EINVAL for a
	// directory Sync, and the write has already succeeded at that point,
	// so failing here would be misleading.
	if d, err := os.Open(dir); err == nil {
		d.Sync() //nolint:errcheck // see comment above
		d.Close()
	}
	return nil
}

// Find returns the site with the given ID, or nil if not present.
func (inv *Inventory) Find(id string) *Site {
	for i := range inv.Sites {
		if inv.Sites[i].ID == id {
			return &inv.Sites[i]
		}
	}
	return nil
}

// Hub returns the inventory's hub site for hub-and-spoke topology, or nil
// if none is marked (or topology is mesh).
func (inv *Inventory) Hub() *Site {
	for i := range inv.Sites {
		if inv.Sites[i].Role == RoleHub {
			return &inv.Sites[i]
		}
	}
	return nil
}

// NextOverlayIP returns the next unused address in overlayCIDR, as a
// "<ip>/32" string, skipping the network address itself. Deterministic:
// walks the range in order and returns the first address no site already
// has assigned, so the same inventory state always allocates the same way.
func (inv *Inventory) NextOverlayIP(overlayCIDR string) (string, error) {
	_, ipnet, err := net.ParseCIDR(overlayCIDR)
	if err != nil {
		return "", fmt.Errorf("site: parsing overlay CIDR %q: %w", overlayCIDR, err)
	}
	if ipnet.IP.To4() == nil {
		return "", fmt.Errorf("site: overlay CIDR %q is IPv6, only IPv4 is supported for now", overlayCIDR)
	}

	used := make(map[string]bool, len(inv.Sites))
	for _, s := range inv.Sites {
		if ip, _, err := net.ParseCIDR(s.WireGuard.OverlayIP); err == nil {
			used[ip.String()] = true
		}
	}

	candidate := make(net.IP, len(ipnet.IP.Mask(ipnet.Mask)))
	copy(candidate, ipnet.IP.Mask(ipnet.Mask))
	incIP(candidate) // skip the network address
	for ipnet.Contains(candidate) {
		if !used[candidate.String()] {
			return candidate.String() + "/32", nil
		}
		incIP(candidate)
	}
	return "", fmt.Errorf("site: no free address left in overlay CIDR %q", overlayCIDR)
}

// AddSite creates a new Site with a fresh WireGuard keypair and the next
// available overlay IP (from inv.OverlayCIDR), appends it to inv, and
// returns it. Caller still has to call Save, this only mutates inv in
// memory. Shared by the CLI's `add-site` and the web UI's add-site form so
// the two can't drift out of sync with each other.
func (inv *Inventory) AddSite(id, name, consoleAddr, apiKey string, lanSubnets []string, role Role) (Site, error) {
	if id == "" {
		return Site{}, fmt.Errorf("site: id must not be empty")
	}
	if !ValidID(id) {
		return Site{}, fmt.Errorf("site: id %q must match %s", id, siteIDPattern)
	}
	if inv.Find(id) != nil {
		return Site{}, fmt.Errorf("site: %q already exists", id)
	}
	if role != RoleHub && role != RoleSpoke {
		return Site{}, fmt.Errorf("site: role must be %q or %q, got %q", RoleHub, RoleSpoke, role)
	}

	normalized, err := normalizeLANSubnets(lanSubnets)
	if err != nil {
		return Site{}, err
	}
	if err := inv.validateLANsAgainstOverlay(normalized); err != nil {
		return Site{}, err
	}
	if conflicts := inv.SubnetConflicts(id, normalized); len(conflicts) > 0 {
		return Site{}, &ConflictError{Conflicts: conflicts}
	}

	kp, err := wgkeys.Generate()
	if err != nil {
		return Site{}, err
	}
	overlayCIDR := inv.OverlayCIDR
	if overlayCIDR == "" {
		overlayCIDR = DefaultOverlayCIDR
	}
	overlayIP, err := inv.NextOverlayIP(overlayCIDR)
	if err != nil {
		return Site{}, err
	}

	s := Site{
		ID:          id,
		Name:        name,
		ConsoleAddr: consoleAddr,
		APIKey:      apiKey,
		UniFiSiteID: DefaultUniFiSiteID,
		LANSubnets:  normalized,
		Role:        role,
		Kind:        KindUniFi,
		WireGuard: WireGuardConfig{
			PrivateKey: kp.PrivateBase64(),
			PublicKey:  kp.PublicBase64(),
			OverlayIP:  overlayIP,
		},
	}
	inv.Sites = append(inv.Sites, s)
	return s, nil
}

// AddFritzbox creates a KindFritzbox site with a fresh WireGuard keypair and
// appends it to inv. The caller still has to call Save.
//
// There is no console address, API key or UniFi site id: a FRITZ!Box has no
// Integration API. lanSubnets are the box's LAN networks. lanAddress is the
// box's LAN IP that AVM uses as the tunnel address; pass "" to derive it from
// the first subnet. No overlay IP is allocated because AVM sources traffic
// from that LAN address.
func (inv *Inventory) AddFritzbox(id, name, lanAddress string, lanSubnets []string) (Site, error) {
	if id == "" {
		return Site{}, fmt.Errorf("site: id must not be empty")
	}
	if !ValidID(id) {
		return Site{}, fmt.Errorf("site: id %q must match %s", id, siteIDPattern)
	}
	if inv.Find(id) != nil {
		return Site{}, fmt.Errorf("site: %q already exists", id)
	}
	normalized, err := normalizeLANSubnets(lanSubnets)
	if err != nil {
		return Site{}, err
	}
	if len(normalized) == 0 {
		return Site{}, fmt.Errorf("site: a FRITZ!Box needs at least one LAN subnet")
	}
	if err := inv.validateLANsAgainstOverlay(normalized); err != nil {
		return Site{}, err
	}
	if conflicts := inv.SubnetConflicts(id, normalized); len(conflicts) > 0 {
		return Site{}, &ConflictError{Conflicts: conflicts}
	}
	addr, err := normalizeLANAddress(lanAddress, normalized)
	if err != nil {
		return Site{}, err
	}
	kp, err := wgkeys.Generate()
	if err != nil {
		return Site{}, err
	}
	s := Site{
		ID:         id,
		Name:       name,
		LANSubnets: normalized,
		Role:       RoleSpoke,
		Kind:       KindFritzbox,
		WireGuard: WireGuardConfig{
			PrivateKey: kp.PrivateBase64(),
			PublicKey:  kp.PublicBase64(),
		},
		Fritzbox: &Fritzbox{LANAddress: addr},
	}
	inv.Sites = append(inv.Sites, s)
	return s, nil
}

// ValidateAdvertisedEndpoint accepts an empty endpoint (clears it) or a
// host:port whose host is an IP address or a DNS name and whose port is in
// 1..65535. The value is written into imported WireGuard configs, so nothing
// looser is allowed on any path.
func ValidateAdvertisedEndpoint(raw string) error {
	if raw == "" {
		return nil
	}
	host, portText, err := net.SplitHostPort(raw)
	if err != nil {
		return fmt.Errorf("advertised endpoint must be host:port: %v", err)
	}
	if net.ParseIP(host) == nil {
		name := strings.TrimSuffix(host, ".")
		if len(name) > 253 || !endpointHostPattern.MatchString(name) {
			return fmt.Errorf("advertised endpoint host %q is not valid", host)
		}
	}
	for _, r := range portText {
		if r < '0' || r > '9' {
			return fmt.Errorf("advertised endpoint port must be between 1 and 65535")
		}
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("advertised endpoint port must be between 1 and 65535")
	}
	return nil
}

// CheckConfigValues rejects control characters in the values wgconf writes
// into a config as they are. A newline in one of them starts a new config
// line, and wg-quick runs a PostUp line as root.
func (s Site) CheckConfigValues() error {
	values := []string{s.WireGuard.PrivateKey, s.WireGuard.PublicKey, s.WireGuard.OverlayIP, s.WireGuard.AdvertisedEndpoint}
	values = append(values, s.LANSubnets...)
	if s.Fritzbox != nil {
		values = append(values, s.Fritzbox.LANAddress)
		values = append(values, s.Fritzbox.DNS...)
	}
	for _, v := range values {
		if HasControlChar(v) {
			return fmt.Errorf("site %q: value %q contains a control character", s.ID, v)
		}
	}
	return nil
}

// HasControlChar reports whether v contains a control character, including
// newline and carriage return.
func HasControlChar(v string) bool {
	return strings.IndexFunc(v, unicode.IsControl) >= 0
}

// normalizeLANAddress validates a FRITZ!Box LAN address and returns it as// a bare IP string, deriving the first usable host of the first LAN
// subnet when the input is blank. Either a bare IP ("192.168.178.1") or
// CIDR form ("192.168.178.1/24") is accepted, the prefix is redundant
// and always taken from whichever LAN subnet contains the address. The
// address must fall inside one of lanSubnets.
func normalizeLANAddress(lanAddress string, lanSubnets []string) (string, error) {
	if len(lanSubnets) == 0 {
		return "", fmt.Errorf("site: a FRITZ!Box needs at least one LAN subnet")
	}
	lanAddress = strings.TrimSpace(lanAddress)
	var ip net.IP
	if lanAddress == "" {
		_, ipnet, err := net.ParseCIDR(lanSubnets[0])
		if err != nil {
			return "", fmt.Errorf("site: %q: %w", lanSubnets[0], err)
		}
		ip = make(net.IP, len(ipnet.IP))
		copy(ip, ipnet.IP)
		incIP(ip)
	} else if h, _, err := net.ParseCIDR(lanAddress); err == nil {
		ip = h
	} else if p := net.ParseIP(lanAddress); p != nil {
		ip = p
	} else {
		return "", fmt.Errorf("site: invalid FRITZ!Box LAN address %q", lanAddress)
	}
	if ip.To4() == nil {
		return "", fmt.Errorf("site: FRITZ!Box LAN address %q is IPv6, only IPv4 is supported", lanAddress)
	}
	for _, sn := range lanSubnets {
		if _, ipnet, err := net.ParseCIDR(sn); err == nil && ipnet.Contains(ip) {
			return ip.String(), nil
		}
	}
	return "", fmt.Errorf("site: FRITZ!Box LAN address %q isn't inside any of its LAN subnets (%s)", ip, strings.Join(lanSubnets, ", "))
}

// normalizeLANSubnets trims blanks, validates every entry is parseable as a
// CIDR (address/prefix, the routing/firewall code downstream assumes
// this), and drops exact duplicates. Shared by AddSite and SetLANSubnets so
// a subnet typo is caught the same way whether it's set at creation or
// edited in later.
func normalizeLANSubnets(subnets []string) ([]string, error) {
	seen := make(map[string]bool, len(subnets))
	var out []string
	for _, s := range subnets {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.Contains(s, ":") {
			return nil, fmt.Errorf("site: LAN subnet %q is IPv6 or IPv4-mapped, only plain IPv4 is supported", s)
		}
		ip, ipnet, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("site: invalid LAN subnet %q (want CIDR form, e.g. 10.0.1.0/24): %w", s, err)
		}
		if ip.To4() == nil || ipnet.IP.To4() == nil {
			return nil, fmt.Errorf("site: LAN subnet %q is IPv6, only IPv4 is supported for now "+
				"(the overlay, firewall policies, and WireGuard AllowedIPs are all IPv4)", s)
		}
		canonical := ipnet.IP.Mask(ipnet.Mask)
		if !ip.Equal(canonical) {
			return nil, fmt.Errorf("site: LAN subnet %q has host bits set; use the network address %s", s, ipnet.String())
		}
		ones, _ := ipnet.Mask.Size()
		if ones == 0 {
			return nil, fmt.Errorf("site: LAN subnet %q covers the entire IPv4 address space", s)
		}
		norm := ipnet.String()
		if seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	return out, nil
}

// validateLANsAgainstOverlay rejects a LAN that overlaps the WireGuard overlay.
// A broad LAN such as 10.0.0.0/8 would otherwise make the hub route the
// overlay through a spoke and let a firewall drop mask other sites' overlay
// addresses.
func (inv *Inventory) validateLANsAgainstOverlay(subnets []string) error {
	overlay := inv.OverlayCIDR
	if overlay == "" {
		overlay = DefaultOverlayCIDR
	}
	for _, lan := range subnets {
		overlap, err := SubnetsOverlap(lan, overlay)
		if err != nil {
			return fmt.Errorf("site: LAN subnet %q: %w", lan, err)
		}
		if overlap {
			return fmt.Errorf("site: LAN subnet %q overlaps the WireGuard overlay %s", lan, overlay)
		}
	}
	return nil
}

// SetLANSubnets replaces the LAN subnet list for the site with the given
// id. Editing this changes what every *other* spoke needs to route
// to/allow through its firewall, the caller is responsible for
// re-syncing every non-hub site afterward, not just this one (see
// webui's handleUpdateSite).
func (inv *Inventory) SetLANSubnets(id string, subnets []string) error {
	target := inv.Find(id)
	if target == nil {
		return fmt.Errorf("site: %q not found", id)
	}
	normalized, err := normalizeLANSubnets(subnets)
	if err != nil {
		return err
	}
	if err := inv.validateLANsAgainstOverlay(normalized); err != nil {
		return err
	}
	if conflicts := inv.SubnetConflicts(id, normalized); len(conflicts) > 0 {
		return &ConflictError{Conflicts: conflicts}
	}
	if target.IsFritzbox() {
		// The box's LAN address is part of its tunnel config (AVM uses it
		// as the tunnel address) and must stay inside the new subnet set.
		// If the existing address no longer falls in any of the new
		// subnets, the box's LAN genuinely moved, re-derive a fresh one
		// from the first subnet rather than making SetLANSubnets fail with
		// no way to proceed (the operator can pin the exact address with
		// SetFritzboxLANAddress afterward).
		addr := ""
		if target.Fritzbox != nil {
			addr = target.Fritzbox.LANAddress
		}
		if _, err := normalizeLANAddress(addr, normalized); err != nil {
			addr = ""
		}
		na, err := normalizeLANAddress(addr, normalized)
		if err != nil {
			return err
		}
		if target.Fritzbox == nil {
			target.Fritzbox = &Fritzbox{}
		}
		target.Fritzbox.LANAddress = na
	}
	old := target.LANSubnets
	target.LANSubnets = normalized
	if changed := inv.rewriteExposureSubnets(id, old, normalized); changed > 0 {
		inv.Warnings = append(inv.Warnings,
			fmt.Sprintf("%d exposure entries were updated for the new LAN subnets", changed))
	}
	return nil
}

// rewriteExposureSubnets migrates policy entries that name the changed site's
// LAN. A same-length change is a positional one-to-one rewrite; otherwise
// entries for removed subnets are dropped and newly added subnets default to
// deny. It returns the number of peer entries changed.
func (inv *Inventory) rewriteExposureSubnets(id string, old, next []string) int {
	oldSet := make(map[string]bool, len(old))
	nextSet := make(map[string]bool, len(next))
	for _, subnet := range old {
		oldSet[subnet] = true
	}
	for _, subnet := range next {
		nextSet[subnet] = true
	}
	mapping := make(map[string]string, len(old))
	var removed, added []string
	for _, subnet := range old {
		if nextSet[subnet] {
			mapping[subnet] = subnet
		} else {
			removed = append(removed, subnet)
		}
	}
	for _, subnet := range next {
		if !oldSet[subnet] {
			added = append(added, subnet)
		}
	}
	if len(removed) == 1 && len(added) == 1 {
		mapping[removed[0]] = added[0]
	}

	remap := func(subnets []string) ([]string, bool) {
		if len(subnets) == 0 {
			return subnets, false
		}
		out := make([]string, 0, len(subnets))
		changed := false
		for _, subnet := range subnets {
			replacement, ok := mapping[subnet]
			if !ok {
				// The subnet was removed and has no one-to-one replacement;
				// dropping it narrows the policy (deny) rather than silently
				// allowing a new network.
				changed = true
				continue
			}
			if replacement != subnet {
				changed = true
			}
			out = append(out, replacement)
		}
		return out, changed
	}

	changed := 0
	for i := range inv.Sites {
		s := &inv.Sites[i]
		if s.Exposure == nil {
			continue
		}
		if s.ID == id {
			for j := range s.Exposure.Ingress {
				if updated, ok := remap(s.Exposure.Ingress[j].Subnets); ok {
					s.Exposure.Ingress[j].Subnets = updated
					changed++
				}
			}
		}
		for j := range s.Exposure.Egress {
			if s.Exposure.Egress[j].SiteID != id {
				continue
			}
			if updated, ok := remap(s.Exposure.Egress[j].Subnets); ok {
				s.Exposure.Egress[j].Subnets = updated
				changed++
			}
		}
	}
	return changed
}

// SetFritzboxLANAddress sets the LAN address of a KindFritzbox site (see
// Fritzbox.LANAddress). An empty address re-derives it from the first LAN
// subnet. Rejected for any other kind.
func (inv *Inventory) SetFritzboxLANAddress(id, lanAddress string) error {
	target := inv.Find(id)
	if target == nil {
		return fmt.Errorf("site: %q not found", id)
	}
	if !target.IsFritzbox() {
		return fmt.Errorf("site: %q is not a FRITZ!Box", id)
	}
	addr, err := normalizeLANAddress(lanAddress, target.LANSubnets)
	if err != nil {
		return err
	}
	if target.Fritzbox == nil {
		target.Fritzbox = &Fritzbox{}
	}
	target.Fritzbox.LANAddress = addr
	return nil
}

// SetFritzboxDNS replaces the extra DNS resolvers in a KindFritzbox site's
// AVM config. Blanks are dropped; the box's own LAN address is always
// emitted separately and doesn't need to be listed here. Rejected for any
// other kind.
func (inv *Inventory) SetFritzboxDNS(id string, dns []string) error {
	target := inv.Find(id)
	if target == nil {
		return fmt.Errorf("site: %q not found", id)
	}
	if !target.IsFritzbox() {
		return fmt.Errorf("site: %q is not a FRITZ!Box", id)
	}
	var out []string
	seen := make(map[string]bool, len(dns))
	for _, d := range dns {
		d = strings.TrimSpace(d)
		if d == "" || seen[d] {
			continue
		}
		if net.ParseIP(d) == nil {
			return fmt.Errorf("site: %q is not a valid DNS server address", d)
		}
		seen[d] = true
		out = append(out, d)
	}
	if target.Fritzbox == nil {
		target.Fritzbox = &Fritzbox{}
	}
	target.Fritzbox.DNS = out
	return nil
}

// SetConsoleCertURL sets (or, with an empty string, clears) the URL a site's
// console public certificate is fetched from each sync. Only an absolute
// https URL is accepted: the fetched certificate becomes a trust anchor, so
// the fetch must be authenticated. Checking here also catches a typo before
// it surfaces as a sync-time fetch failure. See Site.ConsoleCertURL.
func (inv *Inventory) SetConsoleCertURL(id, rawURL string) error {
	target := inv.Find(id)
	if target == nil {
		return fmt.Errorf("site: %q not found", id)
	}
	rawURL = strings.TrimSpace(rawURL)
	if rawURL != "" {
		u, err := url.Parse(rawURL)
		if err != nil || u.Host == "" || u.Scheme != "https" {
			return fmt.Errorf("site: console certificate URL %q must be an absolute https URL", rawURL)
		}
	}
	target.ConsoleCertURL = rawURL
	return nil
}

// SetExposure replaces a site's reachability policy. Nil makes it fully
// open. It validates that every peer exists and is not the hub, and that
// every subnet is a valid CIDR. Changing exposure changes other sites'
// routes, so the caller must re-sync every non-hub site.
func (inv *Inventory) SetExposure(id string, e *Exposure) error {
	target := inv.Find(id)
	if target == nil {
		return fmt.Errorf("site: %q not found", id)
	}
	if e != nil {
		if err := normalizeExposureSubnets(e); err != nil {
			return err
		}
		if err := inv.validateExposure(id, e); err != nil {
			return err
		}
	}
	target.Exposure = e
	return nil
}

func normalizeExposureSubnets(e *Exposure) error {
	for _, peers := range [][]PeerExposure{e.Egress, e.Ingress} {
		for i := range peers {
			normalized, err := normalizeLANSubnets(peers[i].Subnets)
			if err != nil {
				return err
			}
			peers[i].Subnets = normalized
		}
	}
	return nil
}

func (inv *Inventory) validateExposure(id string, e *Exposure) error {
	target := inv.Find(id)
	if target == nil {
		return fmt.Errorf("site: %q not found", id)
	}
	for _, dir := range []struct {
		name  string
		peers []PeerExposure
		own   bool
	}{
		{"egress", e.Egress, false},
		{"ingress", e.Ingress, true},
	} {
		for _, p := range dir.peers {
			if p.SiteID == id {
				return fmt.Errorf("site: exposure %s lists %q, which is the site itself", dir.name, id)
			}
			other := inv.Find(p.SiteID)
			if other == nil {
				return fmt.Errorf("site: exposure %s references unknown site %q", dir.name, p.SiteID)
			}
			if other.Role == RoleHub {
				return fmt.Errorf("site: exposure %s references the hub %q, which has no routable LAN subnets", dir.name, p.SiteID)
			}
			normalized, err := normalizeLANSubnets(p.Subnets)
			if err != nil {
				return fmt.Errorf("site: exposure %s for %q: %w", dir.name, p.SiteID, err)
			}
			if p.AllSubnets {
				continue
			}
			allowed := make(map[string]bool)
			if dir.own {
				for _, subnet := range target.LANSubnets {
					allowed[subnet] = true
				}
			} else {
				for _, subnet := range other.LANSubnets {
					allowed[subnet] = true
				}
			}
			for _, subnet := range normalized {
				if !allowed[subnet] {
					owner := p.SiteID
					if dir.own {
						owner = id
					}
					return fmt.Errorf("site: exposure %s for %q references %s, which is not one of %q's LAN subnets",
						dir.name, p.SiteID, subnet, owner)
				}
			}
		}
	}
	return nil
}

// SetDisabledPeers replaces the peers whose routes out of id are disabled.
// Nil or empty enables everything. Every peer must exist, be a spoke and not
// be id; blanks are dropped and duplicates collapsed. The caller must
// re-sync id afterward; no other site's state changes.
func (inv *Inventory) SetDisabledPeers(id string, peers []string) error {
	target := inv.Find(id)
	if target == nil {
		return fmt.Errorf("site: %q not found", id)
	}
	normalized, err := inv.normalizeDisabledPeers(id, peers)
	if err != nil {
		return err
	}
	target.DisabledPeers = normalized
	return nil
}

func (inv *Inventory) normalizeDisabledPeers(id string, peers []string) ([]string, error) {
	seen := make(map[string]bool, len(peers))
	var out []string
	for _, p := range peers {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		if p == id {
			return nil, fmt.Errorf("site: cannot disable routes from %q to itself", id)
		}
		other := inv.Find(p)
		if other == nil {
			return nil, fmt.Errorf("site: disabled peers references unknown site %q", p)
		}
		if other.Role == RoleHub {
			return nil, fmt.Errorf("site: disabled peers references the hub %q, which has no routable LAN subnets", p)
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}

// DeleteSite removes the site with the given id from the inventory. The
// caller still has to call Save.
//
// The last hub cannot be deleted: routes, policies and WireGuard configs all
// need a hub. Additional hubs are accepted (multi-hub delivery is still
// coming), so a hub may be removed while another remains.
func (inv *Inventory) DeleteSite(id string) error {
	hubs := 0
	for i := range inv.Sites {
		if inv.Sites[i].Role == RoleHub {
			hubs++
		}
	}
	for i := range inv.Sites {
		if inv.Sites[i].ID != id {
			continue
		}
		if inv.Sites[i].Role == RoleHub && hubs <= 1 {
			return fmt.Errorf("site: %q is the last hub, deleting it isn't supported", id)
		}
		inv.Sites = append(inv.Sites[:i], inv.Sites[i+1:]...)
		// Drop any exposure entries that referenced the removed site, so a
		// later site reusing the same id can't inherit stale relationships
		// (and the stored policy can't reference a site that's gone). Same
		// for disabled-peer entries.
		for j := range inv.Sites {
			pruneExposurePeer(inv.Sites[j].Exposure, id)
			inv.Sites[j].DisabledPeers = dropString(inv.Sites[j].DisabledPeers, id)
		}
		return nil
	}
	return fmt.Errorf("site: %q not found", id)
}

func pruneExposurePeer(e *Exposure, siteID string) {
	if e == nil {
		return
	}
	e.Egress = dropPeer(e.Egress, siteID)
	e.Ingress = dropPeer(e.Ingress, siteID)
}

func dropPeer(peers []PeerExposure, siteID string) []PeerExposure {
	out := peers[:0]
	for _, p := range peers {
		if p.SiteID != siteID {
			out = append(out, p)
		}
	}
	return out
}

func dropString(in []string, v string) []string {
	out := in[:0]
	for _, s := range in {
		if s != v {
			out = append(out, s)
		}
	}
	return out
}

// Conflict describes one address range that blocks a site's sync: either
// two sites declaring overlapping LAN subnets, or, when ExistingRoute is
// set, a pre-existing static route already on a site's console whose
// destination overlaps another site's LAN. The latter must not be read as
// "this console owns CIDR": the route's destination is the *other* site's
// range, not this one's own LAN. It's surfaced separately so the operator
// is told to remove that route first, rather than chasing a phantom subnet
// on the console.
type Conflict struct {
	SiteID, CIDR           string
	OtherSiteID, OtherCIDR string
	// ExistingRoute is the name of the unmanaged route on SiteID's console
	// that prompted this conflict, empty for an inventory-level overlap.
	ExistingRoute string
}

func (c Conflict) String() string {
	if c.ExistingRoute != "" {
		return fmt.Sprintf("%s already has a static route %q to %s, which overlaps %s's LAN %s, remove that route before syncing this site",
			c.SiteID, c.ExistingRoute, c.CIDR, c.OtherSiteID, c.OtherCIDR)
	}
	return fmt.Sprintf("%s's %s overlaps %s's %s", c.SiteID, c.CIDR, c.OtherSiteID, c.OtherCIDR)
}

// ConflictError is returned when a subnet conflict blocks a sync. Callers
// (routesync, firewallsync) pause, disable, not delete, whatever they
// already manage for the affected site rather than push routes/policies
// on top of an ambiguous address range. Use errors.As to detect this
// specific case where callers need to react differently than to a plain
// network/API error (see routesync/firewallsync doc comments).
type ConflictError struct {
	Conflicts []Conflict
}

func (e *ConflictError) Error() string {
	var b strings.Builder
	b.WriteString("subnet conflict: ")
	for i, c := range e.Conflicts {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(c.String())
	}
	return b.String()
}

// SubnetsOverlap reports whether two CIDR strings describe overlapping
// address ranges, not just string equality: 10.0.1.0/24 and
// 10.0.1.128/25 overlap despite being different strings, and this catches
// that. Errors if either isn't a valid CIDR.
func SubnetsOverlap(a, b string) (bool, error) {
	_, na, err := net.ParseCIDR(a)
	if err != nil {
		return false, fmt.Errorf("site: %q: %w", a, err)
	}
	_, nb, err := net.ParseCIDR(b)
	if err != nil {
		return false, fmt.Errorf("site: %q: %w", b, err)
	}
	return na.Contains(nb.IP) || nb.Contains(na.IP), nil
}

// SubnetConflicts checks candidate subnets, which may belong to a site
// that doesn't exist in inv yet (AddSite) or does (SetLANSubnets), hence
// excludeSiteID rather than reading the site's current subnets itself:
// against every other site's declared LANSubnets, returning every overlap
// found. Malformed CIDRs are skipped rather than erroring here;
// normalizeLANSubnets is the place that rejects those.
func (inv *Inventory) SubnetConflicts(excludeSiteID string, subnets []string) []Conflict {
	var out []Conflict
	for _, other := range inv.Sites {
		if other.ID == excludeSiteID {
			continue
		}
		for _, o := range other.LANSubnets {
			for _, s := range subnets {
				if overlap, err := SubnetsOverlap(s, o); err == nil && overlap {
					out = append(out, Conflict{SiteID: excludeSiteID, CIDR: s, OtherSiteID: other.ID, OtherCIDR: o})
				}
			}
		}
	}
	return out
}

func incIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			return
		}
	}
}
