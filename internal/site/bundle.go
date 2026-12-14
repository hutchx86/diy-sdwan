// Inventory bundles: a self-describing, versioned wrapper around an
// Inventory, used for backup/restore and config export/import (the CLI's
// backup/export/import/restore commands, and the web UI's "backup"
// download / import form).
//
// A bundle is deliberately a *different* file from the live sites.json:
// the envelope records what produced it and when, so a restore/import can
// tell a real export from a hand-edited or unrelated JSON file, and can
// refuse a future format it doesn't understand instead of silently
// misreading it. The wrapped Inventory itself is byte-for-byte the same
// shape sites.json uses, so a raw sites.json can still be imported (see
// ParseBundle).
package site

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/wgkeys"
)

const (
	// BundleFormat is the "format" marker every bundle carries. A file
	// without it is treated as a bare Inventory (see ParseBundle).
	BundleFormat = "sdwand-inventory"
	// BundleVersion is the envelope schema version. Bump it only for a
	// change that older builds could misread; adding fields is
	// backward-compatible and doesn't need a bump.
	BundleVersion = 1
)

// Bundle is an Inventory plus provenance, as written by backup/export.
type Bundle struct {
	Format        string    `json:"format"`
	FormatVersion int       `json:"formatVersion"`
	ExportedAt    time.Time `json:"exportedAt"`
	Host          string    `json:"host,omitempty"`
	// Redacted is true when secrets were stripped (see Redact). A redacted
	// bundle is readable/shareable but cannot be restored on its own, it
	// can only be merged into an inventory that already holds the secrets.
	Redacted  bool      `json:"redacted"`
	Inventory Inventory `json:"inventory"`
}

// NewBundle wraps inv in the bundle envelope. redact strips secrets from
// the copy (the caller's Inventory is not modified). Provenance is
// best-effort: a hostname lookup failure just leaves Host empty.
//
// This does not validate inv, an operator should always be able to
// back up whatever is on disk, even a hand-edited file that would fail
// validation, rather than being locked out of a rescue copy. ParseBundle
// validates on the way back in.
func NewBundle(inv *Inventory, redact bool) Bundle {
	b := Bundle{
		Format:        BundleFormat,
		FormatVersion: BundleVersion,
		ExportedAt:    time.Now().UTC(),
		Redacted:      redact,
		Inventory:     *inv.Clone(),
	}
	if host, err := os.Hostname(); err == nil {
		b.Host = host
	}
	if redact {
		b.Inventory.Redact()
	}
	return b
}

// Marshal renders the bundle as indented JSON with a trailing newline.
func (b Bundle) Marshal() ([]byte, error) {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("site: encoding bundle: %w", err)
	}
	return append(data, '\n'), nil
}

// WriteFile renders the bundle and writes it to path crash-atomically,
// 0600 (it contains API keys and WireGuard private keys unless redacted).
func (b Bundle) WriteFile(path string) error {
	data, err := b.Marshal()
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o600)
}

// ParseBundle parses either an sdwand bundle or a bare inventory
// JSON (a sites.json). Validation happens here, on the way in: a bundle
// that parses but describes an impossible inventory (duplicate site IDs,
// no hub, overlapping subnets, an overlay address outside the overlay
// CIDR...) is rejected rather than loaded and acted on. It does *not*
// require secrets, a redacted bundle parses fine, and the caller decides
// whether a redacted source is acceptable for the operation at hand (see
// MergeFrom / Restore).
func ParseBundle(data []byte) (*Bundle, error) {
	var b Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("site: parsing bundle: %w", err)
	}

	if b.Format == "" && b.FormatVersion == 0 {
		// No envelope, accept a bare sites.json, wrapping it in one.
		var raw Inventory
		if err := json.Unmarshal(data, &raw); err != nil {
			return nil, fmt.Errorf("site: parsing bundle: %w", err)
		}
		if raw.Topology == "" && len(raw.Sites) == 0 {
			return nil, fmt.Errorf("site: not an inventory bundle (no format header and no sites)")
		}
		if raw.OverlayCIDR == "" {
			raw.OverlayCIDR = DefaultOverlayCIDR
		}
		b = Bundle{
			Format:        BundleFormat,
			FormatVersion: BundleVersion,
			ExportedAt:    time.Now().UTC(),
			Inventory:     raw,
		}
	} else {
		if b.Format != BundleFormat {
			return nil, fmt.Errorf("site: not an sdwand inventory bundle (format %q, want %q)", b.Format, BundleFormat)
		}
		if b.FormatVersion != BundleVersion {
			return nil, fmt.Errorf("site: unsupported bundle format version %d (this build understands version %d)", b.FormatVersion, BundleVersion)
		}
		if b.Inventory.OverlayCIDR == "" {
			b.Inventory.OverlayCIDR = DefaultOverlayCIDR
		}
	}

	if err := b.Inventory.Validate(); err != nil {
		return nil, fmt.Errorf("site: invalid inventory in bundle: %w", err)
	}
	return &b, nil
}

// Redact strips the secrets from every site in place: the Integration API
// key, the WireGuard private key, and the pinned console-certificate
// fingerprint. Public keys, overlay IPs, subnets, and exposure policy stay
// they're what makes a redacted export useful for review/sharing without
// handing over anything that authenticates or decrypts.
func (inv *Inventory) Redact() {
	for i := range inv.Sites {
		inv.Sites[i].APIKey = ""
		inv.Sites[i].WireGuard.PrivateKey = ""
		inv.Sites[i].ConsoleCertFingerprint = ""
	}
}

// Clone returns a deep copy of inv, slices and the Exposure pointer tree
// are copied too, so mutating one inventory (e.g. a MergeFrom source or a
// redaction) can never reach through into another.
func (inv *Inventory) Clone() *Inventory {
	if inv == nil {
		return nil
	}
	out := &Inventory{Topology: inv.Topology, OverlayCIDR: inv.OverlayCIDR}
	out.Sites = make([]Site, len(inv.Sites))
	for i := range inv.Sites {
		out.Sites[i] = *inv.Sites[i].clone()
	}
	return out
}

func (s Site) clone() *Site {
	c := s
	if s.LANSubnets != nil {
		c.LANSubnets = append([]string(nil), s.LANSubnets...)
	}
	if s.DisabledPeers != nil {
		c.DisabledPeers = append([]string(nil), s.DisabledPeers...)
	}
	if s.Exposure != nil {
		c.Exposure = s.Exposure.clone()
	}
	if s.Fritzbox != nil {
		f := *s.Fritzbox
		if s.Fritzbox.DNS != nil {
			f.DNS = append([]string(nil), s.Fritzbox.DNS...)
		}
		c.Fritzbox = &f
	}
	return &c
}

func (e *Exposure) clone() *Exposure {
	if e == nil {
		return nil
	}
	c := *e
	c.Egress = clonePeerExposures(e.Egress)
	c.Ingress = clonePeerExposures(e.Ingress)
	return &c
}

func clonePeerExposures(in []PeerExposure) []PeerExposure {
	if in == nil {
		return nil
	}
	out := make([]PeerExposure, len(in))
	for i := range in {
		out[i] = in[i]
		if in[i].Subnets != nil {
			out[i].Subnets = append([]string(nil), in[i].Subnets...)
		}
	}
	return out
}

// Validate reports whether inv is an inventory the daemon can operate on,
// without mutating it. It checks the topology and overlay CIDR, unique site
// IDs and roles, exactly one hub, non-overlapping IPv4 LAN subnets, one
// unique overlay IP per site inside the CIDR, and that every Exposure
// reference resolves to a non-hub site. Secret presence is checked by
// ValidateSecrets so a redacted inventory can still pass.
func (inv *Inventory) Validate() error {
	var errs []error

	switch inv.Topology {
	case TopologyHubSpoke, TopologyMesh:
	case "":
		errs = append(errs, errors.New("topology is empty"))
	default:
		errs = append(errs, fmt.Errorf("unknown topology %q", inv.Topology))
	}

	overlayCIDR := inv.OverlayCIDR
	if overlayCIDR == "" {
		overlayCIDR = DefaultOverlayCIDR
	}
	_, overlayNet, overlayErr := parseIPv4CIDR(overlayCIDR)
	if overlayErr != nil {
		errs = append(errs, fmt.Errorf("overlay CIDR: %w", overlayErr))
	}

	seenID := make(map[string]bool, len(inv.Sites))
	seenIP := make(map[string]bool, len(inv.Sites))
	hubs := 0
	for i := range inv.Sites {
		s := &inv.Sites[i]

		if s.ID == "" {
			errs = append(errs, errors.New("a site has an empty id"))
		} else if !ValidID(s.ID) {
			errs = append(errs, fmt.Errorf("site id %q must match %s", s.ID, siteIDPattern))
		} else if seenID[s.ID] {
			errs = append(errs, fmt.Errorf("duplicate site id %q", s.ID))
		} else {
			seenID[s.ID] = true
		}

		switch s.Role {
		case RoleHub:
			hubs++
		case RoleSpoke:
		default:
			errs = append(errs, fmt.Errorf("site %q has invalid role %q", s.ID, s.Role))
		}

		if normalized, err := normalizeLANSubnets(s.LANSubnets); err != nil {
			errs = append(errs, fmt.Errorf("site %q: %w", s.ID, err))
		} else if err := inv.validateLANsAgainstOverlay(normalized); err != nil {
			errs = append(errs, fmt.Errorf("site %q: %w", s.ID, err))
		}

		switch s.Kind {
		case "", KindUniFi, KindFritzbox:
		default:
			errs = append(errs, fmt.Errorf("site %q has invalid kind %q", s.ID, s.Kind))
		}
		if s.WireGuard.ListenPort != 0 && (s.WireGuard.ListenPort < 1 || s.WireGuard.ListenPort > 65535) {
			errs = append(errs, fmt.Errorf("site %q has listen port %d outside 1..65535", s.ID, s.WireGuard.ListenPort))
		}
		if err := ValidateAdvertisedEndpoint(s.WireGuard.AdvertisedEndpoint); err != nil {
			errs = append(errs, fmt.Errorf("site %q: %w", s.ID, err))
		}
		if HasControlChar(s.Name) {
			errs = append(errs, fmt.Errorf("site %q: name %q contains a control character", s.ID, s.Name))
		}
		if err := s.CheckConfigValues(); err != nil {
			errs = append(errs, err)
		}
		if s.ConsoleCertURL != "" {
			if u, err := url.Parse(s.ConsoleCertURL); err != nil || u.Scheme != "https" || u.Host == "" {
				errs = append(errs, fmt.Errorf("site %q consoleCertURL must be an https URL", s.ID))
			}
		}

		if s.IsFritzbox() {
			// A FRITZ!Box is never allocated an overlay IP, AVM uses the
			// box's own LAN address as its tunnel address, so that address
			// (validated inside its declared subnets) is what has to be
			// present instead.
			if s.Fritzbox == nil || s.Fritzbox.LANAddress == "" {
				errs = append(errs, fmt.Errorf("FRITZ!Box %q has no LAN address", s.ID))
			} else if _, err := normalizeLANAddress(s.Fritzbox.LANAddress, s.LANSubnets); err != nil {
				errs = append(errs, fmt.Errorf("site %q: %w", s.ID, err))
			}
		} else {
			ipStr := s.WireGuard.OverlayIP
			if ipStr == "" {
				// Required: wgconf and routesync both hard-fail without it, so a
				// missing overlay IP has to be caught at import time, not at the
				// first sync.
				errs = append(errs, fmt.Errorf("site %q has no overlay IP", s.ID))
			} else {
				ip, siteNet, err := parseIPv4CIDR(ipStr)
				if err != nil {
					errs = append(errs, fmt.Errorf("site %q: overlay IP: %w", s.ID, err))
				} else if ones, _ := siteNet.Mask.Size(); ones != 32 {
					errs = append(errs, fmt.Errorf("site %q: overlay IP %s must be a single /32 address", s.ID, ipStr))
				} else if overlayNet != nil && !overlayNet.Contains(ip) {
					errs = append(errs, fmt.Errorf("site %q: overlay IP %s is outside the overlay CIDR %s", s.ID, ipStr, overlayCIDR))
				} else if seenIP[ip.String()] {
					errs = append(errs, fmt.Errorf("duplicate overlay IP %s (site %q)", ipStr, s.ID))
				} else {
					seenIP[ip.String()] = true
				}
			}
		}

		if s.Exposure != nil {
			if err := inv.validateExposure(s.ID, s.Exposure); err != nil {
				errs = append(errs, err)
			}
		}

		if len(s.DisabledPeers) > 0 {
			if _, err := inv.normalizeDisabledPeers(s.ID, s.DisabledPeers); err != nil {
				errs = append(errs, err)
			}
		}
	}

	if inv.Topology == TopologyHubSpoke && len(inv.Sites) > 0 && hubs < 1 {
		errs = append(errs, fmt.Errorf("hub-and-spoke inventory has %d hubs, need at least 1", hubs))
	}

	errs = append(errs, inv.subnetOverlaps()...)
	return errors.Join(errs...)
}

// ValidateSecrets reports whether every site has the credentials the
// sdwand needs to reach it: an Integration API key and a WireGuard
// keypair. A redacted bundle fails this on purpose, which is how a
// restore/import refuses to load one as a standalone config.
func (inv *Inventory) ValidateSecrets() error {
	var errs []error
	for i := range inv.Sites {
		s := &inv.Sites[i]
		// A FRITZ!Box has no Integration API key (no console API at all).
		if s.IsUniFi() && s.APIKey == "" {
			errs = append(errs, fmt.Errorf("site %q has no Integration API key", s.ID))
		}
		if s.WireGuard.PrivateKey == "" {
			errs = append(errs, fmt.Errorf("site %q has no WireGuard private key", s.ID))
		}
		if s.WireGuard.PublicKey == "" {
			errs = append(errs, fmt.Errorf("site %q has no WireGuard public key", s.ID))
		} else if s.WireGuard.PrivateKey != "" {
			derived, err := wgkeys.PublicFromPrivate(s.WireGuard.PrivateKey)
			if err != nil {
				errs = append(errs, fmt.Errorf("site %q: %w", s.ID, err))
			} else if derived != s.WireGuard.PublicKey {
				errs = append(errs, fmt.Errorf("site %q has a mismatched WireGuard keypair", s.ID))
			}
		}
	}
	return errors.Join(errs...)
}

// subnetOverlaps returns every pair of sites whose declared LAN subnets
// overlap, across all sites. Unlike SubnetConflicts (which checks one
// candidate site against the rest), this is the whole-inventory check
// Validate runs.
func (inv *Inventory) subnetOverlaps() []error {
	var errs []error
	for i := range inv.Sites {
		for j := i + 1; j < len(inv.Sites); j++ {
			a, b := &inv.Sites[i], &inv.Sites[j]
			for _, sa := range a.LANSubnets {
				for _, sb := range b.LANSubnets {
					overlap, err := SubnetsOverlap(sa, sb)
					if err != nil || !overlap {
						continue // malformed CIDRs are reported by Validate itself
					}
					errs = append(errs, fmt.Errorf("sites %q and %q declare overlapping LAN subnets %s and %s", a.ID, b.ID, sa, sb))
				}
			}
		}
	}
	return errs
}

func parseIPv4CIDR(s string) (ip4 net.IP, n *net.IPNet, err error) {
	if strings.Contains(s, ":") {
		return nil, nil, fmt.Errorf("%q is IPv6 or IPv4-mapped, only plain IPv4 is supported", s)
	}
	ip, ipnet, err := net.ParseCIDR(s)
	if err != nil {
		return nil, nil, fmt.Errorf("%q is not a valid CIDR: %w", s, err)
	}
	if ip.To4() == nil || ipnet.IP.To4() == nil {
		return nil, nil, fmt.Errorf("%q is IPv6, only IPv4 is supported", s)
	}
	if !ip.Equal(ipnet.IP.Mask(ipnet.Mask)) {
		return nil, nil, fmt.Errorf("%q has host bits set; use the network address %s", s, ipnet.String())
	}
	return ip, ipnet, nil
}

// MergeResult summarises what MergeFrom did.
type MergeResult struct {
	Added   []string
	Updated []string
	Skipped []string
}

// Empty reports whether the merge changed nothing.
func (r MergeResult) Empty() bool {
	return len(r.Added) == 0 && len(r.Updated) == 0 && len(r.Skipped) == 0
}

// MergeFrom merges src into inv. New sites are added, existing ones are
// left alone unless overwrite is set, and inv is mutated only if the result
// is valid. A redacted source can update existing sites but cannot add one,
// since it carries no credentials. Merging into an empty inventory adopts
// src's topology and overlay CIDR; otherwise topology is unchanged.
func (inv *Inventory) MergeFrom(src *Inventory, srcRedacted, overwrite bool) (MergeResult, error) {
	if err := src.Validate(); err != nil {
		return MergeResult{}, fmt.Errorf("site: source inventory is invalid: %w", err)
	}

	merged := inv.Clone()
	if len(merged.Sites) == 0 {
		if src.Topology != "" {
			merged.Topology = src.Topology
		}
		if src.OverlayCIDR != "" {
			merged.OverlayCIDR = src.OverlayCIDR
		}
	}
	if merged.OverlayCIDR == "" {
		merged.OverlayCIDR = src.OverlayCIDR
	}
	if merged.OverlayCIDR == "" {
		merged.OverlayCIDR = DefaultOverlayCIDR
	}

	var res MergeResult
	for i := range src.Sites {
		s := src.Sites[i]
		existing := merged.Find(s.ID)
		switch {
		case existing == nil:
			if srcRedacted {
				return MergeResult{}, fmt.Errorf("site: %q is only in the redacted bundle and has no API key/private key, a redacted export can't add a new site", s.ID)
			}
			merged.Sites = append(merged.Sites, *s.clone())
			res.Added = append(res.Added, s.ID)
		case !overwrite:
			res.Skipped = append(res.Skipped, s.ID)
		default:
			updated := *s.clone()
			if srcRedacted {
				// The stored key stays, so it must not follow the console
				// to a host the bundle chose.
				if updated.ConsoleAddr != existing.ConsoleAddr {
					return MergeResult{}, fmt.Errorf("site: the redacted bundle changes %q's console address from %q to %q; a redacted merge keeps the stored API key, so change the address on the site itself or import a full export",
						s.ID, existing.ConsoleAddr, updated.ConsoleAddr)
				}
				updated.APIKey = existing.APIKey
				// The source has no private key and may belong to a different
				// deployment. Preserve the target's complete WireGuard block so
				// a public key is never paired with another private key.
				updated.WireGuard = existing.WireGuard
				if updated.ConsoleCertFingerprint == "" {
					updated.ConsoleCertFingerprint = existing.ConsoleCertFingerprint
				}
			}
			*existing = updated
			res.Updated = append(res.Updated, s.ID)
		}
	}

	if err := merged.Validate(); err != nil {
		return MergeResult{}, fmt.Errorf("site: merging would produce an invalid inventory: %w", err)
	}
	if !srcRedacted {
		if err := merged.ValidateSecrets(); err != nil {
			return MergeResult{}, fmt.Errorf("site: merged inventory is missing credentials: %w", err)
		}
	}

	*inv = *merged
	return res, nil
}

// BackupPath returns the conventional sibling path for a backup/restore
// copy of path, e.g. /etc/sdwand/sites-backup-20260914T120000Z.json
// for /etc/sdwand/sites.json. label distinguishes the kinds of copy
// (e.g. "backup", "pre-restore").
func BackupPath(path, label string, t time.Time) string {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	return filepath.Join(dir, fmt.Sprintf("%s-%s-%s%s", stem, label, t.UTC().Format("20060102T150405Z"), ext))
}

// Restore replaces the inventory at path with inv, under the same
// cross-process lock Update uses. When keepSafetyCopy is set and a file
// already exists at path, its contents are first written to a timestamped
// sibling (see BackupPath), so an accidental restore is recoverable. The
// safety copy's path is returned, empty when none was made.
func Restore(path string, inv *Inventory, keepSafetyCopy bool) (string, error) {
	if err := inv.Validate(); err != nil {
		return "", err
	}

	unlock, err := lockInventory(path)
	if err != nil {
		return "", err
	}
	defer unlock()

	var safetyPath string
	if keepSafetyCopy {
		if old, err := os.ReadFile(path); err == nil {
			safetyPath = BackupPath(path, "pre-restore", time.Now())
			if err := writeFileAtomic(safetyPath, old, 0o600); err != nil {
				return "", err
			}
		} else if !os.IsNotExist(err) {
			return "", fmt.Errorf("site: reading existing inventory for safety copy: %w", err)
		}
	}

	if err := inv.Save(path); err != nil {
		return "", err
	}
	return safetyPath, nil
}
