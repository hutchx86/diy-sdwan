// Package hubwg applies the hub's WireGuard server config to this host: it
// writes wgconf.HubConfig's output and runs wg-quick, sysctl and wg locally.
// It never touches a remote host.
//
// It requires wireguard-tools and CAP_NET_ADMIN or root. See
// deploy/systemd/sdwand.service for the unit configuration.
package hubwg

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/hutchx86/diy-sdwan/internal/site"
	"github.com/hutchx86/diy-sdwan/internal/wgconf"
)

// Runner executes an external command and returns its combined output.
// A seam for tests, ExecRunner is the real implementation.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ExecRunner shells out to the real binaries. Requires wireguard-tools
// (`wg`, `wg-quick`) on PATH and enough privilege (CAP_NET_ADMIN or root)
// to create/configure network interfaces and run `sysctl -w`.
func ExecRunner() Runner {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, name, args...).CombinedOutput()
	}
}

// Applier writes a hub WireGuard config to disk and (re)applies it to a
// live interface.
type Applier struct {
	// Iface is the WireGuard interface name, e.g. "wg0". Required.
	Iface string
	// ConfigDir is the directory config files live in, e.g.
	// "/etc/wireguard" (wg-quick's own convention: it looks for
	// <ConfigDir>/<Iface>.conf by interface name alone, so this must be
	// a directory wg-quick itself is willing to search, in practice
	// that means /etc/wireguard, not an arbitrary path).
	ConfigDir string
	Run       Runner
}

// Apply writes configText to the interface's config file (0600, it contains
// the hub's private key) and applies it. A missing interface gets a full
// `wg-quick up`. An existing one is updated in place with `wg syncconf` plus
// route reconciliation for the AllowedIPs delta, because a full down/up
// would drop every peer's session, not just the one that changed.
func (a Applier) Apply(ctx context.Context, configText string) error {
	if a.Iface == "" {
		return fmt.Errorf("hubwg: Iface must be set")
	}
	dir := a.ConfigDir
	if dir == "" {
		dir = "/etc/wireguard"
	}
	path := filepath.Join(dir, a.Iface+".conf")

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("hubwg: creating %s: %w", dir, err)
	}
	if err := os.WriteFile(path, []byte(configText), 0o600); err != nil {
		return fmt.Errorf("hubwg: writing %s: %w", path, err)
	}

	if _, err := a.Run(ctx, "ip", "link", "show", a.Iface); err != nil {
		// Doesn't exist yet (or `ip` itself failed, either way, the
		// safest recovery is the same full bring-up wg-quick would do
		// from scratch). "down" first is belt-and-suspenders in case a
		// previous run left something half-configured.
		a.Run(ctx, "wg-quick", "down", a.Iface)
		if out, err := a.Run(ctx, "wg-quick", "up", a.Iface); err != nil {
			return fmt.Errorf("hubwg: wg-quick up %s: %w: %s", a.Iface, err, out)
		}
		return nil
	}

	stripped, err := a.Run(ctx, "wg-quick", "strip", path)
	if err != nil {
		return fmt.Errorf("hubwg: wg-quick strip %s: %w: %s", path, err, stripped)
	}
	strippedPath := path + ".stripped"
	if err := os.WriteFile(strippedPath, stripped, 0o600); err != nil {
		return fmt.Errorf("hubwg: writing %s: %w", strippedPath, err)
	}
	defer os.Remove(strippedPath)
	if out, err := a.Run(ctx, "wg", "syncconf", a.Iface, strippedPath); err != nil {
		return fmt.Errorf("hubwg: wg syncconf %s: %w: %s", a.Iface, err, out)
	}
	return a.reconcileRoutes(ctx, configText)
}

// reconcileRoutes brings the system routing table for a.Iface in line
// with configText's AllowedIPs (the union across every [Peer] block:
// what wg-quick itself would install), adding what's missing and
// removing what's no longer wanted. Never removes the interface's own
// address (parsed from configText's "Address = " line) even though it
// never appears in any peer's AllowedIPs, that route belongs to the
// interface's own address assignment, not to a peer, and isn't this
// function's to touch.
func (a Applier) reconcileRoutes(ctx context.Context, configText string) error {
	desired := parseAllowedIPs(configText)
	ownAddress := parseInterfaceAddress(configText)

	out, err := a.Run(ctx, "ip", "route", "show", "dev", a.Iface)
	if err != nil {
		return fmt.Errorf("hubwg: listing routes on %s: %w: %s", a.Iface, err, out)
	}
	existing := parseRouteShow(string(out))

	for cidr := range desired {
		if existing[cidr] {
			continue
		}
		if out, err := a.Run(ctx, "ip", "route", "add", cidr, "dev", a.Iface); err != nil {
			return fmt.Errorf("hubwg: adding route %s dev %s: %w: %s", cidr, a.Iface, err, out)
		}
	}
	for cidr := range existing {
		if desired[cidr] || cidr == ownAddress {
			continue
		}
		if out, err := a.Run(ctx, "ip", "route", "del", cidr, "dev", a.Iface); err != nil {
			return fmt.Errorf("hubwg: removing stale route %s dev %s: %w: %s", cidr, a.Iface, err, out)
		}
	}
	return nil
}

// parseAllowedIPs collects every "AllowedIPs = ..." value across every
// [Peer] block in a wg-quick-style config text, normalized (bare host
// addresses get an implicit /32, matching CIDR notation throughout).
func parseAllowedIPs(configText string) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(configText, "\n") {
		line = strings.TrimSpace(line)
		rest, ok := strings.CutPrefix(line, "AllowedIPs")
		if !ok {
			continue
		}
		_, val, ok := strings.Cut(rest, "=")
		if !ok {
			continue
		}
		for _, cidr := range strings.Split(val, ",") {
			if cidr = strings.TrimSpace(cidr); cidr != "" {
				out[normalizeCIDR(cidr)] = true
			}
		}
	}
	return out
}

// parseInterfaceAddress extracts the "Address = ..." value from a
// wg-quick-style config's [Interface] block, normalized like
// parseAllowedIPs so it compares equal to how the same address would
// show up in `ip route show`.
func parseInterfaceAddress(configText string) string {
	for _, line := range strings.Split(configText, "\n") {
		line = strings.TrimSpace(line)
		rest, ok := strings.CutPrefix(line, "Address")
		if !ok {
			continue
		}
		_, val, ok := strings.Cut(rest, "=")
		if !ok {
			continue
		}
		if addr := strings.TrimSpace(val); addr != "" {
			return normalizeCIDR(addr)
		}
	}
	return ""
}

// parseRouteShow extracts the destination CIDR from each line of `ip
// route show dev <iface>` output, normalized like parseAllowedIPs. Skips
// a default route line ("default via ..."), never something this
// package would itself install or need to remove.
func parseRouteShow(output string) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] == "default" {
			continue
		}
		out[normalizeCIDR(fields[0])] = true
	}
	return out
}

// normalizeCIDR adds an implicit /32 to a bare IP (both AllowedIPs
// entries and `ip route show` output routinely omit it for single-host
// routes), so the two can be compared as plain strings.
func normalizeCIDR(s string) string {
	if !strings.Contains(s, "/") {
		return s + "/32"
	}
	return s
}

// DefaultForwardingDropIn is where EnableForwarding persists IPv4
// forwarding across reboots unless overridden.
const DefaultForwardingDropIn = "/etc/sysctl.d/99-sdwand-forwarding.conf"

// EnableForwarding turns on IPv4 forwarding, both at runtime (sysctl -w,
// takes effect immediately) and persistently (a sysctl.d drop-in at
// dropInPath, pass DefaultForwardingDropIn in production, so it
// survives a reboot without this ever needing to run again). Without
// this the hub's kernel won't relay traffic between spokes at all:
// packets would arrive on wg0 addressed to another peer and just be
// dropped, no NAT needed on top since every address in play (overlay IPs
// and every site's LAN) is unique and globally routable within the
// overlay by construction (site.SubnetConflicts is what keeps it that
// way).
func EnableForwarding(ctx context.Context, run Runner, dropInPath string) error {
	if out, err := run(ctx, "sysctl", "-w", "net.ipv4.ip_forward=1"); err != nil {
		return fmt.Errorf("hubwg: sysctl -w net.ipv4.ip_forward=1: %w: %s", err, out)
	}
	const want = "net.ipv4.ip_forward = 1\n"
	if current, err := os.ReadFile(dropInPath); err == nil && string(current) == want {
		return nil // already persisted, nothing to do
	}
	if err := os.WriteFile(dropInPath, []byte(want), 0o644); err != nil {
		return fmt.Errorf("hubwg: writing %s: %w", dropInPath, err)
	}
	return nil
}

// GenerateAndApply regenerates the hub config from inv and applies it only
// when it differs from currentHash or the interface no longer exists, then
// enables IPv4 forwarding. The CLI,
// serve's loop and the web UI all use this path so none of them can leave
// wg0 stale. It returns the new hash and whether anything was applied, so a
// periodic caller can skip a needless re-apply. dropInPath is passed to
// EnableForwarding; production passes DefaultForwardingDropIn.
func GenerateAndApply(ctx context.Context, applier Applier, forwardRun Runner, dropInPath string, inv *site.Inventory, hub site.Site, currentHash [32]byte) (newHash [32]byte, applied bool, err error) {
	text, err := wgconf.HubConfig(inv, hub)
	if err != nil {
		return currentHash, false, err
	}
	hash := sha256.Sum256([]byte(text))
	if hash == currentHash {
		// The hash only says what was last applied, not that it is still
		// there: `wg-quick down` or a network restart removes the interface.
		if _, err := applier.Run(ctx, "ip", "link", "show", applier.Iface); err == nil {
			return currentHash, false, nil
		}
	}
	if err := applier.Apply(ctx, text); err != nil {
		return currentHash, false, err
	}
	if err := EnableForwarding(ctx, forwardRun, dropInPath); err != nil {
		return currentHash, false, fmt.Errorf("wg-quick up succeeded but enabling IPv4 forwarding failed: %w", err)
	}
	return hash, true, nil
}

// HashCache holds the sha256 of the last hub config actually applied,
// guarded by a mutex, multiple goroutines can call GenerateAndApply
// concurrently in practice (serve's periodic loop and any number of
// simultaneous web UI requests that mutate the inventory), and without a
// shared, locked cache each would maintain its own stale copy and
// potentially both decide to (redundantly, if harmlessly) re-apply the
// same unchanged config, or race updating an in-memory hash that isn't
// behind any lock at all. One *HashCache, constructed once and handed to
// every caller, is what makes "only re-apply on an actual change"
// actually hold across the whole process, not just within one caller.
type HashCache struct {
	mu   sync.Mutex
	hash [32]byte
}

// NewHashCache returns a cache starting from the zero hash, the first
// GenerateAndApply call through it always applies, matching the
// zero-value behavior of the package-level function.
func NewHashCache() *HashCache {
	return &HashCache{}
}

// GenerateAndApply is GenerateAndApply, but reading/updating the shared
// cache under its lock instead of taking/returning the hash explicitly.
func (c *HashCache) GenerateAndApply(ctx context.Context, applier Applier, forwardRun Runner, dropInPath string, inv *site.Inventory, hub site.Site) (applied bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	newHash, applied, err := GenerateAndApply(ctx, applier, forwardRun, dropInPath, inv, hub, c.hash)
	if err != nil {
		// A failed apply must not look like the cached state on the next sync.
		c.hash = [32]byte{}
	} else if applied {
		c.hash = newHash
	}
	return applied, err
}
