// Package hubfw enforces sdwan exposure and per-site route overrides at the
// hub. The imported WireGuard client configs route all RFC1918 into the
// tunnel, so disabling or withholding a static route on a spoke does not
// remove the path. The hub sees every spoke-to-spoke packet and can drop the
// disallowed pairs there.
package hubfw

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"sort"
	"strings"

	"github.com/hutchx86/diy-sdwan/internal/site"
)

// Chain is the dispatcher jumped to first from FORWARD, so a drop takes
// effect before the stock accept policy. It holds exactly one jump to
// whichever shadow chain is currently live. Updates populate the idle shadow
// chain and then replace that single jump, so traffic is always evaluated
// against a complete rule set, never an empty or half-written chain.
const Chain = "SDWAN_FWD"

// The two rule-generation chains alternate. Whichever one the dispatcher
// does not point at is free to rewrite.
const (
	rulesA = "SDWAN_FWD_A"
	rulesB = "SDWAN_FWD_B"
)

// Rule is one source site flow to one destination address. Each side is the
// full set of addresses the hub routes to that peer: its LAN subnets, its
// overlay /32, and its console management IP when that is outside a declared
// subnet (wgconf adds it to the hub's AllowedIPs for the peer, so it is
// reachable even when undeclared). Covering the overlay as a destination
// matters: otherwise a denied pair could still reach each other's tunnel
// address even though their LANs were blocked.
type Rule struct {
	Source string
	Dest   string
}

// Desired computes the drops for the current inventory. A flow is blocked if
// exposure does not allow it or the source site disabled the destination
// site. Exposure is evaluated exactly like routesync: source egress and
// destination ingress must both allow the subnet.
func Desired(inv *site.Inventory) ([]Rule, error) {
	if inv == nil {
		return nil, nil
	}
	seen := make(map[string]bool)
	out := make([]Rule, 0)
	add := func(source, dest string) {
		key := source + " " + dest
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, Rule{Source: source, Dest: dest})
	}

	for i := range inv.Sites {
		src := &inv.Sites[i]
		if src.Role == site.RoleHub {
			continue
		}
		sources, err := peerAddresses(*src)
		if err != nil {
			return nil, err
		}
		if len(sources) == 0 {
			continue
		}

		for j := range inv.Sites {
			dst := &inv.Sites[j]
			if dst.ID == src.ID || dst.Role == site.RoleHub {
				continue
			}
			dests, err := peerAddresses(*dst)
			if err != nil {
				return nil, err
			}
			// Exposure is evaluated per destination address, not once per
			// site: a peer can allow only some of its subnets, and the
			// route policy it represents is per subnet.
			for _, dest := range dests {
				allowed := src.EgressAllows(dst.ID, dest) &&
					dst.IngressAllows(src.ID, dest) &&
					!src.PeerDisabled(dst.ID)
				if allowed {
					continue
				}
				for _, source := range sources {
					add(source, dest)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source == out[j].Source {
			return out[i].Dest < out[j].Dest
		}
		return out[i].Source < out[j].Source
	})
	return out, nil
}

// peerAddresses returns every address the hub routes to this peer: its
// declared LAN subnets, its overlay /32, and a UniFi console's management IP
// when that falls outside the declared subnets. wgconf adds that management
// IP to the peer's AllowedIPs, so omitting it here would leave a reachable
// path around a denied pair. An address already inside a declared subnet is
// left to that subnet's rule, so exposure stays scoped at the granularity
// the operator configured.
func peerAddresses(s site.Site) ([]string, error) {
	subnets := make([]string, 0, len(s.LANSubnets))
	for _, subnet := range s.LANSubnets {
		normalized, err := normalizeCIDR(subnet)
		if err != nil {
			return nil, fmt.Errorf("hubfw: site %s LAN subnet: %w", s.ID, err)
		}
		subnets = append(subnets, normalized)
	}

	seen := make(map[string]bool, len(subnets)+2)
	out := make([]string, 0, len(subnets)+2)
	add := func(cidr string) {
		if coveredByAny(cidr, subnets) || seen[cidr] {
			return
		}
		seen[cidr] = true
		out = append(out, cidr)
	}
	for _, subnet := range subnets {
		if !seen[subnet] {
			seen[subnet] = true
			out = append(out, subnet)
		}
	}

	if s.WireGuard.OverlayIP != "" {
		overlay, err := normalizeCIDR(s.WireGuard.OverlayIP)
		if err != nil {
			return nil, fmt.Errorf("hubfw: site %s overlay: %w", s.ID, err)
		}
		add(overlay)
	}
	if s.IsUniFi() {
		if ip := s.ConsoleManagementIP(); ip != "" {
			cidr, err := normalizeCIDR(ip + "/32")
			if err != nil {
				return nil, fmt.Errorf("hubfw: site %s console address: %w", s.ID, err)
			}
			add(cidr)
		}
	}
	return out, nil
}

// coveredByAny reports whether cidr is entirely inside one of subnets. Every
// candidate here is a /32, so checking its address is sufficient.
func coveredByAny(cidr string, subnets []string) bool {
	ip, _, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	for _, subnet := range subnets {
		_, network, err := net.ParseCIDR(subnet)
		if err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func normalizeCIDR(value string) (string, error) {
	_, network, err := net.ParseCIDR(strings.TrimSpace(value))
	if err != nil {
		return "", err
	}
	return network.String(), nil
}

// Runner runs one command. Tests substitute a recorder; production uses the
// real iptables binary.
type Runner func(ctx context.Context, name string, args ...string) error

// Reconciler applies the rules to the local hub.
type Reconciler struct {
	Iface  string
	Runner Runner
}

// Apply builds the desired rules in the idle shadow chain, then switches the
// dispatcher to it. A failure at any point before the switch leaves the
// previous, fully populated chain live, so the enforcement does not lapse.
func (r Reconciler) Apply(ctx context.Context, rules []Rule) error {
	run := r.runner()
	iface := r.iface()

	for _, chain := range []string{Chain, rulesA, rulesB} {
		if run(ctx, "iptables", "-w", "5", "-n", "-L", chain) == nil {
			continue
		}
		if err := run(ctx, "iptables", "-w", "5", "-N", chain); err != nil {
			return fmt.Errorf("hubfw: create chain %s: %w", chain, err)
		}
	}

	active, next := activeChain(ctx, run)

	if err := run(ctx, "iptables", "-w", "5", "-F", next); err != nil {
		return fmt.Errorf("hubfw: flush chain %s: %w", next, err)
	}
	for _, rule := range rules {
		if err := run(ctx, "iptables", "-w", "5", "-A", next,
			"-i", iface, "-o", iface,
			"-s", rule.Source, "-d", rule.Dest, "-j", "DROP"); err != nil {
			return fmt.Errorf("hubfw: add %s -> %s: %w", rule.Source, rule.Dest, err)
		}
	}

	if active == "" {
		// First apply, or a dispatcher left empty by an earlier failed
		// first run. There is no previous policy to preserve, so reset any
		// leftover layout and install the single jump.
		if err := run(ctx, "iptables", "-w", "5", "-F", Chain); err != nil {
			return fmt.Errorf("hubfw: reset chain %s: %w", Chain, err)
		}
		if err := run(ctx, "iptables", "-w", "5", "-A", Chain, "-j", next); err != nil {
			return fmt.Errorf("hubfw: set chain %s: %w", Chain, err)
		}
	} else {
		// Replace the one dispatcher rule in place. The idle chain is fully
		// populated by now, so a packet sees either the old rule set or the
		// new one, never neither.
		if err := run(ctx, "iptables", "-w", "5", "-R", Chain, "1", "-j", next); err != nil {
			return fmt.Errorf("hubfw: switch chain %s to %s: %w", Chain, next, err)
		}
		_ = run(ctx, "iptables", "-w", "5", "-F", active)
	}

	// Reinsert at position 1 so the drops run before any stock FORWARD rules.
	_ = run(ctx, "iptables", "-w", "5", "-D", "FORWARD", "-j", Chain)
	if err := run(ctx, "iptables", "-w", "5", "-I", "FORWARD", "1", "-j", Chain); err != nil {
		return fmt.Errorf("hubfw: hook FORWARD: %w", err)
	}
	return nil
}

// activeChain reports which shadow chain the dispatcher currently points at.
// An empty dispatcher (first run, or a leftover from an older layout) reports
// no active chain.
func activeChain(ctx context.Context, run Runner) (active, next string) {
	if run(ctx, "iptables", "-w", "5", "-C", Chain, "-j", rulesA) == nil {
		return rulesA, rulesB
	}
	if run(ctx, "iptables", "-w", "5", "-C", Chain, "-j", rulesB) == nil {
		return rulesB, rulesA
	}
	return "", rulesA
}

// Clear removes the FORWARD hook and all three chains. Missing pieces are
// ignored. The dispatcher must be emptied and deleted before the shadow
// chains, otherwise it still references them and iptables refuses to delete
// them.
func (r Reconciler) Clear(ctx context.Context) {
	run := r.runner()
	_ = run(ctx, "iptables", "-w", "5", "-D", "FORWARD", "-j", Chain)
	_ = run(ctx, "iptables", "-w", "5", "-F", Chain)
	_ = run(ctx, "iptables", "-w", "5", "-X", Chain)
	for _, chain := range []string{rulesA, rulesB} {
		_ = run(ctx, "iptables", "-w", "5", "-F", chain)
		_ = run(ctx, "iptables", "-w", "5", "-X", chain)
	}
}

func (r Reconciler) runner() Runner {
	if r.Runner != nil {
		return r.Runner
	}
	return execRunner
}

func (r Reconciler) iface() string {
	if r.Iface == "" {
		return "wg0"
	}
	return r.Iface
}

func execRunner(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return err
		}
		return fmt.Errorf("%w: %s", err, msg)
	}
	return nil
}
