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

// Chain is the dedicated iptables chain. It is jumped to first from FORWARD,
// so a drop takes effect before the stock accept policy.
const Chain = "SDWAN_FWD"

// Rule is one source site flow to one destination subnet. Source can be a
// site LAN or the site's overlay address: a console-originated packet uses
// the overlay, a LAN host uses the LAN address.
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
		sources := make([]string, 0, len(src.LANSubnets)+1)
		for _, subnet := range src.LANSubnets {
			normalized, err := normalizeCIDR(subnet)
			if err != nil {
				return nil, fmt.Errorf("hubfw: site %s LAN subnet: %w", src.ID, err)
			}
			sources = append(sources, normalized)
		}
		if src.WireGuard.OverlayIP != "" {
			overlay, err := normalizeCIDR(src.WireGuard.OverlayIP)
			if err != nil {
				return nil, fmt.Errorf("hubfw: site %s overlay: %w", src.ID, err)
			}
			sources = append(sources, overlay)
		}
		if len(sources) == 0 {
			continue
		}

		for j := range inv.Sites {
			dst := &inv.Sites[j]
			if dst.ID == src.ID || dst.Role == site.RoleHub {
				continue
			}
			for _, subnet := range dst.LANSubnets {
				dest, err := normalizeCIDR(subnet)
				if err != nil {
					return nil, fmt.Errorf("hubfw: site %s LAN subnet: %w", dst.ID, err)
				}
				allowed := src.EgressAllows(dst.ID, subnet) &&
					dst.IngressAllows(src.ID, subnet) &&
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

// Apply replaces the chain contents and ensures FORWARD jumps to it first.
func (r Reconciler) Apply(ctx context.Context, rules []Rule) error {
	run := r.runner()
	iface := r.iface()
	exists := run(ctx, "iptables", "-w", "5", "-n", "-L", Chain) == nil
	if !exists {
		if err := run(ctx, "iptables", "-w", "5", "-N", Chain); err != nil {
			return fmt.Errorf("hubfw: create chain: %w", err)
		}
	}
	if err := run(ctx, "iptables", "-w", "5", "-F", Chain); err != nil {
		return fmt.Errorf("hubfw: flush chain: %w", err)
	}
	for _, rule := range rules {
		if err := run(ctx, "iptables", "-w", "5", "-A", Chain,
			"-i", iface, "-o", iface,
			"-s", rule.Source, "-d", rule.Dest, "-j", "DROP"); err != nil {
			return fmt.Errorf("hubfw: add %s -> %s: %w", rule.Source, rule.Dest, err)
		}
	}
	// Reinsert at position 1 so the drops run before any stock FORWARD rules.
	_ = run(ctx, "iptables", "-w", "5", "-D", "FORWARD", "-j", Chain)
	if err := run(ctx, "iptables", "-w", "5", "-I", "FORWARD", "1", "-j", Chain); err != nil {
		return fmt.Errorf("hubfw: hook FORWARD: %w", err)
	}
	return nil
}

// Clear removes our jump and chain. Missing pieces are ignored.
func (r Reconciler) Clear(ctx context.Context) {
	run := r.runner()
	_ = run(ctx, "iptables", "-w", "5", "-D", "FORWARD", "-j", Chain)
	_ = run(ctx, "iptables", "-w", "5", "-F", Chain)
	_ = run(ctx, "iptables", "-w", "5", "-X", Chain)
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
