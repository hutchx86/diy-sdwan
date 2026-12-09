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

// Runner runs one command and returns its standard output. Tests substitute
// a simulator; production uses the real iptables binary.
type Runner func(ctx context.Context, name string, args ...string) (string, error)

// Reconciler applies the rules to the local hub.
type Reconciler struct {
	Iface  string
	Runner Runner
}

// replySpec exempts reply-direction packets from the drops. A rule drops new
// flows from Source to Dest; without this, it would also drop Source's
// replies to a connection Dest opened, so a one-way block ("a may not reach
// b") would break b -> a as well. A reply-direction packet only exists for a
// connection whose first packet was accepted, so this lets nothing through
// that the policy denies. Original-direction packets of a connection opened
// before the policy changed are still dropped, so a new block cuts existing
// sessions in the blocked direction too.
func replySpec(iface string) []string {
	return []string{"-i", iface, "-o", iface,
		"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "--ctdir", "REPLY",
		"-j", "RETURN"}
}

func dropSpec(iface string, rule Rule) []string {
	return []string{"-i", iface, "-o", iface, "-s", rule.Source, "-d", rule.Dest, "-j", "DROP"}
}

func ipt(args ...string) []string {
	return append([]string{"-w", "5"}, args...)
}

// Apply builds the desired rules in the idle shadow chain, then switches the
// dispatcher to it. A failure at any point before the switch leaves the
// previous, fully populated chain live, so the enforcement does not lapse.
func (r Reconciler) Apply(ctx context.Context, rules []Rule) error {
	run := r.runner()
	iface := r.iface()

	for _, chain := range []string{Chain, rulesA, rulesB} {
		if _, err := run(ctx, "iptables", ipt("-n", "-L", chain)...); err == nil {
			continue
		}
		if _, err := run(ctx, "iptables", ipt("-N", chain)...); err != nil {
			return fmt.Errorf("hubfw: create chain %s: %w", chain, err)
		}
	}

	active, next := activeChain(ctx, run)

	if _, err := run(ctx, "iptables", ipt("-F", next)...); err != nil {
		return fmt.Errorf("hubfw: flush chain %s: %w", next, err)
	}
	if _, err := run(ctx, "iptables", ipt(append([]string{"-A", next}, replySpec(iface)...)...)...); err != nil {
		return fmt.Errorf("hubfw: add reply exemption to %s: %w", next, err)
	}
	for _, rule := range rules {
		if _, err := run(ctx, "iptables", ipt(append([]string{"-A", next}, dropSpec(iface, rule)...)...)...); err != nil {
			return fmt.Errorf("hubfw: add %s -> %s: %w", rule.Source, rule.Dest, err)
		}
	}

	if active == "" {
		// First apply, or a dispatcher left empty by an earlier failed
		// first run. There is no previous policy to preserve, so reset any
		// leftover layout and install the single jump.
		if _, err := run(ctx, "iptables", ipt("-F", Chain)...); err != nil {
			return fmt.Errorf("hubfw: reset chain %s: %w", Chain, err)
		}
		if _, err := run(ctx, "iptables", ipt("-A", Chain, "-j", next)...); err != nil {
			return fmt.Errorf("hubfw: set chain %s: %w", Chain, err)
		}
	} else {
		// Replace the one dispatcher rule in place. The idle chain is fully
		// populated by now, so a packet sees either the old rule set or the
		// new one, never neither.
		if _, err := run(ctx, "iptables", ipt("-R", Chain, "1", "-j", next)...); err != nil {
			return fmt.Errorf("hubfw: switch chain %s to %s: %w", Chain, next, err)
		}
		_, _ = run(ctx, "iptables", ipt("-F", active)...)
		if err := trimDispatcher(ctx, run); err != nil {
			return fmt.Errorf("hubfw: trim chain %s: %w", Chain, err)
		}
	}

	return r.ensureHook(ctx, run)
}

// Intact reports whether the enforcement Apply installed still matches rules:
// the FORWARD hook is first and unique, the dispatcher has one jump to a
// shadow chain, and that chain contains exactly the reply exemption and the
// expected drops. Another tool flushing or editing any part of the layout
// fails this check, and the caller re-applies.
func (r Reconciler) Intact(ctx context.Context, rules []Rule) bool {
	run := r.runner()
	positions, simpleFirst, err := hookPositions(ctx, run)
	if err != nil || len(positions) != 1 || positions[0] != 1 || !simpleFirst {
		return false
	}
	dispatcher, err := chainRules(ctx, run, Chain)
	if err != nil || len(dispatcher) != 1 {
		return false
	}
	active := strings.TrimPrefix(dispatcher[0], "-j ")
	if active != rulesA && active != rulesB {
		return false
	}
	got, err := chainRules(ctx, run, active)
	if err != nil {
		return false
	}
	want := make([][]string, 0, len(rules)+1)
	want = append(want, replySpec(r.iface()))
	for _, rule := range rules {
		want = append(want, dropSpec(r.iface(), rule))
	}
	if len(got) != len(want) {
		return false
	}
	// Compare every rule, in order, not just the count: a foreign -R that
	// turns a DROP into an ACCEPT or rewrites an address keeps the count.
	for i := range want {
		if canonicalRule(strings.Fields(got[i])) != canonicalRule(want[i]) {
			return false
		}
	}
	return true
}

// canonicalRule turns a rule spec into a form that does not depend on the
// option order or the order inside comma lists. iptables -S prints options
// in its own order (addresses before interfaces) and may reorder a ctstate
// list, so the spec Apply passed and the line -S prints differ as text even
// when they are the same rule.
func canonicalRule(fields []string) string {
	var opts []string
	negate := false
	for _, f := range fields {
		switch {
		case f == "!":
			negate = true
		case strings.HasPrefix(f, "-"):
			opt := f
			if negate {
				opt = "! " + f
				negate = false
			}
			opts = append(opts, opt)
		case len(opts) > 0:
			if strings.Contains(f, ",") {
				items := strings.Split(f, ",")
				sort.Strings(items)
				f = strings.Join(items, ",")
			}
			opts[len(opts)-1] += " " + f
		default:
			opts = append(opts, f)
		}
	}
	sort.Strings(opts)
	return strings.Join(opts, "\x00")
}

// chainRules returns the rules in one user chain, without the chain name.
func chainRules(ctx context.Context, run Runner, chain string) ([]string, error) {
	out, err := run(ctx, "iptables", ipt("-S", chain)...)
	if err != nil {
		return nil, err
	}
	prefix := "-A " + chain + " "
	var rules []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			rules = append(rules, strings.TrimPrefix(line, prefix))
		}
	}
	return rules, nil
}

// trimDispatcher leaves only the first dispatcher rule. A foreign tool can
// append or leave extra jumps; keeping them would evaluate stale shadow
// chains after the switch.
func trimDispatcher(ctx context.Context, run Runner) error {
	rules, err := chainRules(ctx, run, Chain)
	if err != nil {
		return err
	}
	for len(rules) > 1 {
		if _, err := run(ctx, "iptables", ipt("-D", Chain, "2")...); err != nil {
			return err
		}
		rules = rules[1:]
	}
	return nil
}

// ensureHook makes the jump to Chain the first FORWARD rule, exactly once.
// It inserts the new jump before deleting any old one, so there is no moment
// without a hook.
func (r Reconciler) ensureHook(ctx context.Context, run Runner) error {
	positions, simpleFirst, err := hookPositions(ctx, run)
	if err != nil {
		return fmt.Errorf("hubfw: list FORWARD: %w", err)
	}
	if len(positions) == 1 && positions[0] == 1 && simpleFirst {
		return nil
	}
	if !simpleFirst {
		if _, err := run(ctx, "iptables", ipt("-I", "FORWARD", "1", "-j", Chain)...); err != nil {
			return fmt.Errorf("hubfw: hook FORWARD: %w", err)
		}
		for i := range positions {
			positions[i]++
		}
	} else {
		positions = positions[1:]
	}
	// Delete the surplus jumps from the bottom up, so earlier positions do
	// not shift while deleting.
	for i := len(positions) - 1; i >= 0; i-- {
		if _, err := run(ctx, "iptables", ipt("-D", "FORWARD", fmt.Sprint(positions[i]))...); err != nil {
			return fmt.Errorf("hubfw: remove duplicate FORWARD hook: %w", err)
		}
	}
	return nil
}

// hookPositions returns the 1-based FORWARD positions of every jump to Chain,
// plus whether the first FORWARD rule is the exact plain hook. A hook with
// extra matches still targets Chain but is not something Apply installed, so
// it must be replaced rather than treated as already correct.
func hookPositions(ctx context.Context, run Runner) ([]int, bool, error) {
	out, err := run(ctx, "iptables", ipt("-S", "FORWARD")...)
	if err != nil {
		return nil, false, err
	}
	var positions []int
	pos := 0
	simpleFirst := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-A FORWARD ") {
			continue
		}
		pos++
		if pos == 1 {
			simpleFirst = line == "-A FORWARD -j "+Chain
		}
		if strings.HasSuffix(line, "-j "+Chain) {
			positions = append(positions, pos)
		}
	}
	return positions, simpleFirst, nil
}

// activeChain reports which shadow chain the dispatcher currently points at.
// An empty dispatcher (first run, or a leftover from an older layout) reports
// no active chain.
func activeChain(ctx context.Context, run Runner) (active, next string) {
	if _, err := run(ctx, "iptables", ipt("-C", Chain, "-j", rulesA)...); err == nil {
		return rulesA, rulesB
	}
	if _, err := run(ctx, "iptables", ipt("-C", Chain, "-j", rulesB)...); err == nil {
		return rulesB, rulesA
	}
	return "", rulesA
}

// Clear removes every FORWARD hook and all three chains. Missing pieces are
// ignored. The dispatcher must be emptied and deleted before the shadow
// chains, otherwise it still references them and iptables refuses to delete
// them.
func (r Reconciler) Clear(ctx context.Context) {
	run := r.runner()
	if positions, _, err := hookPositions(ctx, run); err == nil {
		for i := len(positions) - 1; i >= 0; i-- {
			_, _ = run(ctx, "iptables", ipt("-D", "FORWARD", fmt.Sprint(positions[i]))...)
		}
	}
	_, _ = run(ctx, "iptables", ipt("-F", Chain)...)
	_, _ = run(ctx, "iptables", ipt("-X", Chain)...)
	for _, chain := range []string{rulesA, rulesB} {
		_, _ = run(ctx, "iptables", ipt("-F", chain)...)
		_, _ = run(ctx, "iptables", ipt("-X", chain)...)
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

func execRunner(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return stdout.String(), err
		}
		return stdout.String(), fmt.Errorf("%w: %s", err, msg)
	}
	return stdout.String(), nil
}
