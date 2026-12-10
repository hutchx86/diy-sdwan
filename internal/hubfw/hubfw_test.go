package hubfw

import (
	"context"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/hutchx86/diy-sdwan/internal/site"
)

func inventory() *site.Inventory {
	return &site.Inventory{
		Topology: site.TopologyHubSpoke,
		Sites: []site.Site{
			{ID: "hub", Role: site.RoleHub, WireGuard: site.WireGuardConfig{OverlayIP: "10.100.0.2/32"}},
			{ID: "a", Role: site.RoleSpoke, LANSubnets: []string{"10.0.1.0/24"}, WireGuard: site.WireGuardConfig{OverlayIP: "10.100.0.1/32"}},
			{ID: "b", Role: site.RoleSpoke, LANSubnets: []string{"10.0.2.0/24"}, WireGuard: site.WireGuardConfig{OverlayIP: "10.100.0.3/32"}},
			{ID: "c", Role: site.RoleSpoke, LANSubnets: []string{"10.0.3.0/24"}, WireGuard: site.WireGuardConfig{OverlayIP: "10.100.0.4/32"}},
		},
	}
}

func TestDesiredDisabledAndExposure(t *testing.T) {
	inv := inventory()
	inv.Sites[1].DisabledPeers = []string{"b"} // a -> b blocked by override
	inv.Sites[2].Exposure = &site.Exposure{    // b egress blocks everyone, ingress stays open
		EgressAll:  false,
		IngressAll: true,
	}

	rules, err := Desired(inv)
	if err != nil {
		t.Fatal(err)
	}
	want := []Rule{
		{Source: "10.0.1.0/24", Dest: "10.0.2.0/24"},
		{Source: "10.0.1.0/24", Dest: "10.100.0.3/32"},
		{Source: "10.0.2.0/24", Dest: "10.0.1.0/24"},
		{Source: "10.0.2.0/24", Dest: "10.0.3.0/24"},
		{Source: "10.0.2.0/24", Dest: "10.100.0.1/32"},
		{Source: "10.0.2.0/24", Dest: "10.100.0.4/32"},
		{Source: "10.100.0.1/32", Dest: "10.0.2.0/24"},
		{Source: "10.100.0.1/32", Dest: "10.100.0.3/32"},
		{Source: "10.100.0.3/32", Dest: "10.0.1.0/24"},
		{Source: "10.100.0.3/32", Dest: "10.0.3.0/24"},
		{Source: "10.100.0.3/32", Dest: "10.100.0.1/32"},
		{Source: "10.100.0.3/32", Dest: "10.100.0.4/32"},
	}
	if !reflect.DeepEqual(rules, want) {
		t.Fatalf("rules = %+v\nwant %+v", rules, want)
	}
}

func TestDesiredOpenInventory(t *testing.T) {
	rules, err := Desired(inventory())
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 0 {
		t.Fatalf("open inventory produced %+v", rules)
	}
}

func TestDesiredRejectsBadCIDR(t *testing.T) {
	inv := inventory()
	inv.Sites[1].LANSubnets = []string{"not-a-cidr"}
	if _, err := Desired(inv); err == nil {
		t.Fatal("invalid CIDR should fail")
	}
}

func TestDesiredIncludesConsoleIPOutsideLAN(t *testing.T) {
	inv := inventory()
	inv.Sites[1].ConsoleAddr = "192.0.2.10:443"
	inv.Sites[2].ConsoleAddr = "192.0.2.11:443"
	inv.Sites[1].DisabledPeers = []string{"b"}

	rules, err := Desired(inv)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []Rule{
		{Source: "192.0.2.10/32", Dest: "192.0.2.11/32"},
		{Source: "192.0.2.10/32", Dest: "10.0.2.0/24"},
		{Source: "10.0.1.0/24", Dest: "192.0.2.11/32"},
	} {
		if !hasRule(rules, want) {
			t.Errorf("missing rule %+v in %+v", want, rules)
		}
	}
}

func TestDesiredConsoleIPInsideLANIsCoveredBySubnet(t *testing.T) {
	inv := inventory()
	inv.Sites[1].ConsoleAddr = "10.0.1.10:443"
	inv.Sites[1].DisabledPeers = []string{"b"}

	rules, err := Desired(inv)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(rules, Rule{Source: "10.0.1.10/32", Dest: "10.0.2.0/24"}) {
		t.Errorf("a console IP inside a declared LAN should not get its own source rule: %+v", rules)
	}
}

func TestDesiredNeverTargetsTheHub(t *testing.T) {
	inv := inventory()
	inv.Sites[0].LANSubnets = []string{"10.9.0.0/24"}
	inv.Sites[1].DisabledPeers = []string{"b"}
	inv.Sites[2].Exposure = &site.Exposure{EgressAll: false, IngressAll: true}

	rules, err := Desired(inv)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		for _, hubAddr := range []string{"10.9.0.0/24", "10.100.0.2/32"} {
			if r.Source == hubAddr || r.Dest == hubAddr {
				t.Errorf("rule %+v touches the hub address %s", r, hubAddr)
			}
		}
	}
}

func hasRule(rules []Rule, want Rule) bool {
	for _, r := range rules {
		if r == want {
			return true
		}
	}
	return false
}

func TestApplySwitchesShadowChainsAtomically(t *testing.T) {
	fw := newFakeIPTables()
	r := Reconciler{Iface: "wg0", Runner: fw.run}
	ctx := context.Background()

	first := Rule{Source: "10.0.1.0/24", Dest: "10.0.2.0/24"}
	if err := r.Apply(ctx, []Rule{first}); err != nil {
		t.Fatal(err)
	}
	if got, want := fw.chains[rulesA], shadow("wg0", first); !reflect.DeepEqual(got, want) {
		t.Fatalf("%s = %v, want %v", rulesA, got, want)
	}
	if got, want := fw.chains[Chain], []string{"-j " + rulesA}; !reflect.DeepEqual(got, want) {
		t.Fatalf("%s = %v, want %v", Chain, got, want)
	}
	if got, want := fw.chains["FORWARD"], []string{"-j " + Chain}; !reflect.DeepEqual(got, want) {
		t.Fatalf("FORWARD = %v, want %v", got, want)
	}

	second := Rule{Source: "10.0.3.0/24", Dest: "10.0.4.0/24"}
	if err := r.Apply(ctx, []Rule{second}); err != nil {
		t.Fatal(err)
	}
	if got, want := fw.chains[rulesB], shadow("wg0", second); !reflect.DeepEqual(got, want) {
		t.Fatalf("%s = %v, want %v", rulesB, got, want)
	}
	if got, want := fw.chains[Chain], []string{"-j " + rulesB}; !reflect.DeepEqual(got, want) {
		t.Fatalf("%s = %v, want %v", Chain, got, want)
	}
	if got := fw.chains[rulesA]; len(got) != 0 {
		t.Fatalf("%s should be flushed after the switch, got %v", rulesA, got)
	}

	r.Clear(ctx)
	for _, chain := range []string{Chain, rulesA, rulesB} {
		if _, ok := fw.chains[chain]; ok {
			t.Errorf("chain %s should be gone after Clear", chain)
		}
	}
	if got := fw.chains["FORWARD"]; len(got) != 0 {
		t.Errorf("FORWARD should be unhooked after Clear, got %v", got)
	}
}

func TestApplyEmptyRulesClearsPreviousSet(t *testing.T) {
	fw := newFakeIPTables()
	r := Reconciler{Iface: "wg0", Runner: fw.run}
	ctx := context.Background()

	if err := r.Apply(ctx, []Rule{{Source: "10.0.1.0/24", Dest: "10.0.2.0/24"}}); err != nil {
		t.Fatal(err)
	}
	if err := r.Apply(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if got, want := fw.chains[Chain], []string{"-j " + rulesB}; !reflect.DeepEqual(got, want) {
		t.Fatalf("dispatcher = %v, want %v", got, want)
	}
	if got, want := fw.chains[rulesB], shadow("wg0"); !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %v, want only the reply exemption %v", rulesB, got, want)
	}
	if got := fw.chains[rulesA]; len(got) != 0 {
		t.Errorf("%s = %v, want the old set flushed", rulesA, got)
	}
}

func TestDesiredDisabledPeerIsEgressOnly(t *testing.T) {
	inv := inventory()
	inv.Sites[1].DisabledPeers = []string{"b"} // a -> b only

	rules, err := Desired(inv)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(rules, Rule{Source: "10.0.1.0/24", Dest: "10.0.2.0/24"}) {
		t.Fatalf("expected a rule dropping a -> b, got %+v", rules)
	}
	for _, r := range rules {
		if r.Source == "10.0.2.0/24" || r.Source == "10.100.0.3/32" {
			t.Errorf("disabling a -> b must not drop b's traffic back: %+v", r)
		}
	}
}

func TestApplyFailureLeavesPreviousChainLive(t *testing.T) {
	fw := newFakeIPTables()
	r := Reconciler{Iface: "wg0", Runner: fw.run}
	ctx := context.Background()

	first := Rule{Source: "10.0.1.0/24", Dest: "10.0.2.0/24"}
	if err := r.Apply(ctx, []Rule{first}); err != nil {
		t.Fatal(err)
	}

	// The second Apply targets the idle chain. Make adding its rule fail, so
	// the switch never happens.
	second := Rule{Source: "10.0.3.0/24", Dest: "10.0.4.0/24"}
	fw.failOn = "-d " + second.Dest
	if err := r.Apply(ctx, []Rule{second}); err == nil {
		t.Fatal("expected the second apply to fail")
	}
	if got, want := fw.chains[Chain], []string{"-j " + rulesA}; !reflect.DeepEqual(got, want) {
		t.Fatalf("dispatcher = %v, want it left on %v", got, want)
	}
	if got, want := fw.chains[rulesA], shadow("wg0", first); !reflect.DeepEqual(got, want) {
		t.Fatalf("live rules = %v, want the previous set %v", got, want)
	}
}

func dropLine(rule Rule, iface string) string {
	return strings.Join(dropSpec(iface, rule), " ")
}

func replyLine(iface string) string {
	return strings.Join(replySpec(iface), " ")
}

// shadow is the expected content of a populated shadow chain: the reply
// exemption first, then the drops.
func shadow(iface string, rules ...Rule) []string {
	out := []string{replyLine(iface)}
	for _, r := range rules {
		out = append(out, dropLine(r, iface))
	}
	return out
}

// fakeIPTables is a minimal chain simulator, enough to exercise Apply's
// create/flush/append/switch/delete sequence and its failure path.
type fakeIPTables struct {
	chains map[string][]string
	failOn string
	// hooked becomes true once FORWARD first jumps to Chain; gap records
	// any later moment where FORWARD had no such jump.
	hooked bool
	gap    bool
}

func (f *fakeIPTables) checkGap() {
	has := false
	for _, rule := range f.chains["FORWARD"] {
		if rule == "-j "+Chain {
			has = true
		}
	}
	if has {
		f.hooked = true
	} else if f.hooked {
		f.gap = true
	}
}

func newFakeIPTables() *fakeIPTables {
	return &fakeIPTables{chains: map[string][]string{"FORWARD": nil}}
}

func (f *fakeIPTables) run(_ context.Context, name string, args ...string) (string, error) {
	if name != "iptables" {
		return "", fmt.Errorf("unexpected command %s", name)
	}
	if f.failOn != "" && strings.Contains(strings.Join(args, " "), f.failOn) {
		return "", fmt.Errorf("injected failure")
	}
	if len(args) < 3 || args[0] != "-w" || args[1] != "5" {
		return "", fmt.Errorf("unexpected args %v", args)
	}
	args = args[2:]
	if args[0] == "-S" {
		rules, ok := f.chains[args[1]]
		if !ok {
			return "", fmt.Errorf("no chain %s", args[1])
		}
		var b strings.Builder
		fmt.Fprintf(&b, "-P %s ACCEPT\n", args[1])
		for _, rule := range rules {
			fmt.Fprintf(&b, "-A %s %s\n", args[1], rule)
		}
		return b.String(), nil
	}
	err := f.exec(args)
	f.checkGap()
	return "", err
}

func (f *fakeIPTables) exec(args []string) error {
	op := args[0]
	switch op {
	case "-n":
		if len(args) != 3 || args[1] != "-L" {
			return fmt.Errorf("bad -n args %v", args)
		}
		if _, ok := f.chains[args[2]]; !ok {
			return fmt.Errorf("no chain %s", args[2])
		}
		return nil
	case "-N":
		if _, ok := f.chains[args[1]]; ok {
			return fmt.Errorf("chain %s exists", args[1])
		}
		f.chains[args[1]] = nil
		return nil
	case "-F":
		if _, ok := f.chains[args[1]]; !ok {
			return fmt.Errorf("no chain %s", args[1])
		}
		f.chains[args[1]] = nil
		return nil
	case "-X":
		for other, rules := range f.chains {
			if other == args[1] {
				continue
			}
			for _, rule := range rules {
				if rule == "-j "+args[1] {
					return fmt.Errorf("chain %s is referenced by %s", args[1], other)
				}
			}
		}
		delete(f.chains, args[1])
		return nil
	case "-C":
		rules, ok := f.chains[args[1]]
		if !ok {
			return fmt.Errorf("no chain %s", args[1])
		}
		spec := strings.Join(args[2:], " ")
		for _, rule := range rules {
			if rule == spec {
				return nil
			}
		}
		return fmt.Errorf("no rule %s", spec)
	case "-A":
		f.chains[args[1]] = append(f.chains[args[1]], strings.Join(args[2:], " "))
		return nil
	case "-I":
		pos, err := strconv.Atoi(args[2])
		if err != nil {
			return err
		}
		rules := f.chains[args[1]]
		idx := pos - 1
		if idx > len(rules) {
			idx = len(rules)
		}
		if idx < 0 {
			return fmt.Errorf("bad insert position %d", pos)
		}
		rules = append(rules, "")
		copy(rules[idx+1:], rules[idx:])
		rules[idx] = strings.Join(args[3:], " ")
		f.chains[args[1]] = rules
		return nil
	case "-R":
		pos, err := strconv.Atoi(args[2])
		if err != nil {
			return err
		}
		rules := f.chains[args[1]]
		if pos < 1 || pos > len(rules) {
			return fmt.Errorf("bad replace position %d", pos)
		}
		rules[pos-1] = strings.Join(args[3:], " ")
		return nil
	case "-D":
		if len(args) == 3 {
			if pos, err := strconv.Atoi(args[2]); err == nil {
				rules := f.chains[args[1]]
				if pos < 1 || pos > len(rules) {
					return fmt.Errorf("bad delete position %d", pos)
				}
				f.chains[args[1]] = append(rules[:pos-1], rules[pos:]...)
				return nil
			}
		}
		spec := strings.Join(args[2:], " ")
		rules := f.chains[args[1]]
		for i, rule := range rules {
			if rule == spec {
				f.chains[args[1]] = append(rules[:i], rules[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("no rule %s", spec)
	}
	return fmt.Errorf("unsupported op %s", op)
}

func ExampleDesired() {
	inv := inventory()
	inv.Sites[1].DisabledPeers = []string{"b"}
	rules, _ := Desired(inv)
	for _, r := range rules {
		fmt.Println(r.Source, "->", r.Dest)
	}
	// Output:
	// 10.0.1.0/24 -> 10.0.2.0/24
	// 10.0.1.0/24 -> 10.100.0.3/32
	// 10.100.0.1/32 -> 10.0.2.0/24
	// 10.100.0.1/32 -> 10.100.0.3/32
}

func TestApplyRepositionsHookWithoutGap(t *testing.T) {
	fw := newFakeIPTables()
	r := Reconciler{Iface: "wg0", Runner: fw.run}
	ctx := context.Background()
	rule := Rule{Source: "10.0.1.0/24", Dest: "10.0.2.0/24"}
	if err := r.Apply(ctx, []Rule{rule}); err != nil {
		t.Fatal(err)
	}

	// Another tool inserts its own rule ahead of ours and a stale duplicate
	// hook is left further down.
	fw.chains["FORWARD"] = []string{"-j DOCKER-USER", "-j " + Chain, "-j ACCEPT", "-j " + Chain}
	if err := r.Apply(ctx, []Rule{rule}); err != nil {
		t.Fatal(err)
	}
	want := []string{"-j " + Chain, "-j DOCKER-USER", "-j ACCEPT"}
	if got := fw.chains["FORWARD"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("FORWARD = %v, want %v", got, want)
	}
	if fw.gap {
		t.Fatal("FORWARD had no hook at some point during Apply")
	}

	// A modified hook that still targets our chain must be replaced, not
	// treated as the one Apply installed.
	fw.chains["FORWARD"] = []string{"-s 10.0.0.0/8 -j " + Chain, "-j DOCKER-USER", "-j " + Chain}
	if err := r.Apply(ctx, []Rule{rule}); err != nil {
		t.Fatal(err)
	}
	want = []string{"-j " + Chain, "-j DOCKER-USER"}
	if got := fw.chains["FORWARD"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("FORWARD after modified hook = %v, want %v", got, want)
	}
}

func TestIntactDetectsExternalChanges(t *testing.T) {
	ctx := context.Background()
	rule := Rule{Source: "10.0.1.0/24", Dest: "10.0.2.0/24"}
	setup := func(t *testing.T) (*fakeIPTables, Reconciler) {
		fw := newFakeIPTables()
		r := Reconciler{Iface: "wg0", Runner: fw.run}
		if err := r.Apply(ctx, []Rule{rule}); err != nil {
			t.Fatal(err)
		}
		if !r.Intact(ctx, []Rule{rule}) {
			t.Fatal("Intact = false right after Apply")
		}
		return fw, r
	}

	for name, damage := range map[string]func(fw *fakeIPTables){
		"FORWARD flushed":    func(fw *fakeIPTables) { fw.chains["FORWARD"] = nil },
		"hook pushed down":   func(fw *fakeIPTables) { fw.chains["FORWARD"] = []string{"-j DOCKER-USER", "-j " + Chain} },
		"hook modified":      func(fw *fakeIPTables) { fw.chains["FORWARD"] = []string{"-s 10.0.0.0/8 -j " + Chain} },
		"dispatcher flushed": func(fw *fakeIPTables) { fw.chains[Chain] = nil },
		"extra dispatcher rule": func(fw *fakeIPTables) {
			fw.chains[Chain] = append(fw.chains[Chain], "-j "+rulesB)
		},
		"shadow chain flushed": func(fw *fakeIPTables) { fw.chains[rulesA] = nil },
		"drop rule removed": func(fw *fakeIPTables) {
			fw.chains[rulesA] = []string{replyLine("wg0")}
		},
		"drop rule turned into accept": func(fw *fakeIPTables) {
			fw.chains[rulesA][1] = strings.Replace(fw.chains[rulesA][1], "-j DROP", "-j ACCEPT", 1)
		},
		"drop rule address rewritten": func(fw *fakeIPTables) {
			fw.chains[rulesA][1] = dropLine(Rule{Source: "10.0.1.0/24", Dest: "10.0.9.0/24"}, "wg0")
		},
		"drop rule interface rewritten": func(fw *fakeIPTables) {
			fw.chains[rulesA][1] = dropLine(rule, "wg9")
		},
		"reply exemption widened": func(fw *fakeIPTables) {
			fw.chains[rulesA][0] = "-i wg0 -o wg0 -j RETURN"
		},
		"every chain flushed": func(fw *fakeIPTables) {
			fw.chains = map[string][]string{"FORWARD": nil, Chain: nil, rulesA: nil, rulesB: nil}
		},
		"our chains deleted": func(fw *fakeIPTables) { fw.chains = map[string][]string{"FORWARD": {"-j " + Chain}} },
	} {
		t.Run(name, func(t *testing.T) {
			fw, r := setup(t)
			damage(fw)
			fw.hooked = false
			if r.Intact(ctx, []Rule{rule}) {
				t.Fatal("Intact = true after external damage")
			}
			if err := r.Apply(ctx, []Rule{rule}); err != nil {
				t.Fatalf("re-apply: %v", err)
			}
			if !r.Intact(ctx, []Rule{rule}) {
				t.Fatal("Intact = false after re-apply")
			}
			if got := fw.chains[Chain]; len(got) != 1 {
				t.Fatalf("dispatcher = %v, want one rule", got)
			}
		})
	}
}

func TestClearRemovesDuplicateHooks(t *testing.T) {
	fw := newFakeIPTables()
	r := Reconciler{Iface: "wg0", Runner: fw.run}
	ctx := context.Background()
	if err := r.Apply(ctx, nil); err != nil {
		t.Fatal(err)
	}
	fw.chains["FORWARD"] = []string{"-s 10.0.0.0/8 -j " + Chain, "-j ACCEPT", "-j " + Chain}
	r.Clear(ctx)
	if got, want := fw.chains["FORWARD"], []string{"-j ACCEPT"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("FORWARD after Clear = %v, want %v", got, want)
	}
}

// iptables -S prints options in its own order and may reorder a ctstate
// list; Intact must still accept the rules Apply installed.
func TestIntactAcceptsIPTablesOutputOrder(t *testing.T) {
	ctx := context.Background()
	rule := Rule{Source: "10.0.1.0/24", Dest: "10.0.2.5/32"}
	fw := newFakeIPTables()
	r := Reconciler{Iface: "wg0", Runner: fw.run}
	if err := r.Apply(ctx, []Rule{rule}); err != nil {
		t.Fatal(err)
	}
	fw.chains[rulesA] = []string{
		"-i wg0 -o wg0 -m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -j RETURN",
		"-s 10.0.1.0/24 -d 10.0.2.5/32 -i wg0 -o wg0 -j DROP",
	}
	if !r.Intact(ctx, []Rule{rule}) {
		t.Fatal("Intact = false for iptables' own spelling of the installed rules")
	}
	fw.chains[rulesA][1] = "-s 10.0.2.5/32 -d 10.0.1.0/24 -i wg0 -o wg0 -j DROP"
	if r.Intact(ctx, []Rule{rule}) {
		t.Fatal("Intact = true with source and destination swapped")
	}
	fw.chains[rulesA][1] = "! -s 10.0.1.0/24 -d 10.0.2.5/32 -i wg0 -o wg0 -j DROP"
	if r.Intact(ctx, []Rule{rule}) {
		t.Fatal("Intact = true with the source negated")
	}
}
