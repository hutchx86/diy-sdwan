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
	if got, want := fw.chains[rulesA], []string{dropSpec(first, "wg0")}; !reflect.DeepEqual(got, want) {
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
	if got, want := fw.chains[rulesB], []string{dropSpec(second, "wg0")}; !reflect.DeepEqual(got, want) {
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
	if got := fw.chains[rulesB]; len(got) != 0 {
		t.Errorf("%s = %v, want it empty", rulesB, got)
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
	if got, want := fw.chains[rulesA], []string{dropSpec(first, "wg0")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("live rules = %v, want the previous set %v", got, want)
	}
}

func dropSpec(rule Rule, iface string) string {
	return fmt.Sprintf("-i %s -o %s -s %s -d %s -j DROP", iface, iface, rule.Source, rule.Dest)
}

// fakeIPTables is a minimal chain simulator, enough to exercise Apply's
// create/flush/append/switch/delete sequence and its failure path.
type fakeIPTables struct {
	chains map[string][]string
	failOn string
}

func newFakeIPTables() *fakeIPTables {
	return &fakeIPTables{chains: map[string][]string{"FORWARD": nil}}
}

func (f *fakeIPTables) run(_ context.Context, name string, args ...string) error {
	if name != "iptables" {
		return fmt.Errorf("unexpected command %s", name)
	}
	if f.failOn != "" && strings.Contains(strings.Join(args, " "), f.failOn) {
		return fmt.Errorf("injected failure")
	}
	if len(args) < 4 || args[0] != "-w" || args[1] != "5" {
		return fmt.Errorf("unexpected args %v", args)
	}
	args = args[2:]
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
