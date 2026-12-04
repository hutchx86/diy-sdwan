package hubfw

import (
	"context"
	"fmt"
	"reflect"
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
		{Source: "10.0.2.0/24", Dest: "10.0.1.0/24"},
		{Source: "10.0.2.0/24", Dest: "10.0.3.0/24"},
		{Source: "10.100.0.1/32", Dest: "10.0.2.0/24"},
		{Source: "10.100.0.3/32", Dest: "10.0.1.0/24"},
		{Source: "10.100.0.3/32", Dest: "10.0.3.0/24"},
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

func TestApplyAndClear(t *testing.T) {
	var calls []string
	run := func(_ context.Context, name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil
	}
	r := Reconciler{Iface: "wg0", Runner: run}
	if err := r.Apply(context.Background(), []Rule{{Source: "10.0.1.0/24", Dest: "10.0.2.0/24"}}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"iptables -w 5 -F SDWAN_FWD",
		"iptables -w 5 -A SDWAN_FWD -i wg0 -o wg0 -s 10.0.1.0/24 -d 10.0.2.0/24 -j DROP",
		"iptables -w 5 -I FORWARD 1 -j SDWAN_FWD",
	} {
		if !contains(calls, want) {
			t.Errorf("missing call %q in %v", want, calls)
		}
	}
	calls = nil
	r.Clear(context.Background())
	for _, want := range []string{
		"iptables -w 5 -D FORWARD -j SDWAN_FWD",
		"iptables -w 5 -F SDWAN_FWD",
		"iptables -w 5 -X SDWAN_FWD",
	} {
		if !contains(calls, want) {
			t.Errorf("clear missing %q in %v", want, calls)
		}
	}
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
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
	// 10.100.0.1/32 -> 10.0.2.0/24
}
