package hubfw

import (
	"context"
	"os"
	"strings"
	"testing"
)

// TestReconcilerRealIPTables drives the real iptables binary. It changes the
// firewall of whatever network namespace it runs in, so it only runs when
// SDWAND_IPTABLES_TEST=1, and is meant for a throwaway namespace:
//
//	go test -c -o /tmp/hubfw.test ./internal/hubfw
//	SDWAND_IPTABLES_TEST=1 PATH=/sbin:/usr/sbin:$PATH unshare -rn /tmp/hubfw.test -test.run RealIPTables -test.v
//
// unshare -rn needs no root: it maps the caller to root inside a fresh user
// and network namespace, so the host firewall is never touched.
func TestReconcilerRealIPTables(t *testing.T) {
	if os.Getenv("SDWAND_IPTABLES_TEST") != "1" {
		t.Skip("set SDWAND_IPTABLES_TEST=1 and run inside a throwaway network namespace (unshare -rn)")
	}
	ctx := context.Background()
	r := Reconciler{Iface: "wg0"}
	run := r.runner()
	t.Cleanup(func() { r.Clear(ctx) })

	forward := func() []string {
		out, err := run(ctx, "iptables", ipt("-S", "FORWARD")...)
		if err != nil {
			t.Fatalf("iptables -S FORWARD: %v", err)
		}
		var rules []string
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "-A FORWARD ") {
				rules = append(rules, strings.TrimPrefix(line, "-A FORWARD "))
			}
		}
		return rules
	}

	first := []Rule{{Source: "10.0.1.0/24", Dest: "10.0.2.0/24"}}
	if err := r.Apply(ctx, first); err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	if !r.Intact(ctx, first) {
		t.Fatal("Intact = false after the first Apply")
	}

	// Another tool puts its rule first and leaves a stale duplicate hook.
	if _, err := run(ctx, "iptables", ipt("-I", "FORWARD", "1", "-j", "ACCEPT")...); err != nil {
		t.Fatal(err)
	}
	if _, err := run(ctx, "iptables", ipt("-A", "FORWARD", "-j", Chain)...); err != nil {
		t.Fatal(err)
	}
	if r.Intact(ctx, first) {
		t.Fatal("Intact = true with the hook displaced")
	}

	second := []Rule{{Source: "10.0.3.0/24", Dest: "10.0.4.0/24"}}
	if err := r.Apply(ctx, second); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	if got := forward(); len(got) != 2 || got[0] != "-j "+Chain || got[1] != "-j ACCEPT" {
		t.Fatalf("FORWARD = %v, want the hook first, once, then ACCEPT", got)
	}
	if !r.Intact(ctx, second) {
		t.Fatal("Intact = false after the second Apply")
	}
	active, _ := activeChain(ctx, run)
	out, err := run(ctx, "iptables", ipt("-S", active)...)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "--ctdir REPLY -j RETURN") || !strings.Contains(out, "-s 10.0.3.0/24 -d 10.0.4.0/24") {
		t.Fatalf("active chain %s:\n%s", active, out)
	}
	// Another tool rewrites a drop in place, keeping the rule count.
	if _, err := run(ctx, "iptables", ipt("-R", active, "2", "-i", "wg0", "-o", "wg0",
		"-s", "10.0.3.0/24", "-d", "10.0.4.0/24", "-j", "ACCEPT")...); err != nil {
		t.Fatal(err)
	}
	if r.Intact(ctx, second) {
		t.Fatal("Intact = true with a drop rewritten to ACCEPT")
	}
	if err := r.Apply(ctx, second); err != nil {
		t.Fatalf("re-apply after rewrite: %v", err)
	}
	if !r.Intact(ctx, second) {
		t.Fatal("Intact = false after re-applying the rewritten rule")
	}
	active, _ = activeChain(ctx, run)
	if out, err = run(ctx, "iptables", ipt("-S", active)...); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "10.0.1.0/24") {
		t.Fatalf("active chain still holds the first rule set:\n%s", out)
	}

	// A full flush (iptables -F) empties every chain, including the hook.
	if _, err := run(ctx, "iptables", ipt("-F")...); err != nil {
		t.Fatal(err)
	}
	if r.Intact(ctx, second) {
		t.Fatal("Intact = true after iptables -F")
	}
	if err := r.Apply(ctx, second); err != nil {
		t.Fatalf("Apply after flush: %v", err)
	}
	if !r.Intact(ctx, second) {
		t.Fatal("Intact = false after re-applying")
	}

	r.Clear(ctx)
	if got := forward(); len(got) != 0 {
		t.Fatalf("FORWARD after Clear = %v, want empty", got)
	}
}
