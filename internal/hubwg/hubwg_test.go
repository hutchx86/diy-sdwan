package hubwg

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/hutchx86/diy-sdwan/internal/site"
)

// fakeCmd is one call the fake Runner recorded.
type fakeCmd struct {
	name string
	args []string
}

// fakeRunner routes calls by command name (and, for "ip", by its first
// arg too, "ip link show" vs "ip route show" vs "ip route add"/"del"
// need different canned behavior) to a caller-supplied response, and
// records every call made for assertions.
type fakeRunner struct {
	calls []fakeCmd
	// linkExists controls whether "ip link show <iface>" succeeds:
	// this is Apply's own signal for "already up" (sync in place) vs
	// "doesn't exist yet" (full wg-quick up).
	linkExists bool
	// routeShowOutput is returned for "ip route show dev <iface>".
	routeShowOutput string
	// fail, keyed by "<name> <args[0]>" (e.g. "wg-quick up", "wg
	// syncconf"), makes that call return an error.
	fail map[string]error
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{fail: map[string]error{}}
}

func (f *fakeRunner) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, fakeCmd{name: name, args: args})
	key := name
	if len(args) > 0 {
		key = name + " " + args[0]
	}
	if err := f.fail[key]; err != nil {
		return []byte("boom"), err
	}
	switch {
	case name == "ip" && len(args) > 0 && args[0] == "link":
		if f.linkExists {
			return nil, nil
		}
		return []byte("Device \"wg0\" does not exist."), errors.New("exit status 1")
	case name == "ip" && len(args) > 0 && args[0] == "route" && args[1] == "show":
		return []byte(f.routeShowOutput), nil
	case name == "wg-quick" && len(args) > 0 && args[0] == "strip":
		return []byte("[Interface]\nPrivateKey = x\n"), nil
	default:
		return nil, nil
	}
}

func (f *fakeRunner) calledWith(name string, args ...string) bool {
	for _, c := range f.calls {
		if c.name != name || len(c.args) != len(args) {
			continue
		}
		match := true
		for i := range args {
			if c.args[i] != args[i] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func TestApply_WritesConfigFileWithRestrictivePermissions(t *testing.T) {
	dir := t.TempDir()
	fr := newFakeRunner()
	a := Applier{Iface: "wg0", ConfigDir: dir, Run: fr.run}
	if err := a.Apply(context.Background(), "[Interface]\nPrivateKey = secret\n"); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	path := filepath.Join(dir, "wg0.conf")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("perms = %o, want 0600 (config contains the hub's private key)", info.Mode().Perm())
	}
	got, _ := os.ReadFile(path)
	if string(got) != "[Interface]\nPrivateKey = secret\n" {
		t.Errorf("file content = %q", got)
	}
}

func TestApply_RequiresIface(t *testing.T) {
	fr := newFakeRunner()
	a := Applier{ConfigDir: t.TempDir(), Run: fr.run}
	if err := a.Apply(context.Background(), "conf"); err == nil {
		t.Fatal("expected an error when Iface is empty")
	}
}

func TestApply_CreatesConfigDirIfMissing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "wireguard")
	fr := newFakeRunner()
	a := Applier{Iface: "wg0", ConfigDir: dir, Run: fr.run}
	if err := a.Apply(context.Background(), "conf"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "wg0.conf")); err != nil {
		t.Fatalf("expected the config dir to be created: %v", err)
	}
}

// --- interface doesn't exist yet: full wg-quick bring-up ---

func TestApply_FirstBringUp_RunsDownThenUp(t *testing.T) {
	fr := newFakeRunner() // linkExists defaults false
	a := Applier{Iface: "wg0", ConfigDir: t.TempDir(), Run: fr.run}
	if err := a.Apply(context.Background(), "conf"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !fr.calledWith("wg-quick", "down", "wg0") {
		t.Error("expected wg-quick down to be called")
	}
	if !fr.calledWith("wg-quick", "up", "wg0") {
		t.Error("expected wg-quick up to be called")
	}
	for _, c := range fr.calls {
		if c.name == "wg" {
			t.Errorf("did not expect any `wg` (as opposed to `wg-quick`) call on first bring-up, got: %+v", c)
		}
	}
}

func TestApply_FirstBringUp_IgnoresDownFailureButNotUpFailure(t *testing.T) {
	fr := newFakeRunner()
	fr.fail["wg-quick down"] = errors.New("exit status 1")
	a := Applier{Iface: "wg0", ConfigDir: t.TempDir(), Run: fr.run}
	if err := a.Apply(context.Background(), "conf"); err != nil {
		t.Fatalf("Apply should succeed despite a failing `down` (interface wasn't up yet): %v", err)
	}
}

func TestApply_FirstBringUp_PropagatesUpFailure(t *testing.T) {
	fr := newFakeRunner()
	fr.fail["wg-quick up"] = errors.New("exit status 1")
	a := Applier{Iface: "wg0", ConfigDir: t.TempDir(), Run: fr.run}
	if err := a.Apply(context.Background(), "conf"); err == nil {
		t.Fatal("expected Apply to fail when `wg-quick up` fails")
	}
}

// --- interface already exists: sync in place, never bounce it ---

func TestApply_AlreadyUp_NeverCallsDownOrFullUp(t *testing.T) {
	fr := newFakeRunner()
	fr.linkExists = true
	a := Applier{Iface: "wg0", ConfigDir: t.TempDir(), Run: fr.run}
	if err := a.Apply(context.Background(), "[Interface]\nAddress = 10.100.0.1/32\n"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if fr.calledWith("wg-quick", "down", "wg0") || fr.calledWith("wg-quick", "up", "wg0") {
		t.Error("must never bounce an already-up interface, that drops every peer's session, not just the changed one")
	}
	if !fr.calledWith("wg-quick", "strip", filepath.Join(a.ConfigDir, "wg0.conf")) {
		t.Error("expected wg-quick strip to prepare a wg-syncconf-compatible file")
	}
}

func TestApply_AlreadyUp_UsesSyncconf(t *testing.T) {
	dir := t.TempDir()
	fr := newFakeRunner()
	fr.linkExists = true
	a := Applier{Iface: "wg0", ConfigDir: dir, Run: fr.run}
	if err := a.Apply(context.Background(), "[Interface]\nAddress = 10.100.0.1/32\n"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !fr.calledWith("wg", "syncconf", "wg0", filepath.Join(dir, "wg0.conf.stripped")) {
		t.Errorf("expected wg syncconf on the stripped file; calls: %+v", fr.calls)
	}
	if _, err := os.Stat(filepath.Join(dir, "wg0.conf.stripped")); !os.IsNotExist(err) {
		t.Error("the stripped temp file should be cleaned up after use")
	}
}

func TestApply_AlreadyUp_PropagatesStripFailure(t *testing.T) {
	fr := newFakeRunner()
	fr.linkExists = true
	fr.fail["wg-quick strip"] = errors.New("exit status 1")
	a := Applier{Iface: "wg0", ConfigDir: t.TempDir(), Run: fr.run}
	if err := a.Apply(context.Background(), "conf"); err == nil {
		t.Fatal("expected Apply to fail when `wg-quick strip` fails")
	}
}

func TestApply_AlreadyUp_PropagatesSyncconfFailure(t *testing.T) {
	fr := newFakeRunner()
	fr.linkExists = true
	fr.fail["wg syncconf"] = errors.New("exit status 1")
	a := Applier{Iface: "wg0", ConfigDir: t.TempDir(), Run: fr.run}
	if err := a.Apply(context.Background(), "conf"); err == nil {
		t.Fatal("expected Apply to fail when `wg syncconf` fails")
	}
}

func TestApply_AlreadyUp_ReconcilesRoutes_AddsMissingAndRemovesStale(t *testing.T) {
	fr := newFakeRunner()
	fr.linkExists = true
	fr.routeShowOutput = "10.0.9.0/24 scope link\n10.100.0.1 scope link\n" // 10.0.9.0/24 is stale; the bare host is this interface's own address
	a := Applier{Iface: "wg0", ConfigDir: t.TempDir(), Run: fr.run}

	configText := "[Interface]\nAddress = 10.100.0.1/32\n\n[Peer]\nAllowedIPs = 10.100.0.2/32, 10.0.1.0/24\n"
	if err := a.Apply(context.Background(), configText); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !fr.calledWith("ip", "route", "add", "10.100.0.2/32", "dev", "wg0") {
		t.Errorf("expected the new peer /32 to be added; calls: %+v", fr.calls)
	}
	if !fr.calledWith("ip", "route", "add", "10.0.1.0/24", "dev", "wg0") {
		t.Errorf("expected the new peer's LAN to be added; calls: %+v", fr.calls)
	}
	if !fr.calledWith("ip", "route", "del", "10.0.9.0/24", "dev", "wg0") {
		t.Errorf("expected the stale route to be removed; calls: %+v", fr.calls)
	}
	if fr.calledWith("ip", "route", "del", "10.100.0.1/32", "dev", "wg0") {
		t.Error("must never remove the interface's own address route, even though it's not in any peer's AllowedIPs")
	}
}

func TestApply_AlreadyUp_ReconcileRoutesFailurePropagates(t *testing.T) {
	fr := newFakeRunner()
	fr.linkExists = true
	fr.fail["ip route"] = errors.New("exit status 1") // matches "ip route show" (key is "name args[0]")
	a := Applier{Iface: "wg0", ConfigDir: t.TempDir(), Run: fr.run}
	if err := a.Apply(context.Background(), "[Interface]\nAddress = 10.100.0.1/32\n"); err == nil {
		t.Fatal("expected Apply to fail when listing routes fails")
	}
}

// --- pure parsing helpers ---

func TestParseAllowedIPs(t *testing.T) {
	text := "[Interface]\nAddress = 10.100.0.1/32\n\n[Peer]\nAllowedIPs = 10.100.0.2/32, 10.0.1.0/24\n\n[Peer]\nAllowedIPs = 10.100.0.3/32\n"
	got := parseAllowedIPs(text)
	want := map[string]bool{"10.100.0.2/32": true, "10.0.1.0/24": true, "10.100.0.3/32": true}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k := range want {
		if !got[k] {
			t.Errorf("missing %q in %v", k, got)
		}
	}
}

func TestParseAllowedIPs_NormalizesBareHost(t *testing.T) {
	got := parseAllowedIPs("AllowedIPs = 10.100.0.2\n")
	if !got["10.100.0.2/32"] {
		t.Errorf("got %v, want a normalized /32", got)
	}
}

func TestParseInterfaceAddress(t *testing.T) {
	if got := parseInterfaceAddress("[Interface]\nAddress = 10.100.0.1/32\nListenPort = 51820\n"); got != "10.100.0.1/32" {
		t.Errorf("got %q", got)
	}
}

func TestParseInterfaceAddress_Missing(t *testing.T) {
	if got := parseInterfaceAddress("[Interface]\nListenPort = 51820\n"); got != "" {
		t.Errorf("got %q, want empty", got)
	}
}

func TestParseRouteShow(t *testing.T) {
	out := "10.0.1.0/24 scope link\n10.100.0.2 scope link src 10.100.0.1\ndefault via 10.0.0.1\n"
	got := parseRouteShow(out)
	want := map[string]bool{"10.0.1.0/24": true, "10.100.0.2/32": true}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k := range want {
		if !got[k] {
			t.Errorf("missing %q in %v", k, got)
		}
	}
	if got["default"] {
		t.Error("must not treat the default route as a managed CIDR")
	}
}

func TestNormalizeCIDR(t *testing.T) {
	if got := normalizeCIDR("10.0.0.1"); got != "10.0.0.1/32" {
		t.Errorf("got %q", got)
	}
	if got := normalizeCIDR("10.0.0.0/24"); got != "10.0.0.0/24" {
		t.Errorf("got %q", got)
	}
}

func TestEnableForwarding_RunsSysctlAndWritesDropIn(t *testing.T) {
	dropIn := filepath.Join(t.TempDir(), "99-sdwand-forwarding.conf")
	var gotArgs []string
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		gotArgs = append([]string{name}, args...)
		return nil, nil
	}
	if err := EnableForwarding(context.Background(), run, dropIn); err != nil {
		t.Fatalf("EnableForwarding: %v", err)
	}
	want := []string{"sysctl", "-w", "net.ipv4.ip_forward=1"}
	if !equal(gotArgs, want) {
		t.Errorf("sysctl call = %v, want %v", gotArgs, want)
	}
	got, err := os.ReadFile(dropIn)
	if err != nil || string(got) != "net.ipv4.ip_forward = 1\n" {
		t.Errorf("drop-in content = %q, err = %v", got, err)
	}
}

func TestEnableForwarding_SkipsRewriteWhenAlreadyCorrect(t *testing.T) {
	dropIn := filepath.Join(t.TempDir(), "99-sdwand-forwarding.conf")
	os.WriteFile(dropIn, []byte("net.ipv4.ip_forward = 1\n"), 0o644)
	before, _ := os.Stat(dropIn)

	run := func(context.Context, string, ...string) ([]byte, error) { return nil, nil }
	if err := EnableForwarding(context.Background(), run, dropIn); err != nil {
		t.Fatalf("EnableForwarding: %v", err)
	}
	after, _ := os.Stat(dropIn)
	if !before.ModTime().Equal(after.ModTime()) {
		t.Error("expected the drop-in to not be rewritten when its content already matches")
	}
}

func TestEnableForwarding_PropagatesSysctlFailure(t *testing.T) {
	run := func(context.Context, string, ...string) ([]byte, error) {
		return []byte("permission denied"), errors.New("exit status 1")
	}
	if err := EnableForwarding(context.Background(), run, filepath.Join(t.TempDir(), "drop-in.conf")); err == nil {
		t.Fatal("expected an error when sysctl itself fails")
	}
}

func TestHashCache_OnlyAppliesOnActualChange(t *testing.T) {
	fr := newFakeRunner()
	c := NewHashCache()
	a := Applier{Iface: "wg0", ConfigDir: t.TempDir(), Run: fr.run}

	inv := testInventoryForCache()
	hub := *inv.Find("hub")
	dropIn := filepath.Join(t.TempDir(), "forwarding.conf")

	applied, err := c.GenerateAndApply(context.Background(), a, fr.run, dropIn, inv, hub)
	if err != nil || !applied {
		t.Fatalf("first call: applied=%v err=%v, want applied=true", applied, err)
	}
	callsAfterFirst := len(fr.calls)
	fr.linkExists = true // the first apply brought it up

	applied, err = c.GenerateAndApply(context.Background(), a, fr.run, dropIn, inv, hub)
	if err != nil || applied {
		t.Fatalf("second call with unchanged inventory: applied=%v err=%v, want applied=false", applied, err)
	}
	extra := fr.calls[callsAfterFirst:]
	if len(extra) != 1 || extra[0].name != "ip" || !equal(extra[0].args, []string{"link", "show", "wg0"}) {
		t.Errorf("expected only the interface check when nothing changed, got %v", extra)
	}
}

// An unchanged config still has to be applied if the interface it was applied
// to has since been removed.
func TestHashCache_ReappliesWhenInterfaceIsGone(t *testing.T) {
	fr := newFakeRunner()
	c := NewHashCache()
	a := Applier{Iface: "wg0", ConfigDir: t.TempDir(), Run: fr.run}
	inv := testInventoryForCache()
	hub := *inv.Find("hub")
	dropIn := filepath.Join(t.TempDir(), "forwarding.conf")

	if _, err := c.GenerateAndApply(context.Background(), a, fr.run, dropIn, inv, hub); err != nil {
		t.Fatalf("first call: %v", err)
	}
	fr.calls = nil // linkExists is still false: wg0 is gone

	applied, err := c.GenerateAndApply(context.Background(), a, fr.run, dropIn, inv, hub)
	if err != nil || !applied {
		t.Fatalf("applied=%v err=%v, want applied=true", applied, err)
	}
	if !fr.calledWith("wg-quick", "up", "wg0") {
		t.Errorf("wg-quick up was not run: %v", fr.calls)
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func testInventoryForCache() *site.Inventory {
	return &site.Inventory{
		Topology:    site.TopologyHubSpoke,
		OverlayCIDR: "10.100.0.0/24",
		Sites: []site.Site{
			{
				ID: "hub", Role: site.RoleHub,
				WireGuard: site.WireGuardConfig{
					PrivateKey: "hub-priv", PublicKey: "hub-pub", OverlayIP: "10.100.0.1/32",
					AdvertisedEndpoint: "vpn.example.com:51820",
				},
			},
			{
				ID: "site-a", Role: site.RoleSpoke, LANSubnets: []string{"10.0.1.0/24"},
				WireGuard: site.WireGuardConfig{PublicKey: "site-a-pub", OverlayIP: "10.100.0.2/32"},
			},
		},
	}
}
