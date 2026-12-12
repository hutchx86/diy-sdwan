package main

import (
	"flag"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hutchx86/diy-sdwan/internal/site"
)

// cliInventory builds and saves a complete hub-and-spoke inventory (every
// site carrying real credentials via AddSite), so backup/export/import
// have something valid to work with.
func cliInventory(t *testing.T, path string) *site.Inventory {
	t.Helper()
	inv := &site.Inventory{Topology: site.TopologyHubSpoke, OverlayCIDR: site.DefaultOverlayCIDR}
	if _, err := inv.AddSite("hub", "Hub", "10.0.0.1", "hub-key", []string{"10.9.0.0/24"}, site.RoleHub); err != nil {
		t.Fatalf("AddSite hub: %v", err)
	}
	if _, err := inv.AddSite("site-a", "Site A", "10.0.0.2", "key-a", []string{"10.0.1.0/24"}, site.RoleSpoke); err != nil {
		t.Fatalf("AddSite site-a: %v", err)
	}
	if err := inv.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	return inv
}

func TestCLI_BackupThenRestoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	invPath := filepath.Join(dir, "sites.json")
	cliInventory(t, invPath)

	backup := filepath.Join(dir, "backup.json")
	if err := cmdBackup(invPath, backup); err != nil {
		t.Fatalf("cmdBackup: %v", err)
	}

	// Wipe the live inventory, then restore it from the backup.
	if err := (&site.Inventory{Topology: site.TopologyHubSpoke, OverlayCIDR: site.DefaultOverlayCIDR}).Save(invPath); err != nil {
		t.Fatalf("Save empty: %v", err)
	}
	if err := cmdRestore(invPath, []string{backup}, true); err != nil {
		t.Fatalf("cmdRestore: %v", err)
	}

	got, err := site.Load(invPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Find("site-a") == nil || got.Find("site-a").APIKey != "key-a" {
		t.Errorf("restore did not bring back site-a with its credentials: %+v", got.Sites)
	}
}

func TestCLI_ExportRedactedThenImportMergePreservesSecrets(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "src.json")
	src := cliInventory(t, srcPath)
	src.Find("site-a").Name = "Renamed"
	if err := src.Save(srcPath); err != nil {
		t.Fatalf("Save src: %v", err)
	}

	redacted := filepath.Join(dir, "redacted.json")
	if err := cmdExport(srcPath, redacted, true); err != nil {
		t.Fatalf("cmdExport: %v", err)
	}

	dstPath := filepath.Join(dir, "dst.json")
	cliInventory(t, dstPath) // same sites, original names/keys

	if err := cmdImport(dstPath, []string{redacted}, true, true, false); err != nil {
		t.Fatalf("cmdImport -merge: %v", err)
	}
	got, err := site.Load(dstPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Find("site-a").Name != "Renamed" {
		t.Errorf("redacted merge did not apply the name change (got %q)", got.Find("site-a").Name)
	}
	if got.Find("site-a").APIKey != "key-a" {
		t.Errorf("redacted merge clobbered the API key (%q)", got.Find("site-a").APIKey)
	}
}

func TestCLI_ImportReplaceRequiresForce(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "src.json")
	cliInventory(t, srcPath)
	dstPath := filepath.Join(dir, "dst.json")
	cliInventory(t, dstPath)

	err := cmdImport(dstPath, []string{srcPath}, false, false, false)
	if err == nil {
		t.Fatal("expected import to refuse replacing a non-empty inventory without -force")
	}
	if !strings.Contains(err.Error(), "force") {
		t.Errorf("error = %q, want it to mention -force", err)
	}
}

func TestHealthHandler(t *testing.T) {
	rec := httptest.NewRecorder()
	healthHandler(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Body.String(); got != `{"status":"ok"}` {
		t.Errorf("body = %q", got)
	}
}

func newTestFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.String("inventory", "sites.json", "")
	fs.Bool("manage-hub-wg", false, "")
	fs.String("o", "", "")
	fs.Bool("merge", false, "")
	fs.Bool("force", false, "")
	return fs
}

func TestExtractCommand(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		wantCmd string
		want    []string
	}{
		{"flags before the command", []string{"-inventory", "x", "serve"}, "serve", []string{"-inventory", "x"}},
		{"flags after the command", []string{"serve", "-inventory", "x"}, "serve", []string{"-inventory", "x"}},
		{"bool flag doesn't consume the next token", []string{"serve", "-manage-hub-wg", "site"}, "serve", []string{"-manage-hub-wg", "site"}},
		{"flagged value can equal a command word", []string{"-inventory", "serve", "list-sites"}, "list-sites", []string{"-inventory", "serve"}},
		{"equals form", []string{"-inventory=x", "serve"}, "serve", []string{"-inventory=x"}},
		{"positional args follow the command", []string{"add-site", "hub", "Hub"}, "add-site", []string{"hub", "Hub"}},
		{"flags normalize ahead of positionals", []string{"import", "backup.json", "-merge"}, "import", []string{"-merge", "backup.json"}},
		{"bool and value flags with a trailing positional", []string{"restore", "backup.json", "-o", "out.json", "-force"}, "restore", []string{"-o", "out.json", "-force", "backup.json"}},
		{"double dash", []string{"-inventory", "x", "--", "serve"}, "serve", []string{"-inventory", "x", "--"}},
		{"double dash protects a flag-like positional", []string{"sync-routes", "--", "-all"}, "sync-routes", []string{"--", "-all"}},
		{"double dash before the command protects a flag-like positional", []string{"--", "sync-routes", "-all"}, "sync-routes", []string{"--", "-all"}},
		{"-all is an argument, not a flag", []string{"sync-routes", "-all"}, "sync-routes", []string{"--", "-all"}},
		{"flags after -all still parse", []string{"sync-firewall", "-all", "-inventory", "x"}, "sync-firewall", []string{"-inventory", "x", "--", "-all"}},
		{"no command", []string{"-inventory", "x"}, "", []string{"-inventory", "x"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd, rest := extractCommand(newTestFlagSet(), tc.args)
			if cmd != tc.wantCmd {
				t.Errorf("command = %q, want %q", cmd, tc.wantCmd)
			}
			if !reflect.DeepEqual(rest, tc.want) {
				t.Errorf("rest = %v, want %v", rest, tc.want)
			}
		})
	}
}

// TestParsedPositionalsExcludeCommand guards the contract the dispatch relies
// on: once extractCommand has pulled the command out, flag.Args() holds only
// the command's own positional arguments (not the command itself), so the
// command functions are called with flag.Args() directly, not args[1:].
func TestParsedPositionalsExcludeCommand(t *testing.T) {
	fs := newTestFlagSet()
	cmd, rest := extractCommand(fs, []string{"-inventory", "x", "pin-site", "site-a"})
	if cmd != "pin-site" {
		t.Fatalf("command = %q, want pin-site", cmd)
	}
	if err := fs.Parse(rest); err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := fs.Args(); !reflect.DeepEqual(got, []string{"site-a"}) {
		t.Errorf("positional args = %v, want [site-a] (the command must not be included)", got)
	}
}
