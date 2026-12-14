// Command sdwand is the self-hosted site-to-site SD-WAN daemon. `serve`
// runs the sync loop and, with -web-addr, the management web UI; the other
// subcommands manage the inventory and spoke configs.
package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/endpointwatch"
	"github.com/hutchx86/diy-sdwan/internal/firewallsync"
	"github.com/hutchx86/diy-sdwan/internal/passwordauth"
	"github.com/hutchx86/diy-sdwan/internal/protocol/unifi"
	"github.com/hutchx86/diy-sdwan/internal/routesync"
	"github.com/hutchx86/diy-sdwan/internal/site"
	"github.com/hutchx86/diy-sdwan/internal/wgconf"
	"github.com/hutchx86/diy-sdwan/internal/wgkeys"
)

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func main() {
	invPath := flag.String("inventory", "sites.json", "path to the site inventory JSON file")
	syncInterval := flag.Duration("sync-interval", 5*time.Minute, "how often `serve` re-syncs routes")

	httpAddr := flag.String("web-addr", "", "if set, `serve` also listens here for the management/statistics web UI (e.g. 127.0.0.1:8080, put a reverse proxy in front)")
	oidcIssuer := flag.String("oidc-issuer", "", "OIDC issuer URL (Authentik application), required for the default web UI auth mode")
	oidcClientID := flag.String("oidc-client-id", "", "OIDC client ID")
	oidcClientSecret := flag.String("oidc-client-secret", "", "OIDC client secret. Prefer the OIDC_CLIENT_SECRET environment variable instead (used when this flag is empty), a flag value ends up fully visible in `ps`/`systemctl status`/process listings, an env var set via systemd's EnvironmentFile does not")
	oidcRedirectURL := flag.String("oidc-redirect-url", "", "OIDC redirect URL, e.g. https://sdwand.example.com/auth/callback")
	oidcAllowedSubjects := flag.String("oidc-allowed-subjects", "", "comma-separated OIDC subject IDs allowed to log in; empty means any account the issuer authenticates for this client")
	oidcAllowedEmails := flag.String("oidc-allowed-emails", "", "comma-separated email addresses allowed to log in; empty means any account the issuer authenticates for this client")
	sessionKey := flag.String("session-key", "", "hex-encoded 32+ byte key signing the web UI's session cookie; random-and-ephemeral if unset (every restart logs everyone out). Prefer the SESSION_KEY environment variable instead (used when this flag is empty), same reasoning as OIDC_CLIENT_SECRET above")

	authMode := flag.String("auth-mode", "oidc", `"oidc" (default, Authentik, see -oidc-*) or "password" (local username/password, see -password-file and the "set-password" command)`)
	passwordFile := flag.String("password-file", "passwd.json", `-auth-mode=password only: path to the credentials file written by "set-password"`)
	trustedProxyAddr := flag.String("trusted-proxy-addr", "", "if set, the web UI only answers requests whose direct TCP peer resolves to this IP or hostname (e.g. a Pangolin/nginx/Caddy box in front of it), every other request gets 403, auth pages included. Empty (default) means no reverse proxy is required: direct access is allowed, gated by -auth-mode alone")

	consoleCAFile := flag.String("console-ca-file", "", "PEM file of CA certificate(s) to trust for console HTTPS connections, in addition to the system roots. Consoles are self-signed by default, so prefer per-site certificate pinning (`sdwand pin-site <site-id>`) unless you run your own PKI")
	insecureConsoleTLS := flag.Bool("insecure-console-tls", false, "DANGEROUS: disable TLS certificate verification for console connections entirely. Use only for a console you can neither pin (`pin-site`) nor trust via -console-ca-file, on a path that's already otherwise trusted")

	checkHubEndpoint := flag.Bool("check-hub-endpoint", true, "`serve` only: on every sync, warn if the hub's advertised endpoint (when it's a raw IP, not a hostname) no longer matches this host's actual public IP. Hub-and-spoke only, see internal/endpointwatch")
	wanIPEchoURL := flag.String("wanip-echo-url", endpointwatch.DefaultIPEchoURL, "URL queried to learn this host's current public IP for -check-hub-endpoint; must return the bare IP as the whole response body")
	wgLiveStats := flag.Bool("wg-live-stats", true, "`serve` only: show live per-spoke handshake/traffic stats on the site detail page, read via the local `wg` CLI. Only meaningful when this process runs on the hub box itself")
	wgIface := flag.String("wg-iface", "wg0", "local WireGuard interface name to read for -wg-live-stats and -manage-hub-wg")
	manageHubWG := flag.Bool("manage-hub-wg", false, "`serve` only: actually stand up and keep applying the hub's own WireGuard server interface (wg-quick up/down + enabling IPv4 forwarding) on every sync cycle, generated from the inventory (internal/hubwg + internal/wgconf.HubConfig). Off by default, this brings a real network interface up/down and edits sysctl state, unlike the read-only flags above. Requires wireguard-tools (`wg`/`wg-quick`) installed and CAP_NET_ADMIN. Only meaningful when this process runs on the hub box itself, hub-and-spoke topology only")
	enforceHubForwarding := flag.Bool("enforce-hub-forwarding", false, "`serve` only: enforce site exposure and per-site disabled routes at the hub with dedicated iptables chains. Required because a spoke's WireGuard AllowedIPs routes all RFC1918 into the tunnel, so disabling a static route alone does not block traffic. Off by default; requires root (or CAP_NET_ADMIN) and iptables. Does not enable IPv4 forwarding itself. Only meaningful on the hub box")
	wgConfigDir := flag.String("wg-config-dir", "/etc/wireguard", "directory -manage-hub-wg (and the `hub-apply` command) write <iface>.conf into, must be a directory wg-quick itself searches by interface name, in practice /etc/wireguard")

	bundleOut := flag.String("o", "", "`backup`/`export` only: output file. `-` (or empty for `export`) writes to stdout; `backup` with no -o writes a timestamped file next to the inventory")
	bundleRedact := flag.Bool("redact", false, "`export` only: strip secrets (Integration API keys, WireGuard private keys, pinned cert fingerprints) from the output, so it can be shared. A redacted export can only be merged into an existing inventory, not restored on its own")
	bundleMerge := flag.Bool("merge", false, "`import` only: merge the file's sites into the existing inventory instead of replacing it (existing ids are kept unless -overwrite is also given)")
	bundleOverwrite := flag.Bool("overwrite", false, "`import -merge` only: overwrite an existing site with the same id (default is to skip it)")
	bundleForce := flag.Bool("force", false, "`import`/`restore` only: allow replacing a non-empty inventory. A pre-restore safety copy of the current inventory is always saved")

	// Locate the subcommand before parsing, so flags may appear either before
	// or after it (`sdwand -inventory x serve` and `sdwand
	// serve -inventory x` both work). Go's flag package otherwise stops at
	// the first non-flag token, silently ignoring anything after the command
	// exactly the trap that made a misplaced serve flag look like "the daemon
	// started but nothing listens".
	command, rest := extractCommand(flag.CommandLine, os.Args[1:])
	if err := flag.CommandLine.Parse(rest); err != nil {
		os.Exit(2) // flag already printed the error
	}
	if command == "" {
		usage()
		os.Exit(2)
	}

	// Secrets are preferred from the environment over their equivalent
	// flag, see those flags' help text. A flag's argv ends up readable
	// by any local user via `ps`/`/proc/<pid>/cmdline`/systemd status
	// output; an environment variable set via EnvironmentFile= does not
	// (only /proc/<pid>/environ, root/same-uid only).
	if *oidcClientSecret == "" {
		*oidcClientSecret = os.Getenv("OIDC_CLIENT_SECRET")
	}
	if *sessionKey == "" {
		*sessionKey = os.Getenv("SESSION_KEY")
	}

	// Console TLS configuration is process-wide (see consoleTLSFor for the
	// per-site pin merge). Load the CA bundle up front so a bad path fails
	// immediately rather than per-request.
	if *consoleCAFile != "" {
		pem, err := os.ReadFile(*consoleCAFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "sdwand:", err)
			os.Exit(1)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			fmt.Fprintln(os.Stderr, "sdwand: no PEM certificates found in", *consoleCAFile)
			os.Exit(1)
		}
		consoleTLS.RootCAs = pool
	}
	consoleTLS.InsecureSkipVerify = *insecureConsoleTLS
	if *insecureConsoleTLS {
		log.Print("sdwand: *** -insecure-console-tls set: console HTTPS certificate verification is DISABLED ***")
	}

	args := flag.Args()

	var err error
	switch command {
	case "keygen":
		err = cmdKeygen()
	case "add-site":
		err = cmdAddSite(*invPath, args)
	case "add-fritzbox":
		err = cmdAddFritzbox(*invPath, args)
	case "show-config":
		err = cmdShowConfig(*invPath, args)
	case "list-sites":
		err = cmdListSites(*invPath)
	case "sync-routes":
		err = cmdSyncRoutes(*invPath, args)
	case "sync-firewall":
		err = cmdSyncFirewall(*invPath, args)
	case "set-endpoint":
		err = cmdSetEndpoint(*invPath, args)
	case "pin-site":
		err = cmdPinSite(*invPath, args)
	case "set-cert-url":
		err = cmdSetCertURL(*invPath, args)
	case "delete-site":
		err = cmdDeleteSite(*invPath, args)
	case "backup":
		err = cmdBackup(*invPath, *bundleOut)
	case "export":
		err = cmdExport(*invPath, *bundleOut, *bundleRedact)
	case "import":
		err = cmdImport(*invPath, args, *bundleMerge, *bundleOverwrite, *bundleForce)
	case "restore":
		err = cmdRestore(*invPath, args, *bundleForce)
	case "set-password":
		err = cmdSetPassword(*passwordFile, args)
	case "hub-apply":
		err = cmdHubApply(*invPath, *wgIface, *wgConfigDir)
	case "serve":
		err = cmdServe(*invPath, *syncInterval, webConfig{
			Addr:                *httpAddr,
			AuthMode:            *authMode,
			PasswordFile:        *passwordFile,
			OIDCIssuer:          *oidcIssuer,
			OIDCClientID:        *oidcClientID,
			OIDCClientSecret:    *oidcClientSecret,
			OIDCRedirectURL:     *oidcRedirectURL,
			OIDCAllowedSubjects: splitCSV(*oidcAllowedSubjects),
			OIDCAllowedEmails:   splitCSV(*oidcAllowedEmails),
			SessionKeyHex:       *sessionKey,
			TrustedProxyAddr:    *trustedProxyAddr,
		}, endpointWatchConfig{
			Enabled: *checkHubEndpoint,
			EchoURL: *wanIPEchoURL,
		}, wgStatsConfig{
			Enabled:   *wgLiveStats,
			Interface: *wgIface,
		}, hubWGConfig{
			Enabled:   *manageHubWG,
			Enforce:   *enforceHubForwarding,
			Iface:     *wgIface,
			ConfigDir: *wgConfigDir,
		})
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sdwand:", err)
		os.Exit(1)
	}
}

// extractCommand removes the subcommand token from args and returns the
// remaining arguments. It skips value-taking flags so a value is never
// mistaken for the command, and moves all flags ahead of positional
// arguments because Go's flag package stops at the first non-flag token.
// "-all" is sync-routes and sync-firewall's argument, not a flag, so it is
// kept as a positional behind a "--".
func extractCommand(fs *flag.FlagSet, args []string) (string, []string) {
	takesValue := map[string]bool{}
	fs.VisitAll(func(f *flag.Flag) { takesValue[f.Name] = !isBoolFlag(f.Value) })

	var command string
	var flags, positionals []string
	terminated := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if command == "" && i+1 < len(args) {
				command = args[i+1]
				positionals = append(positionals, args[i+2:]...)
			} else {
				positionals = append(positionals, args[i+1:]...)
			}
			terminated = true
			break
		}
		if a == "-all" {
			terminated = true
		} else if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.ContainsRune(name, '=') && takesValue[name] && i+1 < len(args) {
				i++ // consume this flag's separate value
				flags = append(flags, args[i])
			}
			continue
		}
		if command == "" {
			command = a
			continue
		}
		positionals = append(positionals, a)
	}
	if terminated {
		// Keep the "--" so flag.Parse still treats everything after it as
		// positional (the documented escape for arguments that look like
		// flags, e.g. the "-all" in `sync-routes -- -all`).
		return command, append(flags, append([]string{"--"}, positionals...)...)
	}
	return command, append(flags, positionals...)
}

// isBoolFlag reports whether a flag.Value is boolean (implements the
// flag.boolFlag interface), so extractCommand knows not to consume a
// following argument as its value.
func isBoolFlag(v flag.Value) bool {
	b, ok := v.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: sdwand [-inventory sites.json] [-console-ca-file ca.pem] [-insecure-console-tls] <command> [args]

commands:
  keygen                                generate a WireGuard keypair and print it
  add-site <id> <name> <consoleAddr> <apiKey> <lanCIDR> <hub|spoke>
                                         add a site to the inventory, generating its WireGuard keypair
                                         and allocating it an overlay IP
  add-fritzbox <id> <name> <lanAddress> <lanCIDR>
                                         add an AVM FRITZ!Box as a WireGuard client of the hub,
                                         generating its keypair (lanAddress may be "" to derive it from
                                         lanCIDR). No console/API key, its AVM config is a manual import
  show-config <site-id>                  print the WireGuard config for a site: the client config to
                                         import for a spoke or FRITZ!Box, or the hub's own server config
  list-sites                            print the current inventory
  sync-routes (<site-id>|-all)          push each spoke's static routes to its console, once, then exit
  sync-firewall (<site-id>|-all)        push each spoke's zone-pair firewall policies to its console, once, then exit
  set-endpoint <site-id> <host:port>    set the address a site advertises to peers (the hub needs this
                                         set before any spoke's WireGuard config can be generated)
  pin-site <site-id>                    fetch the console's HTTPS certificate and store its SHA-256
                                         fingerprint in the inventory, so later connections verify it.
                                         Trust-on-first-use, verify the printed fingerprint out-of-band.
  set-cert-url <site-id> <url|-to-clear>
                                         set (or clear) an https URL serving the console's public
                                         certificate as PEM. Fetched on every sync and trusted for this
                                         console's HTTPS connection, the way to trust a self-signed
                                         certificate that rotates, instead of pinning an exact leaf.
  delete-site <site-id>                 remove a spoke from the inventory (the hub can't be deleted this way).
                                         Best-effort deletes (not just disables) its own managed routes/firewall
                                         policies on its own console, then re-syncs every remaining spoke, since
                                         every spoke's desired routes/policies are computed from every other
                                         site's declared subnets.
  backup [-o file]                       write a full snapshot of the inventory (secrets included, restorable
                                         on its own) to a timestamped file next to the inventory, or to -o.
                                         -o - writes to stdout.
  export [-o file] [-redact]             write a portable inventory bundle to stdout (default) or -o. -redact
                                         strips API keys/private keys/cert pins so the file can be shared;
                                         a redacted export can only be merged (import -merge), not restored.
  import <file> [-merge] [-overwrite] [-force]
                                         apply an inventory bundle. Without -merge it replaces the whole
                                         inventory (refusing a non-empty one unless -force); with -merge it
                                         adds/updates sites (-overwrite replaces an existing id instead of
                                         skipping it). Accepts a bundle or a bare sites.json; <file> - is stdin.
  restore <file> [-force]               replace the inventory from a backup, always saving a pre-restore
                                         safety copy of the current file. Refuses a non-empty inventory unless
                                         -force. <file> - is stdin.
  set-password <username>               set (or change) the -auth-mode=password login credential, written to
                                         -password-file. Reads the password from stdin, e.g.:
                                           echo -n hunter2 | sdwand set-password admin
                                         (not typed interactively, this does not suppress terminal echo)
  hub-apply                             generate the hub's WireGuard server config from the inventory and
                                         apply it to this box's local interface (wg-quick down/up + enable
                                         IPv4 forwarding), once, then exit. Run this once by hand the first
                                         time; serve -manage-hub-wg does it automatically after that.
                                         Requires wireguard-tools and CAP_NET_ADMIN. -wg-iface/-wg-config-dir
  serve [-sync-interval 5m] [-web-addr ...] [-auth-mode oidc|password] [-oidc-...]
        [-password-file passwd.json] [-session-key ...] [-trusted-proxy-addr ...]
        [-check-hub-endpoint] [-wanip-echo-url ...] [-wg-live-stats] [-wg-iface wg0]
        [-manage-hub-wg] [-enforce-hub-forwarding] [-wg-config-dir /etc/wireguard]
                                         long-running daemon: re-syncs routes for every spoke on a
                                         timer, and (if -web-addr set) serves the web UI, until
                                         stopped (SIGINT/SIGTERM), what systemd/Docker run`)
}

// consoleTLS is the process-wide console TLS configuration from the
// -console-ca-file / -insecure-console-tls flags. Per-site pins are merged
// in by consoleTLSFor. Set once in main() before any command runs.
var consoleTLS unifi.TLSOptions

// consoleTLSFor merges a site's pinned certificate fingerprint and/or public
// certificate URL with the process-wide CA/insecure settings.
func consoleTLSFor(s site.Site) unifi.TLSOptions {
	o := consoleTLS
	o.PinnedFingerprint = s.ConsoleCertFingerprint
	o.CertURL = s.ConsoleCertURL
	return o
}

// clientFactory is the one place that decides how routesync reaches a
// console; shared by sync-routes and serve so they stay in lockstep.
func clientFactory(s site.Site) routesync.Client {
	return unifi.New(s.ConsoleAddr, s.APIKey, consoleTLSFor(s))
}

// firewallClientFactory is clientFactory's firewallsync equivalent:
// same console, same *unifi.Client, just satisfying a different (smaller)
// interface.
func firewallClientFactory(s site.Site) firewallsync.Client {
	return unifi.New(s.ConsoleAddr, s.APIKey, consoleTLSFor(s))
}

// syncAllSpokes reconciles routes and firewall policies for every non-hub
// site, logging a single site's failure instead of aborting the rest. On a
// subnet conflict routesync pauses its own routes; firewallsync is paused
// explicitly too, since it cannot detect a conflict from a manually created
// route on its own.
func syncAllSpokes(ctx context.Context, inv *site.Inventory, report func(siteID string, err error)) {
	for _, s := range inv.Sites {
		if s.Role == site.RoleHub {
			continue
		}
		// A FRITZ!Box has no console API; its reachable subnets are frozen
		// into its one-time AVM config import, and its firewall is the AVM
		// UI's. Nothing to reconcile here.
		if s.IsFritzbox() {
			continue
		}
		err := routesync.Reconcile(ctx, clientFactory, inv, s)
		var conflictErr *site.ConflictError
		switch {
		case errors.As(err, &conflictErr):
			if pauseErr := firewallsync.Pause(ctx, firewallClientFactory, s); pauseErr != nil {
				err = fmt.Errorf("%w (additionally failed to pause firewall: %v)", err, pauseErr)
			}
		case err == nil:
			err = firewallsync.Reconcile(ctx, firewallClientFactory, inv, s)
		}
		report(s.ID, err)
	}
}

func cmdKeygen() error {
	kp, err := wgkeys.Generate()
	if err != nil {
		return err
	}
	fmt.Println("private:", kp.PrivateBase64())
	fmt.Println("public: ", kp.PublicBase64())
	return nil
}

func cmdAddSite(invPath string, args []string) error {
	if len(args) != 6 {
		return fmt.Errorf("add-site needs 6 args: id name consoleAddr apiKey lanCIDR role")
	}
	id, name, consoleAddr, apiKey, lanCIDR, roleArg := args[0], args[1], args[2], args[3], args[4], args[5]

	role := site.Role(roleArg)
	if role != site.RoleHub && role != site.RoleSpoke {
		return fmt.Errorf("role must be %q or %q, got %q", site.RoleHub, site.RoleSpoke, roleArg)
	}

	var created site.Site
	if _, err := site.Update(invPath, func(inv *site.Inventory) error {
		s, err := inv.AddSite(id, name, consoleAddr, apiKey, []string{lanCIDR}, role)
		if err != nil {
			return err
		}
		created = s
		return nil
	}); err != nil {
		return err
	}
	fmt.Printf("added site %q (%s), overlay IP %s, public key %s\n",
		created.ID, created.Role, created.WireGuard.OverlayIP, created.WireGuard.PublicKey)
	return nil
}

func cmdAddFritzbox(invPath string, args []string) error {
	if len(args) != 4 {
		return fmt.Errorf("add-fritzbox needs 4 args: id name lanAddress lanCIDR")
	}
	id, name, lanAddress, lanCIDR := args[0], args[1], args[2], args[3]

	var created site.Site
	if _, err := site.Update(invPath, func(inv *site.Inventory) error {
		s, err := inv.AddFritzbox(id, name, lanAddress, []string{lanCIDR})
		if err != nil {
			return err
		}
		created = s
		return nil
	}); err != nil {
		return err
	}
	fmt.Printf("added FRITZ!Box %q, LAN address %s, public key %s\n",
		created.ID, created.Fritzbox.LANAddress, created.WireGuard.PublicKey)
	return nil
}

func cmdShowConfig(invPath string, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("show-config needs 1 arg: a site id")
	}
	inv, err := site.Load(invPath)
	if err != nil {
		return err
	}
	target := inv.Find(args[0])
	if target == nil {
		return fmt.Errorf("no site %q in %s", args[0], invPath)
	}
	var text string
	switch {
	case target.Role == site.RoleHub:
		text, err = wgconf.HubConfig(inv, *target)
	case target.IsFritzbox():
		text, err = wgconf.FritzboxConfig(inv, *target)
	default:
		text, err = wgconf.SpokeConfig(inv, *target)
	}
	if err != nil {
		return err
	}
	fmt.Print(text)
	return nil
}

func cmdSetEndpoint(invPath string, args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("set-endpoint needs 2 args: site-id host:port")
	}
	if _, err := site.Update(invPath, func(inv *site.Inventory) error {
		target := inv.Find(args[0])
		if target == nil {
			return fmt.Errorf("no site %q in %s", args[0], invPath)
		}
		target.WireGuard.AdvertisedEndpoint = args[1]
		return nil
	}); err != nil {
		return err
	}
	fmt.Printf("set %q's advertised endpoint to %q\n", args[0], args[1])
	return nil
}

// cmdPinSite fetches the console's current HTTPS certificate and stores its
// SHA-256 fingerprint in the inventory, so later connections verify it (see
// unifi.TLSOptions). Trust-on-first-use: the lookup itself isn't
// authenticated, so compare the printed fingerprint against the console
// out-of-band if that matters to you.
func cmdPinSite(invPath string, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("pin-site needs 1 arg: site-id")
	}
	id := args[0]

	inv, err := site.Load(invPath)
	if err != nil {
		return err
	}
	target := inv.Find(id)
	if target == nil {
		return fmt.Errorf("no site %q in %s", id, invPath)
	}

	fp, err := unifi.FetchCertFingerprint(context.Background(), target.ConsoleAddr)
	if err != nil {
		return err
	}
	if _, err := site.Update(invPath, func(inv *site.Inventory) error {
		t := inv.Find(id)
		if t == nil {
			return fmt.Errorf("no site %q in %s", id, invPath)
		}
		t.ConsoleCertFingerprint = fp
		return nil
	}); err != nil {
		return err
	}
	fmt.Printf("pinned %q to %s\n", id, fp)
	fmt.Println("(trust-on-first-use: verify this fingerprint against the console out-of-band if it matters)")
	return nil
}

// cmdSetCertURL sets (or clears) the URL a site's console public certificate
// is fetched from on every sync. Pass "-" (or an empty string) to clear it.
// See unifi.TLSOptions.CertURL, this is the "trust a self-signed console by
// pointing at a URL serving its cert" option, as opposed to an exact pin.
func cmdSetCertURL(invPath string, args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("set-cert-url needs 2 args: site-id url (or - to clear)")
	}
	id, rawURL := args[0], args[1]
	if rawURL == "-" {
		rawURL = ""
	}
	if _, err := site.Update(invPath, func(inv *site.Inventory) error {
		return inv.SetConsoleCertURL(id, rawURL)
	}); err != nil {
		return err
	}
	if rawURL == "" {
		fmt.Printf("cleared %q's console certificate URL\n", id)
	} else {
		fmt.Printf("set %q to fetch its console certificate from %s\n", id, rawURL)
	}
	return nil
}

// cmdDeleteSite removes a spoke, best-effort deletes what this daemon
// managed on its console (logged, not fatal, if it is unreachable), then
// re-syncs every remaining spoke because each one derives its routes and
// policies from every other site's LAN subnets.
func cmdDeleteSite(invPath string, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("delete-site needs 1 arg: site-id")
	}
	id := args[0]

	var removed site.Site
	inv, err := site.Update(invPath, func(inv *site.Inventory) error {
		target := inv.Find(id)
		if target == nil {
			return fmt.Errorf("no site %q in %s", id, invPath)
		}
		removed = *target
		return inv.DeleteSite(id)
	})
	if err != nil {
		return err
	}

	ctx := context.Background()
	// A FRITZ!Box has no console to clean up on (its config is a manual AVM
	// import), so skip the API cleanup for it.
	if removed.IsUniFi() {
		if err := routesync.Cleanup(ctx, clientFactory, removed); err != nil {
			fmt.Fprintf(os.Stderr, "warning: cleaning up routes on %q: %v\n", id, err)
		}
		if err := firewallsync.Cleanup(ctx, firewallClientFactory, removed); err != nil {
			fmt.Fprintf(os.Stderr, "warning: cleaning up firewall policies on %q: %v\n", id, err)
		}
	}

	syncAllSpokes(ctx, inv, func(siteID string, err error) {
		if err != nil {
			fmt.Fprintf(os.Stderr, "site %q: %v\n", siteID, err)
			return
		}
		fmt.Printf("re-synced %q\n", siteID)
	})

	fmt.Printf("deleted site %q\n", id)
	return nil
}

// cmdBackup writes a full snapshot of the inventory (secrets included) to
// out, or, when out is empty, to a timestamped file next to the
// inventory (see site.BackupPath). `-` writes to stdout. This is the
// disaster-recovery path: it never redacts, so the result is restorable
// on its own. `export` is the same thing for the stdout/redact cases.
func cmdBackup(invPath, out string) error {
	inv, err := site.Load(invPath)
	if err != nil {
		return err
	}
	b := site.NewBundle(inv, false)

	if out == "-" {
		data, err := b.Marshal()
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(data)
		return err
	}
	if out == "" {
		out = site.BackupPath(invPath, "backup", time.Now())
	}
	if err := b.WriteFile(out); err != nil {
		return err
	}
	fmt.Printf("backed up %d site(s) to %s\n", len(inv.Sites), out)
	return nil
}

// cmdExport writes a bundle to out (stdout when empty or "-"). With
// redact, secrets are stripped: the result is safe to share but can only
// be merged into an inventory that already holds the credentials, never
// restored on its own.
func cmdExport(invPath, out string, redact bool) error {
	inv, err := site.Load(invPath)
	if err != nil {
		return err
	}
	b := site.NewBundle(inv, redact)
	if out == "" || out == "-" {
		data, err := b.Marshal()
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(data)
		return err
	}
	if err := b.WriteFile(out); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "exported %d site(s) to %s\n", len(inv.Sites), out)
	return nil
}

// cmdImport applies a bundle file. Without -merge the bundle replaces the
// whole inventory (refusing a non-empty one unless -force); with -merge it
// adds/updates sites. Redacted bundles can only be merged (see
// site.MergeFrom), never used to replace.
func cmdImport(invPath string, args []string, merge, overwrite, force bool) error {
	if len(args) != 1 {
		return fmt.Errorf("import needs 1 arg: file (or - for stdin)")
	}
	data, err := readBundleInput(args[0])
	if err != nil {
		return err
	}
	b, err := site.ParseBundle(data)
	if err != nil {
		return err
	}

	if merge {
		var res site.MergeResult
		if _, err := site.Update(invPath, func(inv *site.Inventory) error {
			r, err := inv.MergeFrom(&b.Inventory, b.Redacted, overwrite)
			if err != nil {
				return err
			}
			res = r
			return nil
		}); err != nil {
			return err
		}
		printMergeResult(res)
		return nil
	}
	return replaceFromBundle(invPath, b, force)
}

// cmdRestore is cmdImport's replace path with a name that says "disaster
// recovery": it replaces the inventory from a backup, always keeping a
// pre-restore safety copy. -merge isn't accepted here on purpose.
func cmdRestore(invPath string, args []string, force bool) error {
	if len(args) != 1 {
		return fmt.Errorf("restore needs 1 arg: file (or - for stdin)")
	}
	data, err := readBundleInput(args[0])
	if err != nil {
		return err
	}
	b, err := site.ParseBundle(data)
	if err != nil {
		return err
	}
	return replaceFromBundle(invPath, b, force)
}

// replaceFromBundle replaces the inventory at invPath with b's, refusing a
// non-empty target unless force. ValidateSecrets is required here (a
// redacted bundle can't stand alone), and site.Restore saves a safety copy
// of whatever was there before.
func replaceFromBundle(invPath string, b *site.Bundle, force bool) error {
	if b.Redacted {
		return fmt.Errorf("bundle is redacted (secrets stripped), a redacted export can only be merged into an existing inventory (import -merge), not restored on its own")
	}
	src := b.Inventory
	if err := src.ValidateSecrets(); err != nil {
		return fmt.Errorf("bundle is missing credentials: %w", err)
	}

	current, err := site.Load(invPath)
	if err != nil {
		return err
	}
	if len(current.Sites) > 0 && !force {
		return fmt.Errorf("%s already has %d site(s); pass -force to replace it (a pre-restore safety copy will be saved)", invPath, len(current.Sites))
	}

	safety, err := site.Restore(invPath, &src, true)
	if err != nil {
		return err
	}
	if safety != "" {
		fmt.Printf("saved pre-restore copy to %s\n", safety)
	}
	fmt.Printf("restored %d site(s) from bundle\n", len(src.Sites))
	return nil
}

// readBundleInput reads a bundle from a file, or stdin when path is "-".
func readBundleInput(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading bundle %s: %w", path, err)
	}
	return data, nil
}

func printMergeResult(res site.MergeResult) {
	fmt.Printf("merge: %d added, %d updated, %d skipped\n", len(res.Added), len(res.Updated), len(res.Skipped))
	for _, id := range res.Added {
		fmt.Printf("  + %s\n", id)
	}
	for _, id := range res.Updated {
		fmt.Printf("  ~ %s\n", id)
	}
	for _, id := range res.Skipped {
		fmt.Printf("  = %s (already present; use -overwrite to replace)\n", id)
	}
}

// cmdSetPassword reads a password from stdin (one line, trailing newline
// trimmed, piped in, not typed with echo suppressed; there's no
// masked-input dependency in this project, see internal/passwordauth's
// doc comment on scope) and writes {username, bcrypt(password)} to
// passwordFile.
func cmdSetPassword(passwordFile string, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("set-password needs 1 arg: username (password is read from stdin)")
	}
	username := args[0]

	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return fmt.Errorf("reading password from stdin: %w", err)
		}
		return fmt.Errorf("no password provided on stdin")
	}
	password := strings.TrimRight(scanner.Text(), "\r\n")
	if password == "" {
		return fmt.Errorf("password must not be empty")
	}

	if err := passwordauth.SetPassword(passwordFile, username, password); err != nil {
		return err
	}
	fmt.Printf("set password for %q in %s\n", username, passwordFile)
	return nil
}

func cmdSyncRoutes(invPath string, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("sync-routes needs 1 arg: a site id, or -all")
	}
	inv, err := site.Load(invPath)
	if err != nil {
		return err
	}
	ctx := context.Background()

	if args[0] == "-all" {
		var firstErr error
		syncAllSpokes(ctx, inv, func(siteID string, err error) {
			if err != nil {
				fmt.Fprintf(os.Stderr, "site %q: %v\n", siteID, err)
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			fmt.Printf("synced routes for %q\n", siteID)
		})
		return firstErr
	}

	target := inv.Find(args[0])
	if target == nil {
		return fmt.Errorf("no site %q in %s", args[0], invPath)
	}
	if target.IsFritzbox() {
		return fmt.Errorf("%q is a FRITZ!Box, it has no console API to sync routes to; its reachable subnets come from its imported AVM config (see show-config %s)", target.ID, target.ID)
	}
	if err := routesync.Reconcile(ctx, clientFactory, inv, *target); err != nil {
		return err
	}
	fmt.Printf("synced routes for %q\n", target.ID)
	return nil
}

func cmdSyncFirewall(invPath string, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("sync-firewall needs 1 arg: a site id, or -all")
	}
	inv, err := site.Load(invPath)
	if err != nil {
		return err
	}
	ctx := context.Background()

	if args[0] == "-all" {
		var firstErr error
		for _, s := range inv.Sites {
			if s.Role == site.RoleHub || s.IsFritzbox() {
				continue
			}
			if err := firewallsync.Reconcile(ctx, firewallClientFactory, inv, s); err != nil {
				fmt.Fprintf(os.Stderr, "site %q: %v\n", s.ID, err)
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			fmt.Printf("synced firewall policies for %q\n", s.ID)
		}
		return firstErr
	}

	target := inv.Find(args[0])
	if target == nil {
		return fmt.Errorf("no site %q in %s", args[0], invPath)
	}
	if target.IsFritzbox() {
		return fmt.Errorf("%q is a FRITZ!Box, it has no console API to sync firewall policies to; its firewall is configured in the AVM UI", target.ID)
	}
	if err := firewallsync.Reconcile(ctx, firewallClientFactory, inv, *target); err != nil {
		return err
	}
	fmt.Printf("synced firewall policies for %q\n", target.ID)
	return nil
}

func cmdListSites(invPath string) error {
	inv, err := site.Load(invPath)
	if err != nil {
		return err
	}
	// Redact secrets before printing.
	type redactedSite struct {
		ID          string         `json:"id"`
		Name        string         `json:"name"`
		Kind        site.Kind      `json:"kind"`
		ConsoleAddr string         `json:"consoleAddr,omitempty"`
		LANSubnets  []string       `json:"lanSubnets"`
		Role        site.Role      `json:"role"`
		PublicKey   string         `json:"wireguardPublicKey"`
		Fritzbox    *site.Fritzbox `json:"fritzbox,omitempty"`
	}
	out := struct {
		Topology site.Topology  `json:"topology"`
		Sites    []redactedSite `json:"sites"`
	}{Topology: inv.Topology}
	for _, s := range inv.Sites {
		kind := s.Kind
		if kind == "" {
			kind = site.KindUniFi
		}
		out.Sites = append(out.Sites, redactedSite{
			ID: s.ID, Name: s.Name, Kind: kind, ConsoleAddr: s.ConsoleAddr,
			LANSubnets: s.LANSubnets, Role: s.Role, PublicKey: s.WireGuard.PublicKey,
			Fritzbox: s.Fritzbox,
		})
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
