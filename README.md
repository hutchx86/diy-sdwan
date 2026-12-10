# diy-sdwan: self-hosted site-to-site SD-WAN for UniFi consoles

<div align="center">

<a href="LICENSE"><img src="https://img.shields.io/github/license/hutchx86/diy-sdwan" alt="License"></a>
<a href="../../actions/workflows/ci.yml"><img src="https://github.com/hutchx86/diy-sdwan/actions/workflows/ci.yml/badge.svg" alt="CI"></a>

**A single Go daemon that wires several UniFi consoles into one routed
WireGuard overlay using only local console APIs, with no cloud account and
no Site Magic.**

</div>

> [!WARNING]
> This daemon writes real routing and firewall configuration to real UniFi
> consoles. A mistake can take a site's network down. Test on a spare console
> or a lab VLAN first, and keep the console's own backup before pointing this
> at production hardware.

> [!NOTE]
> Not affiliated with Ubiquiti Inc. No Ubiquiti firmware or binaries are
> distributed here. Built with AI assistance under human review. See
> [Legal](#legal).

## Quick start

```
go build ./...
./sdwand add-site --id branch-a --name "Branch A" --console 10.0.1.1 --role spoke ...
./sdwand set-endpoint <hub-id> vpn.example.com:51820
./sdwand -web-addr 127.0.0.1:8080 -auth-mode password \
  -password-file ./passwd.json serve
```

Then open the web UI and import the generated WireGuard client config into each
spoke console once. See [Install / Usage](#install--usage). Without `-web-addr`
the daemon runs headless and has no web UI.

## At a glance

|  |  |
| --- | --- |
| **What** | Orchestrates hub-and-spoke WireGuard tunnels between UniFi consoles and pushes the routes and firewall policies that make site-to-site traffic flow |
| **Hardware** | A Linux host as the hub; UniFi consoles (UCG/UDM/UXG generation) as spokes |
| **Protocol / interface** | UniFi Network Integration API v1 + legacy REST (`/proxy/network/api/s/{site}/rest/...`); WireGuard for the data plane |
| **Language** | Go |
| **Status** | Proof of concept, live-verified against a UCG; hub-and-spoke only |
| **License** | AGPL-3.0-or-later |

## How it works

One host runs `sdwand` and acts as the WireGuard **hub**. Every UniFi console is
a **spoke** that dials into it. The daemon keeps a flat-file inventory of sites,
and on every sync computes what each spoke must be told:

![Hub-and-spoke topology](docs/images/topology.svg)

- the **WireGuard client config** is generated once and imported into the
  console by hand, because no API exists to create a client tunnel;
- **static routes** to every other site's LAN are pushed over the console's
  legacy `routing` REST resource;
- **zone-based firewall policies** allowing overlay traffic are pushed over the
  documented v1 `firewall/*` API.

The hub's own `wg0` is generated and applied locally. An endpoint watchdog
notices when the hub's public IP drifts from the advertised endpoint.

| Component | Language | Role |
| --- | --- | --- |
| `sdwand` | Go | CLI + web UI; inventory, config generation, route/firewall sync, hub WireGuard management |
| WireGuard (`wg0`) | none | Overlay data plane on the hub |
| UniFi console | none | Spoke endpoint; receives pushed routes and policies |

## Supported hardware

| Model | SoC / variant | Status | Notes |
| --- | --- | --- | --- |
| UniFi Cloud Gateway (UCG) | ARM64 | Verified | Live route and firewall sync against real units |
| UDM / UXG generation | ARM64 | Expected | Same Integration and legacy REST APIs; not individually verified |

The hub itself can be any Linux box that can run `wg-quick` (root) and reach
each console's API.

## Features

- **Inventory**: flat JSON file of sites, LAN subnets, roles, WireGuard
  identity, and per-console credentials.
- **Route sync**: computes each spoke's desired static routes and reconciles
  them idempotently; only ever touches routes it tagged itself.
- **Firewall sync**: ensures the tunnel-to-LAN allow policy each zone pair
  needs; the stock zone matrix already allows the other direction.
- **Per-pair reachability policy**: restrict which sites may reach which
  subnets. Routes are withheld on the spokes; `-enforce-hub-forwarding` also
  drops disallowed flows at the hub.
- **Manual route disable**: pause the routes to one peer from a site's
  settings without deleting them, raising an alarm on the overview. With
  `-enforce-hub-forwarding` the hub drops those flows too.
- **Subnet-conflict detection**: pauses a site's managed routes and policies
  rather than pushing ambiguous ranges.
- **Web UI**: server-rendered dashboard, topology star view, per-site detail,
  live tunnel stats and throughput.
- **Auth**: OIDC (Authentik) with an optional subject/email allowlist, or
  local password; optional trusted-proxy restriction; signed session cookies
  and per-session CSRF tokens.
- **Backup / restore**: versioned inventory bundles with redact/merge/export
  and import, via CLI and web UI.
- **Packaging**: systemd unit and a distroless Docker image.

## Requirements

- Go 1.26+ to build (`go.mod`).
- A Linux hub host with `wireguard-tools` and root (or `CAP_NET_ADMIN` plus
  `wg-quick`'s needs) if you want the daemon to manage `wg0` itself.
- Each console: reachable address and a local **Integration API key**
  (console UI, Settings, Control Plane, Integrations).

## Repository layout

```
cmd/sdwand/          daemon and CLI entry point
internal/            inventory, sync, firewall, web UI, auth, metrics
packaging/           systemd unit, distroless Docker image, control.json example
docs/images/         README diagram
.github/workflows/   CI (gofmt, go vet, go test -race)
```

## Install / Usage

The exact CLI surface is in `sdwand -h`; the flow is:

### 1. Build

```
go build ./...
```

### 2. Create the inventory

```
./sdwand add-site --id hub --name Hub --role hub ...
./sdwand add-site --id branch-a --name "Branch A" \
  --console 10.0.1.1 --api-key <key> --lan 10.0.1.0/24 --role spoke
./sdwand set-endpoint hub vpn.example.com:51820
```

### 3. Bring up the hub and import spokes

```
./sdwand hub-apply            # writes and applies wg0.conf
./sdwand serve                # web UI, periodic sync
```

Download each spoke's `.conf` from the web UI, import it once into that
console (Network, VPN, WireGuard client), then let the daemon sync.

## Configuration

The daemon is flag-driven (`sdwand serve -h`): inventory path, listen address,
auth mode, trusted proxy, WireGuard interface, and the toggles for endpoint
checking and hub management. The optional orchestrator reporter can be set on
the Settings page or through the service environment.

OIDC accepts any account the issuer authenticates for the client ID unless
`-oidc-allowed-subjects` or `-oidc-allowed-emails` is set (comma-separated).
Restrict the IdP application to the intended user or group as well.

### Traffic enforcement at the hub

The imported spoke WireGuard configs use `AllowedIPs` for the overlay plus
`10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`. That gives every spoke a
path to every private destination, so withholding or disabling a static route
alone does not stop traffic. `-enforce-hub-forwarding` makes the hub enforce
exposure and disabled peers for real: a `SDWAN_FWD` dispatcher is hooked first
from `FORWARD` and points at one of two shadow chains containing the drops.
Forwarded `wg0`-to-`wg0` packets are dropped by source and destination site
address: declared LAN subnets, the overlay `/32`, and a console management IP
that sits outside those subnets. The hub itself is never a source or
destination, so spoke-to-hub traffic is untouched.

Rules are one-way and stateful. "A may not reach B" drops new flows from A to
B, but each shadow chain starts by exempting reply-direction packets
(conntrack `ESTABLISHED,RELATED`, `--ctdir REPLY`), so B can still open
connections to A and get answers. A reply can only exist for a connection whose
first packet was allowed, so this lets nothing through that the policy denies.
Packets A sends on connections A opened before the block are still dropped.

Updates populate the idle shadow chain first and then replace the dispatcher
jump, so an apply failure or an update never leaves an empty chain enforcing.
The `FORWARD` hook is moved to the top by inserting the new jump before
removing the old one, so there is no moment without it. It is applied at
startup and checked every 2 seconds: the chains are rewritten when the rule
set changes, or when another tool (`wg-quick` PostUp, Docker, `ufw reload`,
`iptables-restore`) removed or displaced the hook or chains.

The flag is off by default because it edits the hub firewall and needs root (or
`CAP_NET_ADMIN`) and iptables. It does not itself enable IPv4 forwarding; pair
it with `-manage-hub-wg` or set `net.ipv4.ip_forward=1` yourself. Rollback on
the hub:

```
iptables -D FORWARD -j SDWAN_FWD
iptables -F SDWAN_FWD && iptables -X SDWAN_FWD
iptables -F SDWAN_FWD_A && iptables -X SDWAN_FWD_A
iptables -F SDWAN_FWD_B && iptables -X SDWAN_FWD_B
```

### Orchestrator reporting (optional)

`sdwand serve` can post a `diy.info/v1` monitoring report to a diy-orchestrator
push receiver. Configure it on the Settings page (Orchestrator reporter), or
set `DIY_ORCHESTRATOR_ENDPOINT` and `DIY_ORCHESTRATOR_KEY` in the service
environment. The environment wins and makes the Settings form read-only, which
keeps automated provisioning authoritative. The optional
`DIY_ORCHESTRATOR_INTERVAL` is the report period in seconds (default 30),
`DIY_ORCHESTRATOR_CA` adds a private CA bundle, and
`DIY_ORCHESTRATOR_ALLOW_HTTP` sets the plain-HTTP policy described below.

The Settings form stores the endpoint, interval, CA and key in `reporter.json`
next to the inventory, mode `0600`, and restarts the reporter without a daemon
restart. The key is never shown again, never written to the inventory or a
backup bundle, and never placed in a log or URL.

The endpoint must use HTTPS by default. The report and control keys travel as
bearer tokens and the control loop executes what the orchestrator sends, so
over plain HTTP anyone on the path could read the keys and send commands. Plain
HTTP needs an explicit policy, set on the Settings page or with
`DIY_ORCHESTRATOR_ALLOW_HTTP`:

| Policy | Plain HTTP accepted for |
| --- | --- |
| `never` (default) | nothing, HTTPS only |
| `private` | `localhost`, or a literal loopback, RFC 1918, `fc00::/7` or `100.64.0.0/10` IP, such as the WireGuard overlay |
| `any` | any host; only for a path already encrypted and authenticated by something else |

Hostnames other than `localhost` need HTTPS or `any`, because what a name
resolves to can change. The policy is checked when the configuration is saved
and again before each request. The control loop uses the same policy.

### Orchestrator control (optional)

`sdwand serve` polls `GET /api/v1/commands` every 5 seconds when a control key
is configured. The key is separate from the report key and needs the
`control:execute` scope. Set it with `DIY_ORCHESTRATOR_CONTROL_KEY` or on the
Settings page, which stores it in `control.json` (mode `0600`) next to the
inventory. To write the file by hand, copy `packaging/control.example.json` to
`control.json` next to the inventory, `chmod 600` it, and fill in `key`; a file
readable by group or others is refused. The environment wins. A key saved or
cleared in the UI, and any change to the report endpoint, CA or plain-HTTP
policy, applies to the control loop at once. The loop reuses the report
endpoint's host and path prefix, CA and plain-HTTP policy, and stays off with
one log line when the control key is unset. The report endpoint must already
be configured; the form refuses a key until one is saved, and refuses a key
the loop could not use with that endpoint. A control configuration error
(an unreadable or group-readable `control.json`, or a key without a usable
report endpoint) turns only the control loop off: the daemon keeps running,
logs the error and shows it on the Settings page.

Supported actions: `site.create`, `site.update`, `site.sync`, `site.config`,
`site.delete`, `routes.set_enabled`, `endpoint.set`, `cert.pin`, and
`hub.apply` when `-manage-hub-wg` is enabled. The reporter
advertises exactly this list, so the orchestrator hides anything not
implemented. FRITZ!Box sites are not supported over the control channel and
stay in the sdwand UI.

The loop executes each command ID once, posts its result, and ignores
redeliveries. The key is never written to the inventory, a backup bundle, or a
log.

## Verification

- Static: `go build ./... && go test ./...` (CI runs `gofmt`, `go vet`,
  `go test -race`).
- Live: point a spare console at the daemon and confirm routes and firewall
  policies appear, then remove the site and confirm they are cleaned up.

## Roadmap / known limitations

- **Known:** only **hub-and-spoke** topology is implemented; full mesh is
  modeled but cannot generate WireGuard configs yet.
- **Known:** without `-enforce-hub-forwarding`, exposure and manual route
  disable only change the static routes. The imported `AllowedIPs` still
  routes private traffic into the tunnel, so a disabled route may not block.
- **Known:** a spoke's WireGuard *client* tunnel cannot be created or changed
  over any API, so its `.conf` import is always a manual, one-time step.
- **Known:** live tunnel counters are read from the hub only, because no API
  exposes a spoke console's own WireGuard client state.
- **Planned:** full-mesh support and a "sync all" button.
- **Planned:** self-hosted consoles. A Linux host such as a VPS runs a small
  agent and joins the overlay with a single enrollment command, instead of
  needing manually imported WireGuard config.

## Troubleshooting

<details>
<summary><b>Troubleshooting / FAQ</b></summary>

**A console sync fails with a TLS error.** Stock consoles use a self-signed
certificate. Pin it (web UI button or `sdwand pin-site`), point the site at an
https URL serving its certificate, or explicitly pass `-insecure-console-tls` on a path
you already trust.

**A route exists but traffic doesn't flow.** The console's zone-based firewall
is still blocking the cross-zone traffic. Run `sdwand sync-firewall <site-id>`
and confirm the daemon's allow policies exist.

**The hub endpoint drifted.** Spokes were imported with the old endpoint and
there is no API to update an imported `.conf`. Re-import each spoke's config, or
advertise a DDNS hostname so this stops happening.

**A health or metrics probe returns 401.** Both endpoints require a valid
session like every other route. Give the probe an authenticated path through
the reverse proxy, or run it from a host that holds a session.

</details>

## Credits

Thanks to the authors of `terraform-provider-unifi` / `go-unifi`, whose SDK
documented the legacy `routing` resource shape used here. Direct dependencies
and their licenses are listed in [CREDITS.md](CREDITS.md).

<details>
<summary><b>Legal</b></summary>

- **Not affiliated with, or endorsed by, Ubiquiti Inc.** "UniFi" and "Site
  Magic" are trademarks of Ubiquiti Inc.
- **No Ubiquiti firmware or binaries are distributed here.** Everything is
  driven through the APIs a console exposes to its owner.
- Interoperability work was performed against hardware the author owns.

</details>

<details>
<summary><b>Disclaimer</b></summary>

**This is a proof-of-concept project, not a production-ready system.** Large
parts were produced with LLMs under human supervision and testing: review and
verify everything yourself. **This software is provided "as is", without
warranty of any kind.** It performs invasive operations (pushing routes and
firewall policies, and optionally rewriting the hub's WireGuard interface), so
you can **take a site's network down and lose connectivity**; recovery may
require physical access and is never guaranteed. By using it you accept full
responsibility. **The authors and contributors are not liable for any loss or
damage arising from its use.**

</details>

## Security

Only the login routes sit outside the auth middleware: `GET /auth/login` and,
in OIDC mode, `GET /auth/callback`; password mode's `POST /auth/login` is also
unauthenticated. `/healthz`, `/metrics` and every UI or API route require a
valid signed session, so there is no unauthenticated API surface. Logout is an
authenticated POST with the CSRF token. It revokes the session, so a copy of
the cookie stops working too. Revocations are held in memory and a restart
forgets them; change the session key to end every session.

Sessions carry a version derived from the active password hash or OIDC
allowlists. Changing the password, or changing an allowlist and restarting,
invalidates every session issued under the old value without signing out the
other auth backend.

State-changing requests must carry the session's CSRF token, which is signed
into the session and included in every form. Session cookies are `HttpOnly`,
`Secure` and `SameSite=Lax`. OIDC validates issuer, audience, signature,
state and nonce. Password logins use bcrypt and do not reveal which field was
wrong.

OIDC accepts any account the issuer authenticates for the client ID unless an
allowlist is configured. Set `-oidc-allowed-subjects` or
`-oidc-allowed-emails`, and restrict the IdP application to the intended user
or group. An email match requires a verified `email_verified` claim; prefer
subject matching when the provider supports it.

Password mode allows 10 failed logins per client address in 15 minutes,
then refuses further attempts from that address until the window ends.
Behind a reverse proxy every client shares the proxy's address, so failed
guesses can lock the operator out for that window; rate limit per client at
the proxy if that matters. Use a strong password, and keep the credentials
file mode `0600`. Terminate TLS in front of the web UI: the session cookie is
`Secure`, so it will not work over plain HTTP.

The inventory, `passwd.json`, `reporter.json` and `control.json` must be mode
`0600`. The daemon refuses group- or world-readable inventories, password files
and control key files, and disables the reporter when its file is too
permissive. A loose password file logs a warning at startup and refuses logins.
Rotating `SESSION_KEY` invalidates every session.

Report vulnerabilities privately via GitHub Security Advisories. The inventory
file contains console API keys and WireGuard private keys in plaintext and is
written `0600`; treat it as a secret and never commit it.

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE). The running source is at
https://github.com/hutchx86/diy-sdwan.
