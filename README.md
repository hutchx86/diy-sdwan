# diy-sdwan: self-hosted site-to-site SD-WAN for UniFi consoles

<div align="center">

<a href="LICENSE"><img src="https://img.shields.io/github/license/hutchx86/diy-sdwan" alt="License"></a>
<a href="../../actions/workflows/ci.yml"><img src="https://github.com/hutchx86/diy-sdwan/actions/workflows/ci.yml/badge.svg" alt="CI"></a>

**One Go daemon that wires several UniFi consoles into a routed WireGuard
overlay using only local console APIs, with no cloud account and no Site
Magic.**

</div>

> [!WARNING]
> This daemon writes real routing and firewall configuration to real UniFi
> consoles. A mistake can take a site's network down. Test on a spare console
> or lab VLAN first, and keep the console's own backup.

> [!NOTE]
> Not affiliated with Ubiquiti Inc. No Ubiquiti firmware or binaries are
> distributed here. Built with AI assistance under human review. See
> [Legal](#legal).

## Quick start

```sh
go build -o sdwand ./cmd/sdwand
./sdwand add-site hub Hub 10.0.0.1 <hub-api-key> 10.9.0.0/24 hub
./sdwand add-site branch-a "Branch A" 10.0.1.1 <branch-api-key> 10.0.1.0/24 spoke
./sdwand set-endpoint hub vpn.example.com:51820
./sdwand hub-apply
./sdwand serve
```

Import the generated spoke config once, then let the daemon push routes and
firewall policies. The full walkthrough is in
[docs/tutorials/first-tunnel.md](docs/tutorials/first-tunnel.md).

## At a glance

|  |  |
| --- | --- |
| **What** | Orchestrates hub-and-spoke WireGuard tunnels between UniFi consoles and pushes the routes and firewall policies that make site-to-site traffic flow |
| **Hardware** | A Linux host as the hub; UniFi consoles (UCG/UDM/UXG generation) as spokes; optional FRITZ!Box client |
| **Protocol / interface** | UniFi Network Integration API v1 + legacy REST (`/proxy/network/api/s/{site}/rest/...`); WireGuard for the data plane |
| **Language** | Go |
| **Status** | Proof of concept, live-verified against UCG, UDM and UDM Pro; hub-and-spoke only |
| **License** | AGPL-3.0-or-later |

## How it works

One host runs `sdwand` as the WireGuard hub. Every UniFi console is a spoke that
dials into it. The daemon keeps a flat-file inventory and, on every sync,
computes the client config, static routes and zone firewall policies each site
needs. Client configs are imported by hand because no console API can create a
client tunnel.

The hub's `wg0` is generated and applied locally. An endpoint watchdog reports
when the hub's public IP drifts from the advertised endpoint. See
[docs/explanation/architecture.md](docs/explanation/architecture.md) for the
route, policy and forwarding model.

## Supported hardware

| Model | SoC / variant | Status | Notes |
| --- | --- | --- | --- |
| UniFi Cloud Gateway (UCG) | ARM64 | Verified | Live route and firewall sync against real units |
| UniFi Dream Machine (UDM) | ARM64 | Verified | Live route and firewall sync |
| UniFi Dream Machine Pro (UDM Pro) | ARM64 | Verified | Live route and firewall sync |
| UXG generation | ARM64 | Expected | Same APIs, not individually verified |
| FRITZ!Box | ARM or x86 | Verified client path | No console API; one-time AVM config import, no route or firewall sync |

The hub can be any Linux box that can run `wg-quick` as root and reach each
console's API.

## Features

- **Inventory**: flat JSON file of sites, LAN subnets, roles, WireGuard
  identity and per-console credentials.
- **Route sync**: idempotent reconciliation of static routes, touching only
  names it tagged itself. Duplicate managed routes are removed.
- **Firewall sync**: one tunnel-to-LAN allow policy per zone pair; duplicate
  managed policies are removed. The stock zone matrix covers the other
  direction.
- **Per-pair reachability**: restrict which sites may reach which subnets.
  Routes are withheld on the spokes; `-enforce-hub-forwarding` also drops
  disallowed flows at the hub.
- **Manual route disable**: pause routes to one peer without deleting them.
- **Subnet-conflict detection**: pause affected managed routes and policies
  rather than push ambiguous ranges.
- **Web UI**: dashboard, topology view, per-site detail and live tunnel stats.
- **Auth**: OIDC or local password, optional trusted-proxy restriction, signed
  sessions and CSRF tokens.
- **Backup / restore**: inventory bundles with redact, merge, export and import.
  Backup and restore are CLI operations; the web UI exports and imports.
- **Packaging**: systemd unit and a distroless Docker image.

## Requirements

- Go 1.26 or newer to build.
- A Linux hub with `wireguard-tools` and root for `wg-quick`, plus iptables for
  optional hub enforcement.
- Each UniFi console: a reachable address and a local Integration API key.
- A local session for `/healthz`, `/metrics` and every UI route.

## Repository layout

```
cmd/sdwand/          daemon and CLI entry point
internal/core/       env prefix and shared settings
internal/protocol/   console API client
internal/orchestrator/ reporting and command control
internal/host/       host metrics
internal/            inventory, sync, firewall, web UI, auth
deploy/              systemd unit, distroless Docker image, config examples
docs/                published documentation; start at docs/README.md
docs/images/         topology diagram
.github/workflows/   CI (gofmt, go vet, go test -race)
```

Full documentation: [docs/README.md](docs/README.md).

## Install / Usage

The CLI is positional. `sdwand -h` prints flag defaults; running `sdwand`
without a subcommand prints the command list.

```sh
./sdwand add-site hub Hub 10.0.0.1 <hub-api-key> 10.9.0.0/24 hub
./sdwand add-site branch-a "Branch A" 10.0.1.1 <branch-api-key> 10.0.1.0/24 spoke
./sdwand set-endpoint hub vpn.example.com:51820
./sdwand hub-apply
./sdwand serve
```

For a local password login, create the password first, then start with
`-web-addr`, `-auth-mode password` and `-password-file`. Without `-web-addr`
the daemon is headless. Download the spoke `.conf` from the UI and import it
once into the console.

Install, systemd, Docker, hub firewall and certificate details are in
[docs/how-to/install.md](docs/how-to/install.md). The orchestrator reporter and
control loop are in [docs/how-to/orchestrator.md](docs/how-to/orchestrator.md).

### Install via diy orchestrator

If you run [diy-orchestrator](https://github.com/hutchx86/diy-orchestrator),
open **Deployments**, then **New deployment**, then **diy-sdwan**:

- **Host install** is the automated path. Enroll the Linux machine as a host,
  select it in the deployment form and the host agent queues `host.deploy`. It
  installs sdwand as a full WireGuard hub with `-manage-hub-wg`, generates a web
  password at `/etc/sdwand/web-password` and starts the service.
- **Manual** or **Import existing** creates the project and shows the report
  endpoint and keys once. Install sdwand with the systemd or Docker steps above,
  then enter the endpoint and keys in Settings or the instance environment.

There is no one-command quick installer for diy-sdwan. The host must have root,
systemd, Go, `git`, `wg` and `wg-quick`. See the orchestrator's
[first deployment](https://github.com/hutchx86/diy-orchestrator/blob/main/docs/tutorials/first-deployment.md)
and [hosts](https://github.com/hutchx86/diy-orchestrator/blob/main/docs/how-to/hosts.md)
guides.

## Configuration

The daemon is flag-driven. The inventory defaults to `sites.json`, sync runs
every 5 minutes, overlay addresses come from `10.100.0.0/24`, and optional
orchestrator reporting defaults to a 30-second interval. State files are mode
0600 and live next to the inventory, except `passwd.json`, whose path is set by
`-password-file`.

The full command, flag, environment and file reference is in
[docs/reference/configuration.md](docs/reference/configuration.md).

## Verification

```sh
gofmt -l .
go vet ./...
go test -race ./...
go build ./...
```

Live check: point a spare console at the daemon, confirm the managed routes and
firewall policies appear, then remove the site and confirm they are cleaned
up.

## Roadmap / known limitations

- Hub-and-spoke only; full mesh is modelled but cannot generate configs yet.
- Without `-enforce-hub-forwarding`, exposure and manual route disable only
  change static routes. The imported `AllowedIPs` may still carry traffic.
- A spoke's WireGuard client tunnel cannot be created or changed over any API;
  its `.conf` import is always manual and one-time.
- Live tunnel counters come from the hub only.
- Self-hosted consoles with a single enrollment command are planned.

## Troubleshooting

<details>
<summary><b>Common failures</b></summary>

- **TLS error**: pin the console certificate, configure `-console-ca-file`, or
  use `-insecure-console-tls` only on a trusted path.
- **Route exists but traffic does not**: run `./sdwand sync-firewall
  <site-id>` and check the tunnel-to-LAN allow policy.
- **Hub endpoint drifted**: re-import each spoke config, or advertise a DDNS
  name.
- **Health or metrics probe returns 401**: both require a signed-in session.

More recovery steps are in [docs/how-to/install.md](docs/how-to/install.md).

</details>

## Credits

Thanks to the authors of `terraform-provider-unifi` / `go-unifi`, whose SDK
documented the legacy `routing` resource shape used here. Direct dependencies
and their licenses are listed in [CREDITS.md](CREDITS.md).

<a name="legal"></a>

<details>
<summary><b>Legal</b></summary>

- **Not affiliated with, or endorsed by, Ubiquiti Inc.** "UniFi" and "Site
  Magic" are trademarks of Ubiquiti Inc.
- **No Ubiquiti firmware or binaries are distributed here.** Everything is
  driven through APIs a console exposes to its owner.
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

Only the login routes sit outside auth: `GET /auth/login`, the OIDC callback,
and password mode's `POST /auth/login`. Every UI and API route needs a signed
session with a per-session CSRF token. Sessions carry an auth version, so a
password change or allowlist change invalidates old cookies. OIDC validates
issuer, audience, signature, state and nonce; an email allowlist match requires
`email_verified`.

Password mode rate-limits failed attempts per client address. Behind a reverse
proxy all clients share the proxy address, so rate limit at the proxy too. The
inventory, `passwd.json`, `reporter.json` and `control.json` must be mode 0600;
the inventory contains console API keys and WireGuard private keys in plaintext.
Terminate TLS in front of the web UI. Report vulnerabilities privately via
GitHub Security Advisories; see [SECURITY.md](SECURITY.md).

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE). The running source is at
https://github.com/hutchx86/diy-sdwan.
