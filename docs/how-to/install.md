# Install and operate

Tested against UCG, UDM and UDM Pro. UXG generation consoles are expected to
work because they expose the same Integration and legacy REST APIs, but have
not been individually verified.

## systemd

The base unit in `packaging/systemd/sdwand.service` runs as the `sdwand` user
and is headless. It expects:

- `/etc/sdwand/sites.json`, the inventory.
- `/etc/sdwand` writable for `reporter.json`, `control.json` and safety copies.
- an optional `/etc/sdwand/env` with `SESSION_KEY` and OIDC secrets, mode 0600.

The unit does not expose the web UI. Add a `-web-addr` and auth flags to
`ExecStart` when you need it, or keep it on loopback behind a reverse proxy.

Hub management needs root:

- `-manage-hub-wg` runs `wg-quick` and needs uid 0. It also enables IPv4
  forwarding through `/etc/sysctl.d/99-sdwand-forwarding.conf`.
- `-enforce-hub-forwarding` edits iptables and needs root, or a working
  `CAP_NET_ADMIN` setup. `CAP_NET_ADMIN` alone is not enough for `wg-quick`.
- `-wg-live-stats` only needs `CAP_NET_ADMIN`.

The distroless Docker image runs as a non-root user and has no `wg`, `wg-quick`
or iptables, so it can report, serve the UI and sync routes and firewall
policies, but cannot manage the hub interface or enforce forwarding.

## Hub firewall

The imported spoke configs use `AllowedIPs` for the overlay plus
`10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`. Withholding or disabling a
static route alone therefore does not block traffic. `-enforce-hub-forwarding`
makes the hub enforce the policy:

- a `SDWAN_FWD` dispatcher is hooked first in `FORWARD` and points at one of two
  shadow chains containing the drops;
- forwarded `wg0`-to-`wg0` packets are dropped by source and destination site
  address: declared LAN subnets, the overlay `/32`, and a console management IP
  outside those subnets;
- the hub itself is never a source or destination, so spoke-to-hub traffic is
  untouched;
- rules are one-way and stateful. Each shadow chain exempts reply-direction
  packets (`ESTABLISHED,RELATED`, `--ctdir REPLY`), so B can answer a
  connection A opened, but A cannot open a blocked flow.

Updates populate the idle shadow chain and then replace the dispatcher. The
`FORWARD` hook is inserted before the old one is removed, so there is no moment
without it. It reconciles at startup and every 2 seconds, including when
another tool removes or displaces the hook or chains.

Rollback:

```sh
iptables -D FORWARD -j SDWAN_FWD
iptables -F SDWAN_FWD && iptables -X SDWAN_FWD
iptables -F SDWAN_FWD_A && iptables -X SDWAN_FWD_A
iptables -F SDWAN_FWD_B && iptables -X SDWAN_FWD_B
```

## Console certificates

Stock consoles use a self-signed certificate. Pin it with the web UI or
`sdwand pin-site <site-id>`, point `consoleCertURL` at an HTTPS URL serving the
certificate, or use `-console-ca-file` for a shared CA. `-insecure-console-tls`
skips verification and is only appropriate on a path you already trust.

## Recovery

- A TLS failure after a certificate change appears as `cert_status=changed`;
  re-pin the certificate.
- A subnet conflict pauses managed routes and firewall policies for that site.
  Fix the overlapping LAN, then re-sync.
- If the hub endpoint drifts, re-import each spoke config. There is no API to
  change an imported WireGuard client.
- If the control loop is off, check `control.json` permissions and the report
  endpoint. A configuration error disables only control; sync and the UI keep
  running.
- `/healthz` and `/metrics` require a signed-in session. An unauthenticated
  probe gets a login redirect, not 200.
