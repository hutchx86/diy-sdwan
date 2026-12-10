# First tunnel

This takes a clean Linux hub and one UniFi console to a working tunnel. The
console needs a local Integration API key (console UI, Settings, Control Plane,
Integrations). Use a spare console or a lab VLAN first.

## Build

```sh
go build -o sdwand ./cmd/sdwand
```

## Create the inventory

The CLI is positional, not flag-based:

```sh
./sdwand add-site hub Hub 10.0.0.1 <hub-api-key> 10.9.0.0/24 hub
./sdwand add-site branch-a "Branch A" 10.0.1.1 <branch-api-key> 10.0.1.0/24 spoke
./sdwand set-endpoint hub vpn.example.com:51820
```

`add-site` takes `id name console-address api-key lan-cidr role`. The hub's LAN
is the range the hub itself owns; it is not a site LAN routed through the
tunnel.

For a FRITZ!Box client:

```sh
./sdwand add-fritzbox box1 "Box 1" 192.168.178.1 192.168.178.0/24
```

## Bring up the hub

```sh
./sdwand hub-apply
./sdwand serve
```

`hub-apply` writes and applies `wg0.conf`. It needs root (`wg-quick` requires
uid 0). `serve` runs the sync loop and, with `-web-addr`, the web UI.

For a local password login:

```sh
printf '%s\n' 'a-long-password' | ./sdwand set-password admin
./sdwand -web-addr 127.0.0.1:8080 -auth-mode password \
  -password-file ./passwd.json serve
```

Without `-web-addr` the daemon is headless.

## Import the spoke config

Open the web UI, download the spoke's `.conf`, and import it once into that
console under Network, VPN, WireGuard client. No console API can create or
change a client tunnel, so this step cannot be automated.

The next sync should push the static routes and firewall policies. Confirm the
spoke shows the other site's LAN routes and that a ping across the tunnel
works. Remove the test site afterwards and confirm the managed routes and
policies are gone.

## If something fails

- TLS error: pin the console certificate, configure `-console-ca-file`, or use
  `-insecure-console-tls` only on a trusted path.
- Route exists but traffic does not: run `./sdwand sync-firewall <site-id>` and
  check the tunnel-to-LAN allow policy.
- Endpoint drift: re-import the spoke config after changing the endpoint, or
  advertise a stable DDNS name.
- Subnet conflict: fix the overlapping LAN before retrying; the daemon pauses
  managed routes and policies while the conflict exists.

More detail is in [Install and operate](../how-to/install.md).
