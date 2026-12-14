# Configuration and CLI

## Positional commands

`sdwand -h` prints flag defaults. The full command list is shown when `sdwand`
runs without a subcommand.

| Command | Arguments |
| --- | --- |
| `add-site` | `id name console-address api-key lan-cidr role` |
| `add-fritzbox` | `id name lan-address lan-cidr` |
| `set-endpoint` | `site-id host:port` |
| `hub-apply` | none |
| `serve` | none; run the daemon |
| `sync-routes` | `site-id`, or `-all` |
| `sync-firewall` | `site-id`, or `-all` |
| `pin-site` | `site-id` |
| `set-cert-url` | `site-id https://...` |
| `show-config` | `site-id` |
| `keygen` | none |
| `set-password` | `username`; the password is read from stdin |
| `backup`, `export`, `import`, `restore` | inventory bundle operations |

`backup` and `restore` are CLI-only. The web UI exposes export and import.
`restore` always writes a pre-restore safety copy; replacing a non-empty
inventory needs `-force`. A redacted export can only be merged,
and the merge is refused if it would change a console's address.

## Defaults

| Setting | Default |
| --- | --- |
| Inventory | `sites.json` in the working directory |
| Sync interval | 5 minutes |
| WireGuard interface | `wg0` |
| WireGuard directory | `/etc/wireguard` |
| Overlay | `10.100.0.0/24`, one `/32` per site |
| Reporter interval | 30 seconds |
| Control poll | 5 seconds between `wait=25s` long polls |

Primary flags include `-inventory`, `-sync-interval`, `-web-addr`,
`-auth-mode`, `-password-file`, `-oidc-issuer`, `-oidc-client-id`,
`-oidc-client-secret`, `-oidc-redirect-url`, `-oidc-allowed-subjects`,
`-oidc-allowed-emails`, `-trusted-proxy-addr`, `-console-ca-file`,
`-check-hub-endpoint`, `-wanip-echo-url`, `-wg-live-stats`, `-manage-hub-wg`
and `-enforce-hub-forwarding`.

## Environment

OIDC is the default auth mode and requires `-oidc-issuer`, `-oidc-client-id`,
`-oidc-redirect-url` and a client secret. The client secret can come from
`OIDC_CLIENT_SECRET` and the session key from `SESSION_KEY`; the other settings
are flags only. Password mode needs `set-password` first. Reporter and control
environment variables, including the one-time adoption-token form, are listed
in [Orchestrator reporting and control](../how-to/orchestrator.md).

## State files

All files must be mode 0600. They live next to the inventory, which defaults to
the working directory, except `passwd.json`: its path is `-password-file` and
defaults to `passwd.json` in the process working directory, not next to the
inventory.

| File | Contents |
| --- | --- |
| `sites.json` | inventory, including console API keys and WireGuard private keys |
| `reporter.json` | orchestrator endpoint, key, CA, interval and HTTP policy |
| `control.json` | orchestrator control key |
| `passwd.json` | local password hash |
| `sites-backup-*.json` | backup and restore safety copies |

`/healthz` and `/metrics` are behind the auth middleware and answer an
unauthenticated request with 401. Endpoint drift checking compares only
literal IP endpoints; a hostname endpoint is skipped because its resolution can
change.
