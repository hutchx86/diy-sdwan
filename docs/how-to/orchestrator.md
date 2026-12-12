# Orchestrator reporting and control

`sdwand` can report to a diy-orchestrator and accept its queued actions. Both
loops are outbound; the daemon never listens for orchestrator connections.

## Reporter

Configure the reporter on the Settings page, or set these environment values
(the environment wins and makes the form read-only):

| Variable | Meaning |
| --- | --- |
| `DIYSDWAN_ORCHESTRATOR_ENDPOINT` | full report URL, ending in `/api/v1/report` |
| `DIYSDWAN_ORCHESTRATOR_KEY` | report key with `report:write` |
| `DIYSDWAN_ORCHESTRATOR_INTERVAL` | report period in seconds, default 30 |
| `DIYSDWAN_ORCHESTRATOR_CA` | PEM CA bundle for a private orchestrator certificate |
| `DIYSDWAN_ORCHESTRATOR_ALLOW_HTTP` | plain-HTTP policy: `never`, `private` or `any` |

The Settings form stores the endpoint, interval, CA and key in `reporter.json`
next to the inventory, mode 0600. Saving restarts the reporter without a daemon
restart. The key is never shown again and is not included in a backup bundle.

The **Adopt with one-time token** form redeems a `diyoe_` token from the
orchestrator deployment page. It derives `/api/v1/enroll` from the report
endpoint, stores the returned report key in `reporter.json` and the returned
control key in `control.json`, then reconfigures both loops. The token is
single-use and expires after 30 minutes. The manual reporter and control forms
remain available. Environment-managed reporters or control keys refuse
adoption.

HTTPS is required by default. Plain HTTP needs an explicit policy: `never`
accepts none, `private` accepts `localhost` or a literal loopback, RFC 1918,
`fc00::/7` or `100.64.0.0/10` address, and `any` accepts any host. Hostnames
other than `localhost` need HTTPS or `any`. The policy is checked when saved and
before each request; the control loop uses the same policy.

## Control loop

The control loop is enabled by a separate key with `control:execute`. Set it in
the Settings page or with `DIYSDWAN_ORCHESTRATOR_CONTROL_KEY`. The Settings page
stores it in `control.json` next to the inventory, mode 0600. To create it by
hand, copy `deploy/control.example.json`, `chmod 600` it and fill in `key`.
Group- or world-readable files are refused.

The loop long-polls `GET /api/v1/commands?wait=25s` and sleeps its 5-second
interval between polls. It executes each command once, posts the result, and
tracks recent IDs so a redelivery is answered rather than re-executed. A
configuration error turns only the control loop off; sync, the UI and the
reporter keep running.

Supported actions:

| Action | Purpose |
| --- | --- |
| `site.create` | create a UniFi site |
| `site.update` | update name, address, API key or LAN subnets. A new address needs `api_key` in the same command and clears the certificate pin |
| `site.sync` | sync routes and firewall policies |
| `site.config` | return the generated WireGuard config |
| `site.delete` | delete a site and clean up its console state |
| `routes.set_enabled` | enable or disable routes to one peer |
| `endpoint.set` | set the hub's advertised endpoint |
| `cert.pin` | pin the console certificate |
| `hub.apply` | apply the hub WireGuard config, when `-manage-hub-wg` is set |
| `orchestrator.retry` | wake the reporter immediately |

FRITZ!Box sites are managed only in the sdwand UI and are not exposed over the
control channel.

## Transport and secrets

The control key never enters the inventory, a backup bundle or a log. A plain
HTTP endpoint carries both keys and commands in clear text, so use it only on a
path already encrypted and authenticated. The control key is refused if the
report endpoint is missing or unusable.
