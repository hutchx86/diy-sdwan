# Architecture

diy-sdwan uses the Go suite role map. It is a hub daemon, so the domain packages
are the inventory and the two sync loops; transport, orchestration and runtime
access stay separate.

## Roles

| Path | Responsibility |
|---|---|
| `cmd/sdwand/` | CLI, flags and process composition |
| `internal/core/` | Project environment prefix and shared settings |
| `internal/protocol/unifi/` | Console Integration API and legacy REST client |
| `internal/orchestrator/` | Reporting and the command control loop |
| `internal/host/` | Host metric collection |
| `internal/site/` | Inventory, bundles, locks and confirmation state |
| `internal/routesync/` | Static route reconciliation |
| `internal/firewallsync/` | Zone firewall policy reconciliation |
| `internal/hubwg/`, `internal/wgconf/` | Hub WireGuard generation and application |
| `internal/hubfw/` | Optional hub forwarding enforcement |
| `internal/webui/` | Dashboard, settings, topology and site pages |
| `internal/websession/`, `internal/oidcauth/`, `internal/passwordauth/`, `internal/trustedproxy/` | Sessions, authentication and proxy trust |
| `internal/metrics/`, `internal/status/`, `internal/endpointwatch/`, `internal/wgstats/` | Metrics and runtime status |

`deploy/` holds the systemd unit, distroless image and example config. Tests sit
beside the packages they cover.

## Import direction

`internal/core/` imports no product package. `internal/protocol/unifi/` may use
`core/`. Domain packages may use `core/`, `protocol/` and `host/`.
`internal/orchestrator/` and `internal/webui/` sit above the domain packages.
`cmd/sdwand/` is the composition root.

## Frozen interfaces

The console-visible `managedNamePrefix` and inventory JSON field names are
frozen. A cosmetic rename would stop reconciliation recognising existing routes
and policies and would duplicate them.

The reporting and control environment prefix is `DIYSDWAN_ORCHESTRATOR_*`; the
old `DIY_ORCHESTRATOR_*` names still work with a one-time warning.
