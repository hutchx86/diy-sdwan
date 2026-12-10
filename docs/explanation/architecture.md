# Architecture and traffic enforcement

## Hub and spoke

One Linux host runs `sdwand` and acts as the WireGuard hub. Each UniFi console
is a spoke that dials in. The daemon owns a flat-file inventory and, on every
sync, computes:

- the client config for each spoke. It is generated once and imported by hand
  because no console API can create or change a client tunnel;
- static routes to every other site's LAN, pushed over the legacy `routing`
  REST resource;
- the tunnel-to-LAN allow policy for each zone pair, pushed over the v1
  `firewall/*` API. UniFi's stock zone matrix already allows the other
  direction.

The hub's `wg0` is generated and applied locally. An endpoint watchdog reports
drift when the hub's public IP changes.

## Route and policy reconciliation

Every managed object has a stable `orchestrator: ` name. Reconcile lists all
routes or policies, deletes duplicates under the same managed name, updates the
ones whose desired state changed, creates missing ones and removes stale ones.
The per-console sync lock prevents two reconcilers from both seeing an entry
missing and creating it twice. An incomplete API listing is an error rather
than a partial result, because reconciliation treats missing entries as
deletions.

Subnet conflicts pause the site's managed routes and policies instead of
pushing ambiguous ranges. The conflict is surfaced on the dashboard and in the
site status.

## Why hub forwarding exists

Imported spoke configs use `AllowedIPs` covering the overlay and all RFC 1918
ranges. Once the tunnel is up, every spoke can reach every private destination
unless the hub drops it, so withholding a static route is not an enforcement
boundary. `-enforce-hub-forwarding` adds the missing drop rules at the hub.

The `SDWAN_FWD` dispatcher is hooked first in `FORWARD` and points at one of
two shadow chains. Updates build the idle chain and then switch the dispatcher,
so a failed apply leaves the previous rules live. The hook is inserted before
the old one is removed. The reconciler also detects external removal or
displacement of the hook and chain contents and reapplies them.

Rules are one-way. The reply-direction conntrack exemption lets a peer answer
connections it accepted without allowing the blocked direction to initiate.
LAN-to-LAN traffic is filtered by source and destination site address, not by
the client's own route table.
