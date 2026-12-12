# AGENTS.md

Guidance for coding agents working in this repository. Read `README.md` first
for what the project is; this file covers how to change it.

## Build and verify

    go build ./...
    go test ./...
    gofmt -l .
    go vet ./...

CI additionally runs `go test -race ./...`. Run the real commands before
claiming a change works, and report the exact command and result.

## Layout

- `cmd/sdwand/`: CLI and daemon entry point, one file per command group.
- `internal/`: shared env handling (`core`), inventory (`site`), sync
  (`routesync`, `firewallsync`), hub WireGuard (`hubwg`, `wgconf`), console
  client (`protocol/unifi`), orchestrator reporting and control
  (`orchestrator`), host metrics (`host`), web UI (`webui`), auth (`oidcauth`,
  `passwordauth`, `websession`), and metrics.
- `deploy/`: systemd unit and distroless Docker image.
- `local-dev-sites.json`: local demo inventory, gitignored, never published.

Runtime state (inventory, API keys, WireGuard private keys) lives outside the
repository, by default in `/etc/sdwand` on a deployed host.

## Code

- Smallest correct change. Match the surrounding style; leave unrelated lines
  alone.
- Comments explain why, not what. No commented-out code, banner art, or author
  tags.
- Handle errors at boundaries and fail loudly. Never swallow an error or add a
  silent fallback. Validate console responses and user input.
- Prefer the standard library and the existing dependencies. Justify anything
  new.
- Add a regression test for every fix.

## Auth invariants

- Only `/auth/login` and `/auth/callback` may sit outside the auth middleware.
  `/healthz`, `/metrics`, logout and every UI or API route require a valid
  session.
- State-changing requests must pass `websession.ValidateCSRF`. Add the
  `csrf_token` field to every new form; multipart forms put it in the action
  query as well.
- Never log tokens, authorization codes, cookies or submitted credentials.
- There is no no-auth serve mode. Do not add one.

## Console-visible identifiers are frozen

`routesync` and `firewallsync` tag the routes and firewall policies they create
with `managedNamePrefix`, currently `"orchestrator: "`. Those entries already
exist on live consoles. Do not change the value for a rename or cosmetic
reason, or reconciliation stops recognising them and duplicates every entry.
The same applies to the inventory JSON field names and the CLI subcommands.

## Writing

- No em dashes (U+2014) and no en dash ranges. Use a comma, colon, full stop,
  parentheses, or "to".
- Plain, specific prose. No filler, no "not just X, but Y" constructions, no
  closing summary.
- Keep the README section order described in the project's documentation
  standard.
- Commit messages: imperative subject under 72 characters; body explains why.
  No emoji.

## Boundaries

- Never commit vendor firmware, proprietary binaries, console captures, or
  secrets. Never commit an inventory file.
- Do not push, force-push, or rewrite published history unless the maintainer
  asks.
- The README states the project's maturity and limitations. Do not overstate
  either.

## AI assistance

AI-assisted changes are allowed. The author is responsible for reviewing and
testing them. Disclose material AI assistance in the PR description; do not add
generated-by trailers unless the maintainer asks.
