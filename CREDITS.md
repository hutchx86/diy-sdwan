# Credits

Direct Go module dependencies (from `go.mod`):

| Module | License | Used for |
| --- | --- | --- |
| [github.com/coreos/go-oidc/v3](https://github.com/coreos/go-oidc) | Apache-2.0 | OIDC relying-party (Authentik login) |
| [github.com/prometheus/client_golang](https://github.com/prometheus/client_golang) | Apache-2.0 | `/metrics` endpoint |
| [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) | BSD-3-Clause | bcrypt (password auth), Curve25519 (WireGuard keys) |
| [golang.org/x/oauth2](https://pkg.go.dev/golang.org/x/oauth2) | BSD-3-Clause | OAuth2 token flow |

Indirect dependencies are the transitive closure of the above and are listed in
`go.sum`.

Reference material consulted while reverse-engineering UniFi's APIs (no code from
these projects is vendored or copied into this repository):

- [terraform-provider-unifi](https://github.com/filipowm/terraform-provider-unifi)
 and its [go-unifi](https://github.com/filipowm/go-unifi) SDK, field
 names/shape of the legacy `routing` resource.
- Ubiquiti's public UniFi Network Integration API documentation, schema for
 `firewall/zones` and `firewall/policies`.
