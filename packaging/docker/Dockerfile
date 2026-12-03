# Builds the exact same sdwand binary the systemd unit
# (packaging/systemd/sdwand.service) runs directly on bare Debian, # this image is just a second way to run it, not a different build of it.
# Build from the repository root:
#   docker build -f packaging/docker/Dockerfile -t sdwand .

FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# CGO_ENABLED=0: the module has no cgo dependencies (see go.mod, only
# golang.org/x/crypto, pure Go), so a fully static binary is free and lets
# the final stage be distroless with no libc at all.
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/sdwand ./cmd/sdwand

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/sdwand /usr/local/bin/sdwand
# sites.json (API keys + WireGuard private keys in plaintext) lives here, # mount a volume over it, don't bake one into the image.
VOLUME ["/etc/sdwand"]
ENTRYPOINT ["/usr/local/bin/sdwand", "-inventory", "/etc/sdwand/sites.json"]
CMD ["-sync-interval", "5m", "serve"]
