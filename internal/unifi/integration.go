package unifi

import (
	"context"
	"fmt"
)

// integrationBase is the local-console form of the Integration API base
// path. The cloud-connector form is not supported; this project never
// touches the cloud or account layer.
const integrationBase = "/proxy/network/integration/v1"

// Info is the response from GET /v1/info.
type Info struct {
	ApplicationVersion string `json:"applicationVersion"`
}

func (c *Client) Info(ctx context.Context) (Info, error) {
	var info Info
	err := c.do(ctx, "GET", integrationBase+"/info", nil, &info)
	return info, err
}

// SiteRef is one entry from GET /v1/sites. InternalReference is the
// machine-matchable short identifier (e.g. "default"), the same one the
// legacy REST API's /rest/s/{siteId}/... paths accept directly, and what
// site.Site.UniFiSiteID actually stores. Name is a separate,
// human-facing display label (e.g. "Default", capitalized, renameable)
// : these two are NOT the same string, so
// resolveSiteID must match on InternalReference, not Name.
type SiteRef struct {
	ID                string `json:"id"`
	InternalReference string `json:"internalReference"`
	Name              string `json:"name"`
}

type sitesResponse struct {
	Data []SiteRef `json:"data"`
}

func (c *Client) Sites(ctx context.Context) ([]SiteRef, error) {
	var resp sitesResponse
	err := c.do(ctx, "GET", integrationBase+"/sites", nil, &resp)
	return resp.Data, err
}

// VPNServerMetadata discriminates who/what created a VPN object.
type VPNServerMetadata struct {
	Origin string `json:"origin"` // "USER_DEFINED" | ...
}

// VPNServer is one entry from GET /v1/sites/{siteId}/vpn/servers.
type VPNServer struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Type     string            `json:"type"` // "WIREGUARD" | "OPENVPN"
	Enabled  bool              `json:"enabled"`
	Metadata VPNServerMetadata `json:"metadata"`
}

type vpnServersResponse struct {
	Data []VPNServer `json:"data"`
}

func (c *Client) VPNServers(ctx context.Context, siteID string) ([]VPNServer, error) {
	var resp vpnServersResponse
	path := fmt.Sprintf("%s/sites/%s/vpn/servers", integrationBase, siteID)
	err := c.do(ctx, "GET", path, nil, &resp)
	return resp.Data, err
}

// SiteToSiteTunnelMetadata discriminates a manually-created tunnel from one
// Site Magic or Fabric SD-WAN derived on its own.
type SiteToSiteTunnelMetadata struct {
	Origin string `json:"origin"`           // "USER_DEFINED" | "DERIVED"
	Source string `json:"source,omitempty"` // "SDWAN" when Origin == "DERIVED"
}

// SiteToSiteTunnel is one entry from
// GET /v1/sites/{siteId}/vpn/site-to-site-tunnels.
type SiteToSiteTunnel struct {
	ID       string                   `json:"id"`
	Name     string                   `json:"name"`
	Type     string                   `json:"type"` // "IPSEC" | "OPENVPN" | "WIREGUARD"
	Metadata SiteToSiteTunnelMetadata `json:"metadata"`
}

type siteToSiteTunnelsResponse struct {
	Data []SiteToSiteTunnel `json:"data"`
}

func (c *Client) SiteToSiteTunnels(ctx context.Context, siteID string) ([]SiteToSiteTunnel, error) {
	var resp siteToSiteTunnelsResponse
	path := fmt.Sprintf("%s/sites/%s/vpn/site-to-site-tunnels", integrationBase, siteID)
	err := c.do(ctx, "GET", path, nil, &resp)
	return resp.Data, err
}
