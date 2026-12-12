package unifi

import (
	"context"
	"fmt"
)

// integrationBase is the local-console form of the Integration API base
// path. The cloud-connector form is not supported; this project never
// touches the cloud or account layer.
const integrationBase = "/proxy/network/integration/v1"

// page is the envelope every Integration API list endpoint returns.
type page[T any] struct {
	TotalCount *int `json:"totalCount"`
	Data       []T  `json:"data"`
}

const (
	// pageLimit is the largest page the API allows. Its default is 25.
	pageLimit = 200
	// maxListItems stops a console that reports an absurd totalCount from
	// keeping the loop and its memory growing.
	maxListItems = 10000
)

// listAll reads every page of a list endpoint. It returns an error rather than
// a partial list: reconciliation treats anything missing from the list as not
// existing, and would create it again or leave it behind on cleanup.
func listAll[T any](ctx context.Context, c *Client, path string) ([]T, error) {
	var all []T
	for {
		var p page[T]
		url := fmt.Sprintf("%s?offset=%d&limit=%d", path, len(all), pageLimit)
		if err := c.do(ctx, "GET", url, nil, &p); err != nil {
			return nil, err
		}
		if p.TotalCount == nil {
			return nil, fmt.Errorf("unifi: GET %s: response has no totalCount", path)
		}
		if *p.TotalCount > maxListItems {
			return nil, fmt.Errorf("unifi: GET %s: %d items exceeds the limit of %d", path, *p.TotalCount, maxListItems)
		}
		all = append(all, p.Data...)
		if len(all) >= *p.TotalCount {
			return all, nil
		}
		if len(p.Data) == 0 {
			return nil, fmt.Errorf("unifi: GET %s: listing stopped at %d of %d items", path, len(all), *p.TotalCount)
		}
	}
}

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

func (c *Client) Sites(ctx context.Context) ([]SiteRef, error) {
	return listAll[SiteRef](ctx, c, integrationBase+"/sites")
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

func (c *Client) VPNServers(ctx context.Context, siteID string) ([]VPNServer, error) {
	path := fmt.Sprintf("%s/sites/%s/vpn/servers", integrationBase, siteID)
	return listAll[VPNServer](ctx, c, path)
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

func (c *Client) SiteToSiteTunnels(ctx context.Context, siteID string) ([]SiteToSiteTunnel, error) {
	path := fmt.Sprintf("%s/sites/%s/vpn/site-to-site-tunnels", integrationBase, siteID)
	return listAll[SiteToSiteTunnel](ctx, c, path)
}
