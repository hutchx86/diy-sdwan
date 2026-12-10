package webui

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/hutchx86/diy-sdwan/internal/firewallsync"
	"github.com/hutchx86/diy-sdwan/internal/hubwg"
	"github.com/hutchx86/diy-sdwan/internal/routesync"
	"github.com/hutchx86/diy-sdwan/internal/site"
)

// ControlCapabilities lists the actions this server can execute. The
// reporter advertises these; the orchestrator hides and rejects the rest.
// FRITZ!Box sites are not implemented in the orchestrator control channel;
// the sdwand web UI still manages them locally.
func (s *Server) ControlCapabilities() []string {
	caps := []string{
		"site.create",
		"site.update",
		"site.sync",
		"site.config",
		"site.delete",
		"routes.set_enabled",
		"endpoint.set",
	}
	if s.PinCert != nil {
		caps = append(caps, "cert.pin")
	}
	if s.HubWGApplier != nil && s.HubWGCache != nil {
		caps = append(caps, "hub.apply")
	}
	if s.Reporter != nil && s.Reporter.Status().Enabled {
		caps = append(caps, "orchestrator.retry")
	}
	return caps
}

// ExecuteControl runs one orchestrator action through the same inventory
// and sync code paths as the web UI. It never takes an HTTP request.
func (s *Server) ExecuteControl(ctx context.Context, action string, params map[string]any) (any, error) {
	switch action {
	case "site.create":
		return s.controlCreateSite(ctx, params)
	case "site.update":
		return s.controlUpdateSite(ctx, params)
	case "site.sync":
		return s.controlSyncSite(ctx, params)
	case "site.config":
		return s.controlSiteConfig(params)
	case "site.delete":
		return s.controlDeleteSite(ctx, params)
	case "routes.set_enabled":
		return s.controlSetRoutes(ctx, params)
	case "endpoint.set":
		return s.controlSetEndpoint(params)
	case "cert.pin":
		return s.controlPinCert(ctx, params)
	case "hub.apply":
		return s.controlApplyHub(ctx)
	case "orchestrator.retry":
		return s.controlRetryReport()
	default:
		return nil, fmt.Errorf("control: unsupported action %q", action)
	}
}

func (s *Server) controlRetryReport() (any, error) {
	if s.Reporter == nil || !s.Reporter.Status().Enabled {
		return nil, fmt.Errorf("control: the reporter is not enabled")
	}
	s.Reporter.ReportNow()
	return map[string]any{"retry": true}, nil
}

func (s *Server) controlCreateSite(ctx context.Context, params map[string]any) (any, error) {
	id, err := stringParam(params, "id")
	if err != nil {
		return nil, err
	}
	name, err := stringParam(params, "name")
	if err != nil {
		return nil, err
	}
	if v, ok, err := optionalStringParam(params, "kind"); err != nil {
		return nil, err
	} else if ok && v != "" && site.Kind(v) != site.KindUniFi {
		return nil, fmt.Errorf("control: FRITZ!Box sites are not yet implemented in the orchestrator")
	}
	subnets, _, err := optionalStringSliceParam(params, "lan_subnets")
	if err != nil {
		return nil, err
	}

	inv, err := site.Update(s.InvPath, func(inv *site.Inventory) error {
		consoleAddr, err := stringParam(params, "console_addr")
		if err != nil {
			return err
		}
		apiKey, err := stringParam(params, "api_key")
		if err != nil {
			return err
		}
		roleRaw, err := stringParam(params, "role")
		if err != nil {
			return err
		}
		if _, err := inv.AddSite(id, name, consoleAddr, apiKey, subnets, site.Role(roleRaw)); err != nil {
			return err
		}
		target := inv.Find(id)
		if target == nil {
			return fmt.Errorf("control: site %q was not created", id)
		}
		if v, ok, err := optionalStringParam(params, "unifi_site_id"); err != nil {
			return err
		} else if ok && v != "" {
			target.UniFiSiteID = v
		}
		if v, ok, err := optionalStringParam(params, "endpoint"); err != nil {
			return err
		} else if ok {
			if target.Role != site.RoleHub {
				return fmt.Errorf("control: an advertised endpoint belongs on the hub, not a spoke")
			}
			if err := site.ValidateAdvertisedEndpoint(v); err != nil {
				return err
			}
			target.WireGuard.AdvertisedEndpoint = v
		}
		if v, ok, err := optionalIntParam(params, "listen_port"); err != nil {
			return err
		} else if ok {
			if target.Role != site.RoleHub {
				return fmt.Errorf("control: a listen port belongs on the hub, not a spoke")
			}
			if v < 1 || v > 65535 {
				return fmt.Errorf("control: listen_port must be between 1 and 65535")
			}
			target.WireGuard.ListenPort = v
		}
		if v, ok, err := optionalStringParam(params, "console_cert_url"); err != nil {
			return err
		} else if ok {
			if err := inv.SetConsoleCertURL(id, v); err != nil {
				return err
			}
		}
		exp, setExp, err := exposureFromParams(params)
		if err != nil {
			return err
		}
		if setExp {
			if err := inv.SetExposure(id, exp); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	result := map[string]any{"site_id": id}
	if target := inv.Find(id); target != nil {
		config, cfgErr := generateSiteConfig(inv, *target)
		if cfgErr != nil {
			result["warning"] = cfgErr.Error()
		} else {
			result["config"] = config
		}
	}
	s.syncAllSpokes(ctx, inv)
	s.reapplyHubWG(ctx, inv)
	return result, nil
}

func (s *Server) controlUpdateSite(ctx context.Context, params map[string]any) (any, error) {
	id, err := stringParam(params, "site_id")
	if err != nil {
		return nil, err
	}
	inv, err := site.Update(s.InvPath, func(inv *site.Inventory) error {
		target := inv.Find(id)
		if target == nil {
			return errSiteNotFound
		}
		if v, ok, err := optionalStringParam(params, "name"); err != nil {
			return err
		} else if ok && v != "" {
			target.Name = v
		}
		if v, ok, err := optionalStringParam(params, "console_addr"); err != nil {
			return err
		} else if ok && v != "" && v != target.ConsoleAddr {
			// The stored key must not follow the console to a new host,
			// which would receive it on the next sync. The old pin belongs
			// to the old host.
			if key, _, err := optionalStringParam(params, "api_key"); err != nil {
				return err
			} else if key == "" {
				return fmt.Errorf("control: changing console_addr requires api_key in the same update")
			}
			target.ConsoleAddr = v
			target.ConsoleCertFingerprint = ""
		}
		if v, ok, err := optionalStringParam(params, "api_key"); err != nil {
			return err
		} else if ok && v != "" {
			target.APIKey = v
		}
		if v, ok, err := optionalStringParam(params, "role"); err != nil {
			return err
		} else if ok && v != "" && site.Role(v) != target.Role {
			return fmt.Errorf("control: changing a site role is not supported here")
		}
		if v, ok, err := optionalStringParam(params, "kind"); err != nil {
			return err
		} else if ok && v != "" && site.Kind(v) != siteKind(*target) {
			return fmt.Errorf("control: changing a site kind is not supported here")
		}
		subnets, ok, err := optionalStringSliceParam(params, "lan_subnets")
		if err != nil {
			return err
		}
		if ok && len(subnets) > 0 {
			if err := inv.SetLANSubnets(id, subnets); err != nil {
				return err
			}
		}
		if v, ok, err := optionalStringParam(params, "console_cert_url"); err != nil {
			return err
		} else if ok {
			if err := inv.SetConsoleCertURL(id, v); err != nil {
				return err
			}
		}
		exp, setExp, err := exposureFromParams(params)
		if err != nil {
			return err
		}
		if setExp {
			if err := inv.SetExposure(id, exp); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.syncAllSpokes(ctx, inv)
	s.reapplyHubWG(ctx, inv)
	return map[string]any{"site_id": id, "updated": true}, nil
}

func (s *Server) controlSyncSite(ctx context.Context, params map[string]any) (any, error) {
	id, err := stringParam(params, "site_id")
	if err != nil {
		return nil, err
	}
	inv, err := site.Load(s.InvPath)
	if err != nil {
		return nil, err
	}
	target := inv.Find(id)
	if target == nil {
		return nil, fmt.Errorf("control: site %q not found", id)
	}
	syncErr := s.syncSite(ctx, inv, *target)
	s.Status.Record(id, syncErr)
	if syncErr != nil {
		return nil, syncErr
	}
	return map[string]any{"site_id": id, "synced": true}, nil
}

func (s *Server) controlSiteConfig(params map[string]any) (any, error) {
	id, err := stringParam(params, "site_id")
	if err != nil {
		return nil, err
	}
	inv, err := site.Load(s.InvPath)
	if err != nil {
		return nil, err
	}
	target := inv.Find(id)
	if target == nil {
		return nil, fmt.Errorf("control: site %q not found", id)
	}
	config, err := generateSiteConfig(inv, *target)
	if err != nil {
		return nil, err
	}
	return map[string]any{"site_id": id, "config": config}, nil
}

func (s *Server) controlDeleteSite(ctx context.Context, params map[string]any) (any, error) {
	id, err := stringParam(params, "site_id")
	if err != nil {
		return nil, err
	}
	inv, err := site.Load(s.InvPath)
	if err != nil {
		return nil, err
	}
	target := inv.Find(id)
	if target == nil {
		return nil, fmt.Errorf("control: site %q not found", id)
	}
	if target.Role == site.RoleHub {
		return nil, fmt.Errorf("control: the hub cannot be deleted")
	}

	var removed site.Site
	inv, err = site.Update(s.InvPath, func(inv *site.Inventory) error {
		t := inv.Find(id)
		if t == nil {
			return errSiteNotFound
		}
		removed = *t
		return inv.DeleteSite(id)
	})
	if err != nil {
		return nil, err
	}

	if removed.IsUniFi() {
		if err := routesync.Cleanup(ctx, s.ClientFactory, removed); err != nil {
			log.Printf("webui: cleaning up routes for deleted site %q: %v", id, err)
		}
		if err := firewallsync.Cleanup(ctx, s.FirewallClientFactory, removed); err != nil {
			log.Printf("webui: cleaning up firewall policies for deleted site %q: %v", id, err)
		}
	}

	s.syncAllSpokes(ctx, inv)
	s.reapplyHubWG(ctx, inv)
	return map[string]any{"site_id": id, "deleted": true}, nil
}

func (s *Server) controlSetRoutes(ctx context.Context, params map[string]any) (any, error) {
	id, err := stringParam(params, "site_id")
	if err != nil {
		return nil, err
	}
	peer, err := stringParam(params, "peer_id")
	if err != nil {
		return nil, err
	}
	enabled, err := boolParam(params, "enabled")
	if err != nil {
		return nil, err
	}

	inv, err := site.Update(s.InvPath, func(inv *site.Inventory) error {
		target := inv.Find(id)
		if target == nil {
			return errSiteNotFound
		}
		peers := make([]string, 0, len(target.DisabledPeers)+1)
		for _, p := range target.DisabledPeers {
			if p != peer {
				peers = append(peers, p)
			}
		}
		if !enabled {
			peers = append(peers, peer)
		}
		return inv.SetDisabledPeers(id, peers)
	})
	if err != nil {
		return nil, err
	}
	target := inv.Find(id)
	if target == nil {
		return nil, fmt.Errorf("control: site %q not found", id)
	}
	syncErr := s.syncSite(ctx, inv, *target)
	s.Status.Record(id, syncErr)
	if syncErr != nil {
		return nil, syncErr
	}
	return map[string]any{"site_id": id, "peer_id": peer, "enabled": enabled, "synced": true}, nil
}

func (s *Server) controlSetEndpoint(params map[string]any) (any, error) {
	id, err := stringParam(params, "site_id")
	if err != nil {
		return nil, err
	}
	endpoint, ok, err := optionalStringParam(params, "endpoint")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("control: endpoint is required")
	}
	_, err = site.Update(s.InvPath, func(inv *site.Inventory) error {
		target := inv.Find(id)
		if target == nil {
			return errSiteNotFound
		}
		if target.Role != site.RoleHub {
			return fmt.Errorf("control: an advertised endpoint belongs on the hub, not a spoke")
		}
		if err := site.ValidateAdvertisedEndpoint(endpoint); err != nil {
			return err
		}
		target.WireGuard.AdvertisedEndpoint = endpoint
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"site_id": id, "endpoint": endpoint}, nil
}

func (s *Server) controlPinCert(ctx context.Context, params map[string]any) (any, error) {
	if s.PinCert == nil {
		return nil, fmt.Errorf("control: certificate pinning is not available")
	}
	id, err := stringParam(params, "site_id")
	if err != nil {
		return nil, err
	}
	inv, err := site.Load(s.InvPath)
	if err != nil {
		return nil, err
	}
	target := inv.Find(id)
	if target == nil {
		return nil, fmt.Errorf("control: site %q not found", id)
	}
	fp, err := s.PinCert(ctx, target.ConsoleAddr)
	if err != nil {
		return nil, err
	}
	_, err = site.Update(s.InvPath, func(inv *site.Inventory) error {
		t := inv.Find(id)
		if t == nil {
			return errSiteNotFound
		}
		t.ConsoleCertFingerprint = fp
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"site_id": id, "pinned": true, "fingerprint": fp}, nil
}

func (s *Server) controlApplyHub(ctx context.Context) (any, error) {
	if s.HubWGApplier == nil || s.HubWGCache == nil {
		return nil, fmt.Errorf("control: hub WireGuard management is not enabled")
	}
	inv, err := site.Load(s.InvPath)
	if err != nil {
		return nil, err
	}
	hub := inv.Hub()
	if hub == nil {
		return nil, fmt.Errorf("control: no hub in the inventory")
	}
	dropIn := s.HubWGForwardingDropIn
	if dropIn == "" {
		dropIn = hubwg.DefaultForwardingDropIn
	}
	applied, err := s.HubWGCache.GenerateAndApply(ctx, *s.HubWGApplier, s.HubWGForwardRun, dropIn, inv, *hub)
	if err != nil {
		return nil, err
	}
	return map[string]any{"applied": applied}, nil
}

// exposureFromParams builds the symmetric exposure policy the orchestrator
// form exposes. "unchanged" (or an absent field) leaves the site as it is.
func exposureFromParams(params map[string]any) (*site.Exposure, bool, error) {
	if raw, ok, err := optionalStringParam(params, "exposure_json"); err != nil {
		return nil, false, err
	} else if ok && raw != "" {
		var e site.Exposure
		if err := json.Unmarshal([]byte(raw), &e); err != nil {
			return nil, false, fmt.Errorf("control: exposure_json: %w", err)
		}
		return &e, true, nil
	}
	raw, ok, err := optionalStringParam(params, "exposure")
	if err != nil {
		return nil, false, err
	}
	if !ok || raw == "" || raw == "unchanged" {
		return nil, false, nil
	}
	switch raw {
	case "open":
		return &site.Exposure{EgressAll: true, IngressAll: true}, true, nil
	case "restricted":
		peers, _, err := optionalStringSliceParam(params, "exposure_peers")
		if err != nil {
			return nil, false, err
		}
		if len(peers) == 0 {
			return nil, false, fmt.Errorf("control: exposure_peers is required for restricted exposure")
		}
		egressLimited, _, err := optionalBoolParam(params, "exposure_egress_limited")
		if err != nil {
			return nil, false, err
		}
		ingressLimited, _, err := optionalBoolParam(params, "exposure_ingress_limited")
		if err != nil {
			return nil, false, err
		}
		egressSubnets, _, err := optionalStringSliceParam(params, "exposure_egress_subnets")
		if err != nil {
			return nil, false, err
		}
		ingressSubnets, _, err := optionalStringSliceParam(params, "exposure_ingress_subnets")
		if err != nil {
			return nil, false, err
		}
		e := &site.Exposure{}
		for _, peer := range peers {
			egress := site.PeerExposure{SiteID: peer, AllSubnets: !egressLimited}
			if egressLimited {
				egress.Subnets = egressSubnets
			}
			ingress := site.PeerExposure{SiteID: peer, AllSubnets: !ingressLimited}
			if ingressLimited {
				ingress.Subnets = ingressSubnets
			}
			e.Egress = append(e.Egress, egress)
			e.Ingress = append(e.Ingress, ingress)
		}
		return e, true, nil
	default:
		return nil, false, fmt.Errorf("control: unknown exposure %q", raw)
	}
}

func stringParam(params map[string]any, name string) (string, error) {
	v, ok := params[name]
	if !ok {
		return "", fmt.Errorf("control: %s is required", name)
	}
	s, ok := v.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return "", fmt.Errorf("control: %s must be a non-empty string", name)
	}
	return s, nil
}

func boolParam(params map[string]any, name string) (bool, error) {
	v, ok := params[name]
	if !ok {
		return false, fmt.Errorf("control: %s is required", name)
	}
	switch b := v.(type) {
	case bool:
		return b, nil
	case string:
		switch strings.ToLower(strings.TrimSpace(b)) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
	}
	return false, fmt.Errorf("control: %s must be true or false", name)
}

func optionalBoolParam(params map[string]any, name string) (bool, bool, error) {
	v, ok := params[name]
	if !ok {
		return false, false, nil
	}
	switch b := v.(type) {
	case bool:
		return b, true, nil
	case string:
		switch strings.ToLower(strings.TrimSpace(b)) {
		case "true", "1", "on", "yes":
			return true, true, nil
		case "false", "0", "off", "no":
			return false, true, nil
		}
	}
	return false, true, fmt.Errorf("control: %s must be true or false", name)
}

func optionalStringParam(params map[string]any, name string) (string, bool, error) {
	v, ok := params[name]
	if !ok {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", true, fmt.Errorf("control: %s must be a string", name)
	}
	return strings.TrimSpace(s), true, nil
}

func optionalStringSliceParam(params map[string]any, name string) ([]string, bool, error) {
	v, ok := params[name]
	if !ok {
		return nil, false, nil
	}
	raw, ok := v.([]any)
	if !ok {
		return nil, true, fmt.Errorf("control: %s must be a list of strings", name)
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		s, ok := item.(string)
		if !ok {
			return nil, true, fmt.Errorf("control: %s must be a list of strings", name)
		}
		out = append(out, s)
	}
	return out, true, nil
}

func optionalIntParam(params map[string]any, name string) (int, bool, error) {
	v, ok := params[name]
	if !ok {
		return 0, false, nil
	}
	switch n := v.(type) {
	case float64:
		if n != float64(int(n)) {
			return 0, true, fmt.Errorf("control: %s must be an integer", name)
		}
		return int(n), true, nil
	case int:
		return n, true, nil
	}
	return 0, true, fmt.Errorf("control: %s must be an integer", name)
}
