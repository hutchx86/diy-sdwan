package unifi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// sitesHandler serves GET /v1/sites with one site whose internalReference
// is "default" (what resolveSiteID must match against) but whose display
// Name is "Default" (capitalized, a different string, confirmed on a
// real console 2026-09-09; matching on Name instead of InternalReference
// was the first, wrong attempt at this fix) and real internal ID
// "real-site-uuid".
func sitesHandler(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(onePage(SiteRef{ID: "real-site-uuid", InternalReference: "default", Name: "Default"}))
}

func TestListNetworks_ResolvesSiteNameToRealID(t *testing.T) {
	var gotPath string
	client, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/proxy/network/integration/v1/sites":
			sitesHandler(w, r)
		case strings.HasPrefix(r.URL.Path, "/proxy/network/integration/v1/sites/"):
			gotPath = r.URL.Path
			json.NewEncoder(w).Encode(onePage(NetworkOverview{ID: "net-1"}))
		default:
			http.NotFound(w, r)
		}
	})

	got, err := client.ListNetworks(context.Background(), "default")
	if err != nil {
		t.Fatalf("ListNetworks: %v", err)
	}
	if len(got) != 1 || got[0].ID != "net-1" {
		t.Fatalf("ListNetworks = %+v", got)
	}
	if gotPath != "/proxy/network/integration/v1/sites/real-site-uuid/networks" {
		t.Errorf("path = %q, want the resolved real site UUID, not the literal name", gotPath)
	}
}

func TestResolveSiteID_ErrorsWhenNameNotFound(t *testing.T) {
	client, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/proxy/network/integration/v1/sites" {
			sitesHandler(w, r)
			return
		}
		http.NotFound(w, r)
	})

	if _, err := client.ListNetworks(context.Background(), "no-such-site"); err == nil {
		t.Fatal("expected an error when the site name doesn't match anything from GET /v1/sites")
	}
}

func TestResolveSiteID_PropagatesSitesCallFailure(t *testing.T) {
	client, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})

	if _, err := client.ListNetworks(context.Background(), "default"); err == nil {
		t.Fatal("expected an error when GET /v1/sites itself fails")
	}
}

func TestResolveSiteID_CachesAcrossCalls(t *testing.T) {
	sitesCalls := 0
	client, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/proxy/network/integration/v1/sites":
			sitesCalls++
			sitesHandler(w, r)
		case strings.Contains(r.URL.Path, "/networks"):
			json.NewEncoder(w).Encode(onePage[NetworkOverview]())
		case strings.Contains(r.URL.Path, "/firewall/zones"):
			json.NewEncoder(w).Encode(onePage[FirewallZone]())
		default:
			http.NotFound(w, r)
		}
	})

	ctx := context.Background()
	if _, err := client.ListNetworks(ctx, "default"); err != nil {
		t.Fatalf("ListNetworks: %v", err)
	}
	if _, err := client.ListFirewallZones(ctx, "default"); err != nil {
		t.Fatalf("ListFirewallZones: %v", err)
	}
	if sitesCalls != 1 {
		t.Errorf("GET /v1/sites called %d times, want 1 (cached after the first resolution)", sitesCalls)
	}
}

func TestFirewallPolicyCRUD_UsesResolvedSiteID(t *testing.T) {
	store := map[string]FirewallPolicy{}
	client, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		const prefix = "/proxy/network/integration/v1/sites/real-site-uuid/firewall/policies"
		switch {
		case r.URL.Path == "/proxy/network/integration/v1/sites":
			sitesHandler(w, r)
		case !strings.HasPrefix(r.URL.Path, prefix):
			http.NotFound(w, r) // would hit this if the unresolved "default" leaked into the path
		case r.Method == http.MethodPost:
			var p FirewallPolicy
			json.NewDecoder(r.Body).Decode(&p)
			p.ID = "policy-1"
			store[p.ID] = p
			json.NewEncoder(w).Encode(p)
		case r.Method == http.MethodGet:
			var data []FirewallPolicy
			for _, v := range store {
				data = append(data, v)
			}
			json.NewEncoder(w).Encode(onePage(data...))
		case r.Method == http.MethodDelete:
			id := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, prefix), "/")
			delete(store, id)
			w.WriteHeader(http.StatusOK)
		}
	})

	ctx := context.Background()
	created, err := client.CreateFirewallPolicy(ctx, "default", AllowScopedZonePolicy("sdwand: lan-to-tunnel:z1", "z-lan", []string{"10.0.1.0/24"}, "z-external", []string{"10.100.0.0/24"}))
	if err != nil {
		t.Fatalf("CreateFirewallPolicy: %v", err)
	}
	if created.ID == "" {
		t.Fatal("CreateFirewallPolicy did not return an assigned ID")
	}

	list, err := client.ListFirewallPolicies(ctx, "default")
	if err != nil {
		t.Fatalf("ListFirewallPolicies: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("ListFirewallPolicies = %+v, want the one policy just created", list)
	}

	if err := client.DeleteFirewallPolicy(ctx, "default", created.ID); err != nil {
		t.Fatalf("DeleteFirewallPolicy: %v", err)
	}
	list, err = client.ListFirewallPolicies(ctx, "default")
	if err != nil {
		t.Fatalf("ListFirewallPolicies after delete: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("expected no policies after delete, got %+v", list)
	}
}

// onePage is a complete single-page list response.
func onePage[T any](items ...T) page[T] {
	n := len(items)
	return page[T]{TotalCount: &n, Data: items}
}
