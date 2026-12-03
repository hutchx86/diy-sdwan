package unifi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newTestServer starts a TLS test server (console web UIs are self-signed,
// which is exactly what a pinned/insecure Client is built to tolerate) and
// returns a Client pointed at it plus the underlying server for handler
// wiring.
func newTestServer(t *testing.T, handler http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	addr := strings.TrimPrefix(srv.URL, "https://")
	return New(addr, "test-api-key", TLSOptions{InsecureSkipVerify: true}), srv
}

func TestInfo_SendsAPIKeyHeaderAndDecodesResponse(t *testing.T) {
	var gotKey, gotPath string
	client, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-API-KEY")
		gotPath = r.URL.Path
		json.NewEncoder(w).Encode(Info{ApplicationVersion: "10.6.102"})
	})

	info, err := client.Info(context.Background())
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if gotKey != "test-api-key" {
		t.Errorf("X-API-KEY header = %q, want test-api-key", gotKey)
	}
	if gotPath != "/proxy/network/integration/v1/info" {
		t.Errorf("path = %q, want /proxy/network/integration/v1/info", gotPath)
	}
	if info.ApplicationVersion != "10.6.102" {
		t.Errorf("ApplicationVersion = %q, want 10.6.102", info.ApplicationVersion)
	}
}

func TestNew_SetsARequestTimeout(t *testing.T) {
	c := New("10.0.0.1", "key", TLSOptions{InsecureSkipVerify: true})
	if c.HTTP.Timeout <= 0 {
		t.Fatal("Client.HTTP.Timeout is unset, a hung/unreachable console would block callers indefinitely")
	}
}

func TestDo_NonSuccessStatusIsAnError(t *testing.T) {
	client, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"forbidden"}`, http.StatusForbidden)
	})

	if _, err := client.Info(context.Background()); err == nil {
		t.Fatal("expected an error on HTTP 403, got nil")
	}
}

func TestRoutingCRUD_RoundTrip(t *testing.T) {
	store := map[string]Routing{}

	client, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		const prefix = "/proxy/network/api/s/default/rest/routing"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		id := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, prefix), "/")

		switch r.Method {
		case http.MethodGet:
			var data []Routing
			for _, v := range store {
				data = append(data, v)
			}
			json.NewEncoder(w).Encode(legacyRestEnvelope[Routing]{Data: data})
		case http.MethodPost:
			var rt Routing
			json.NewDecoder(r.Body).Decode(&rt)
			rt.ID = "route-1"
			store[rt.ID] = rt
			json.NewEncoder(w).Encode(legacyRestEnvelope[Routing]{Data: []Routing{rt}})
		case http.MethodPut:
			var rt Routing
			json.NewDecoder(r.Body).Decode(&rt)
			rt.ID = id
			store[id] = rt
			json.NewEncoder(w).Encode(legacyRestEnvelope[Routing]{Data: []Routing{rt}})
		case http.MethodDelete:
			delete(store, id)
			w.WriteHeader(http.StatusOK)
		}
	})

	ctx := context.Background()

	created, err := client.CreateRoute(ctx, "default", NexthopRoute("sdwand: site-b", "10.0.2.0/24", "10.100.0.1"))
	if err != nil {
		t.Fatalf("CreateRoute: %v", err)
	}
	if created.ID == "" {
		t.Fatal("CreateRoute did not return an assigned ID")
	}

	list, err := client.ListRouting(ctx, "default")
	if err != nil {
		t.Fatalf("ListRouting: %v", err)
	}
	if len(list) != 1 || list[0].StaticRouteNetwork != "10.0.2.0/24" {
		t.Fatalf("ListRouting = %+v, want the one route just created", list)
	}

	created.StaticRouteNexthop = "10.100.0.99"
	updated, err := client.UpdateRoute(ctx, "default", created)
	if err != nil {
		t.Fatalf("UpdateRoute: %v", err)
	}
	if updated.StaticRouteNexthop != "10.100.0.99" {
		t.Errorf("UpdateRoute nexthop = %q, want 10.100.0.99", updated.StaticRouteNexthop)
	}

	if err := client.DeleteRoute(ctx, "default", created.ID); err != nil {
		t.Fatalf("DeleteRoute: %v", err)
	}
	list, err = client.ListRouting(ctx, "default")
	if err != nil {
		t.Fatalf("ListRouting after delete: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("expected no routes after delete, got %+v", list)
	}
}
