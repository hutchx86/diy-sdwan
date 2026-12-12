package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/endpointwatch"
	"github.com/hutchx86/diy-sdwan/internal/host"
	"github.com/hutchx86/diy-sdwan/internal/site"
	"github.com/hutchx86/diy-sdwan/internal/status"
	"github.com/hutchx86/diy-sdwan/internal/wgstats"
)

func testInput(now time.Time) Input {
	return Input{
		Inventory: &site.Inventory{
			Topology:    site.TopologyHubSpoke,
			OverlayCIDR: site.DefaultOverlayCIDR,
			Sites: []site.Site{
				{
					ID: "hub", Name: "Hub", Role: site.RoleHub,
					WireGuard: site.WireGuardConfig{
						PublicKey:          "hub-pub",
						AdvertisedEndpoint: "vpn.example.com:51820",
					},
				},
				{
					ID: "site-a", Name: "Site A", Role: site.RoleSpoke,
					WireGuard:      site.WireGuardConfig{PublicKey: "site-a-pub", AdvertisedEndpoint: "site-a.example:51820"},
					LANSubnets:     []string{"192.0.2.0/24"},
					DisabledPeers:  []string{"site-b"},
					ConsoleCertURL: "https://console.example/cert.pem",
					Exposure: &site.Exposure{
						Egress:  []site.PeerExposure{{SiteID: "site-b", AllSubnets: true}},
						Ingress: []site.PeerExposure{{SiteID: "site-b", AllSubnets: true}},
					},
				},
				{
					ID: "site-b", Name: "Site B", Role: site.RoleSpoke,
					WireGuard: site.WireGuardConfig{PublicKey: "site-b-pub"},
				},
			},
		},
		Status: map[string]status.SiteStatus{
			"site-a": {LastSyncTime: now.Add(-10 * time.Second), OK: true},
			"site-b": {LastSyncTime: now.Add(-20 * time.Second), OK: false, Err: "console unreachable"},
		},
		Drift: endpointwatch.Status{Checked: true},
		Peers: []wgstats.PeerStats{
			{PublicKey: "site-a-pub", LatestHandshake: now.Add(-30 * time.Second), RxBytes: 1000, TxBytes: 2000},
			{PublicKey: "site-b-pub", LatestHandshake: now.Add(-10 * time.Minute), RxBytes: 3000, TxBytes: 4000},
		},
		Rates: map[string]wgstats.Rate{
			"site-a-pub": {RxBytesPerSec: 100, TxBytesPerSec: 200},
			"site-b-pub": {RxBytesPerSec: 0, TxBytesPerSec: 0},
		},
		WgstatsAvailable: true,
		Now:              now,
		Started:          now.Add(-time.Hour),
		SyncInterval:     5 * time.Minute,
		FallbackID:       "host",
	}
}

func TestBuild_ReportShape(t *testing.T) {
	now := time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC)
	r := Build(testInput(now))

	if r.Schema != Schema {
		t.Errorf("schema = %q, want %q", r.Schema, Schema)
	}
	if r.Kind != Kind {
		t.Errorf("kind = %q, want %q", r.Kind, Kind)
	}
	if r.CollectedAt != "2026-12-02T16:00:00Z" {
		t.Errorf("collected_at = %q", r.CollectedAt)
	}
	if r.Instance.ID != "hub" || r.Instance.Name != "Hub" {
		t.Errorf("instance = %+v, want the hub identity", r.Instance)
	}
	if r.Instance.Model != Model || r.Instance.Version != Version {
		t.Errorf("instance model/version = %q/%q", r.Instance.Model, r.Instance.Version)
	}
	if r.Instance.Address != "vpn.example.com" {
		t.Errorf("instance address = %q, want the advertised host", r.Instance.Address)
	}
	if r.Instance.UptimeSeconds != 3600 {
		t.Errorf("uptime_seconds = %d, want 3600", r.Instance.UptimeSeconds)
	}
	if r.Instance.Health != "degraded" {
		t.Errorf("health = %q, want degraded for one failed site", r.Instance.Health)
	}

	for key, want := range map[string]any{
		"sites.total":         3,
		"sites.syncing":       2,
		"peers.total":         2,
		"peers.up":            1,
		"rx.bytes_per_second": 100.0,
		"tx.bytes_per_second": 200.0,
	} {
		m := mustMetric(t, r.Metrics, key)
		if m.Value != want {
			t.Errorf("metric %s = %v, want %v", key, m.Value, want)
		}
		if m.Unit == "" {
			t.Errorf("metric %s has no unit", key)
		}
	}
	if unit := mustMetric(t, r.Metrics, "rx.bytes_per_second").Unit; unit != "bytes_per_second" {
		t.Errorf("rx unit = %q", unit)
	}
	if unit := mustMetric(t, r.Metrics, "sites.total").Unit; unit != "count" {
		t.Errorf("sites.total unit = %q", unit)
	}

	topology := mustState(t, r.States, "topology")
	if topology.Value != "hub-and-spoke" || topology.Severity != "info" {
		t.Errorf("topology state = %+v", topology)
	}
	syncState := mustState(t, r.States, "last_sync")
	if syncState.Value != "10s" || syncState.Severity != "ok" {
		t.Errorf("last_sync state = %+v, want 10s/ok", syncState)
	}
	drift := mustState(t, r.States, "endpoint_drift")
	if drift.Value != "none" || drift.Severity != "ok" {
		t.Errorf("endpoint_drift state = %+v", drift)
	}

	if len(r.Entities) != 5 { // 3 sites + 2 peers
		t.Fatalf("entities = %d, want 5", len(r.Entities))
	}
	hub := mustEntity(t, r.Entities, "hub")
	if hub.Kind != "site" || hub.Health != "ok" {
		t.Errorf("hub entity = %+v", hub)
	}
	if got := mustMetric(t, hub.Metrics, "peers.up").Value; got != 1 {
		t.Errorf("hub peers.up = %v, want 1", got)
	}
	siteA := mustEntity(t, r.Entities, "site-a")
	if siteA.Health != "ok" {
		t.Errorf("site-a health = %q", siteA.Health)
	}
	if got := mustMetric(t, siteA.Metrics, "peers.up").Value; got != 1 {
		t.Errorf("site-a peers.up = %v, want 1", got)
	}
	if got := mustState(t, siteA.States, "sync").Value; got != "ok" {
		t.Errorf("site-a sync = %v", got)
	}
	if got := mustState(t, siteA.States, "lan_subnets").Value; got != "192.0.2.0/24" {
		t.Errorf("site-a lan_subnets = %v", got)
	}
	disabled := mustState(t, siteA.States, "disabled_peers")
	if disabled.Value != "site-b" || disabled.Severity != "warn" {
		t.Errorf("site-a disabled_peers = %+v", disabled)
	}
	if got := mustState(t, siteA.States, "exposure").Value; got != "restricted" {
		t.Errorf("site-a exposure = %v", got)
	}
	if got, _ := mustState(t, siteA.States, "exposure_json").Value.(string); !strings.Contains(got, `"siteId":"site-b"`) {
		t.Errorf("site-a exposure_json = %v", got)
	}
	if got := mustState(t, siteA.States, "console_cert_url").Value; got != "https://console.example/cert.pem" {
		t.Errorf("site-a console_cert_url = %v", got)
	}
	if got := mustState(t, siteA.States, "endpoint").Value; got != "site-a.example:51820" {
		t.Errorf("site-a endpoint = %v", got)
	}
	siteB := mustEntity(t, r.Entities, "site-b")
	if siteB.Health != "error" {
		t.Errorf("site-b health = %q, want error", siteB.Health)
	}
	if got := mustMetric(t, siteB.Metrics, "peers.up").Value; got != 0 {
		t.Errorf("site-b peers.up = %v, want 0", got)
	}
	if got := mustState(t, siteB.States, "sync").Value; got != "console unreachable" {
		t.Errorf("site-b sync = %v", got)
	}
	peerA := mustEntity(t, r.Entities, "site-a-pub")
	if peerA.Kind != "peer" || peerA.Health != "ok" {
		t.Errorf("site-a peer entity = %+v", peerA)
	}
	peerB := mustEntity(t, r.Entities, "site-b-pub")
	if peerB.Kind != "peer" || peerB.Health != "unknown" {
		t.Errorf("site-b peer entity = %+v", peerB)
	}

	data, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, want := range []string{
		`"schema":"diy.info/v1"`,
		`"kind":"diy-sdwan"`,
		`"unit":"bytes_per_second"`,
		`"unit":"count"`,
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("JSON missing %s: %s", want, data)
		}
	}
	if strings.Contains(string(data), "adopted") {
		t.Errorf("instance.adopted should be omitted: %s", data)
	}
}

func TestBuild_HostMetrics(t *testing.T) {
	now := time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC)
	in := testInput(now)
	cpu, temp := 42.5, 51.0
	in.Host = host.Snapshot{
		CPUPercent: &cpu, TempCelsius: &temp,
		MemUsedBytes: 2e9, MemTotalBytes: 4e9,
		StorageUsedBytes: 1e10, StorageTotalBytes: 3.2e10,
	}
	r := Build(in)
	for key, want := range map[string]any{
		"cpu.percent":         42.5,
		"mem.used_bytes":      uint64(2e9),
		"mem.total_bytes":     uint64(4e9),
		"storage.used_bytes":  uint64(1e10),
		"storage.total_bytes": uint64(3.2e10),
		"temp.celsius":        51.0,
	} {
		if got := mustMetric(t, r.Metrics, key).Value; got != want {
			t.Errorf("%s = %v, want %v", key, got, want)
		}
	}
}

func TestBuild_InventoryError(t *testing.T) {
	now := time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC)
	r := Build(Input{Now: now, Started: now.Add(-time.Minute), FallbackID: "host"})
	if r.Instance.ID != "host" || r.Instance.Health != "error" {
		t.Errorf("instance = %+v, want host/error", r.Instance)
	}
	if r.Instance.UptimeSeconds != 60 {
		t.Errorf("uptime = %d, want 60", r.Instance.UptimeSeconds)
	}
	state := mustState(t, r.States, "inventory")
	if state.Severity != "error" {
		t.Errorf("inventory state = %+v", state)
	}
	if len(r.Metrics) != 0 || len(r.Entities) != 0 {
		t.Errorf("unreadable inventory should produce no metrics or entities")
	}
}

func TestBuild_NoHubFallback(t *testing.T) {
	now := time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC)
	in := testInput(now)
	in.Inventory = &site.Inventory{
		Topology: site.TopologyHubSpoke,
		Sites: []site.Site{
			{ID: "site-a", Name: "Site A", Role: site.RoleSpoke, WireGuard: site.WireGuardConfig{PublicKey: "site-a-pub"}},
			{ID: "site-b", Name: "Site B", Role: site.RoleSpoke, WireGuard: site.WireGuardConfig{PublicKey: "site-b-pub"}},
		},
	}
	in.Status = map[string]status.SiteStatus{
		"site-a": {LastSyncTime: now, OK: true},
		"site-b": {LastSyncTime: now, OK: true},
	}
	r := Build(in)
	if r.Instance.ID != "host" || r.Instance.Name != "host" {
		t.Errorf("fallback identity = %+v", r.Instance)
	}
	if r.Instance.Address != "" {
		t.Errorf("address = %q, want empty without a hub", r.Instance.Address)
	}
	if got := mustMetric(t, r.Metrics, "peers.total").Value; got != 2 {
		t.Errorf("peers.total = %v, want 2", got)
	}
	if r.Instance.Health != "ok" {
		t.Errorf("health = %q, want ok", r.Instance.Health)
	}
}

func TestBuild_DriftStale(t *testing.T) {
	now := time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC)
	in := testInput(now)
	in.Status = map[string]status.SiteStatus{
		"site-a": {LastSyncTime: now, OK: true},
		"site-b": {LastSyncTime: now, OK: true},
	}
	in.Drift = endpointwatch.Status{Checked: true, Stale: true, Advertised: "old.example.com"}
	r := Build(in)
	if r.Instance.Health != "degraded" {
		t.Errorf("health = %q, want degraded on drift", r.Instance.Health)
	}
	state := mustState(t, r.States, "endpoint_drift")
	if state.Value != "old.example.com" || state.Severity != "warn" {
		t.Errorf("endpoint_drift = %+v", state)
	}
	if hub := mustEntity(t, r.Entities, "hub"); hub.Health != "degraded" {
		t.Errorf("hub health = %q, want degraded", hub.Health)
	}
}

func TestBuild_NeverSynced(t *testing.T) {
	now := time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC)
	in := testInput(now)
	delete(in.Status, "site-b")
	r := Build(in)
	if r.Instance.Health != "degraded" {
		t.Errorf("health = %q, want degraded for a never-synced site", r.Instance.Health)
	}
	if got := mustMetric(t, r.Metrics, "sites.syncing").Value; got != 1 {
		t.Errorf("sites.syncing = %v, want 1", got)
	}
	siteB := mustEntity(t, r.Entities, "site-b")
	if siteB.Health != "unknown" {
		t.Errorf("site-b health = %q, want unknown", siteB.Health)
	}
	if got := mustState(t, siteB.States, "sync").Value; got != "never" {
		t.Errorf("site-b sync = %v, want never", got)
	}
}

func TestBuild_WgstatsUnavailable(t *testing.T) {
	now := time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC)
	in := testInput(now)
	in.WgstatsAvailable = false
	in.Peers = nil
	in.Rates = nil
	r := Build(in)

	if _, ok := metricByKey(r.Metrics, "peers.up"); ok {
		t.Errorf("peers.up should be omitted when wgstats is unavailable")
	}
	if _, ok := metricByKey(r.Metrics, "rx.bytes_per_second"); ok {
		t.Errorf("rx rate should be omitted when wgstats is unavailable")
	}
	if got := mustMetric(t, r.Metrics, "peers.total").Value; got != 2 {
		t.Errorf("peers.total = %v, want the inventory count", got)
	}
	if len(r.Entities) != 3 {
		t.Errorf("entities = %d, want only the 3 sites", len(r.Entities))
	}
	siteA := mustEntity(t, r.Entities, "site-a")
	if _, ok := metricByKey(siteA.Metrics, "peers.up"); ok {
		t.Errorf("site peers.up should be omitted when wgstats is unavailable")
	}
}

func TestPrivateHTTPEndpointDisablesProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.example:3128")
	client, err := (Config{Endpoint: "http://10.0.0.5/api/v1/report"}).client()
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T", client.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("plain HTTP endpoint still uses the environment proxy")
	}
}

func TestConfigFromEnv(t *testing.T) {
	const endpoint = "https://orchestrator.example/api/v1/report"
	const key = "diyo_test_secret"
	// Clear all four so a value in the test runner's environment cannot leak
	// into an individual subtest.
	t.Setenv("DIYSDWAN_ORCHESTRATOR_ENDPOINT", "")
	t.Setenv("DIYSDWAN_ORCHESTRATOR_KEY", "")
	t.Setenv("DIYSDWAN_ORCHESTRATOR_INTERVAL", "")
	t.Setenv("DIYSDWAN_ORCHESTRATOR_CA", "")

	t.Run("both unset", func(t *testing.T) {
		t.Setenv("DIYSDWAN_ORCHESTRATOR_ENDPOINT", "")
		t.Setenv("DIYSDWAN_ORCHESTRATOR_KEY", "")
		_, on, err := ConfigFromEnv()
		if err != nil || on {
			t.Fatalf("on=%v err=%v, want disabled", on, err)
		}
	})

	t.Run("endpoint only", func(t *testing.T) {
		t.Setenv("DIYSDWAN_ORCHESTRATOR_ENDPOINT", endpoint)
		t.Setenv("DIYSDWAN_ORCHESTRATOR_KEY", "")
		if _, _, err := ConfigFromEnv(); err == nil {
			t.Fatal("expected an error")
		}
	})

	t.Run("key only", func(t *testing.T) {
		t.Setenv("DIYSDWAN_ORCHESTRATOR_ENDPOINT", "")
		t.Setenv("DIYSDWAN_ORCHESTRATOR_KEY", key)
		if _, _, err := ConfigFromEnv(); err == nil {
			t.Fatal("expected an error")
		}
	})

	t.Run("valid defaults", func(t *testing.T) {
		t.Setenv("DIYSDWAN_ORCHESTRATOR_ENDPOINT", endpoint)
		t.Setenv("DIYSDWAN_ORCHESTRATOR_KEY", key)
		t.Setenv("DIYSDWAN_ORCHESTRATOR_INTERVAL", "")
		t.Setenv("DIYSDWAN_ORCHESTRATOR_CA", "")
		cfg, on, err := ConfigFromEnv()
		if err != nil || !on {
			t.Fatalf("on=%v err=%v", on, err)
		}
		if cfg.Interval != 30*time.Second || cfg.Timeout != 10*time.Second {
			t.Errorf("config = %+v", cfg)
		}
		if cfg.Key != key {
			t.Errorf("key not retained")
		}
	})

	t.Run("interval", func(t *testing.T) {
		t.Setenv("DIYSDWAN_ORCHESTRATOR_ENDPOINT", endpoint)
		t.Setenv("DIYSDWAN_ORCHESTRATOR_KEY", key)
		t.Setenv("DIYSDWAN_ORCHESTRATOR_INTERVAL", "15")
		cfg, on, err := ConfigFromEnv()
		if err != nil || !on || cfg.Interval != 15*time.Second {
			t.Fatalf("cfg=%+v on=%v err=%v", cfg, on, err)
		}
	})

	t.Run("bad interval", func(t *testing.T) {
		for _, value := range []string{"abc", "0", "-1"} {
			t.Setenv("DIYSDWAN_ORCHESTRATOR_ENDPOINT", endpoint)
			t.Setenv("DIYSDWAN_ORCHESTRATOR_KEY", key)
			t.Setenv("DIYSDWAN_ORCHESTRATOR_INTERVAL", value)
			if _, _, err := ConfigFromEnv(); err == nil {
				t.Errorf("interval %q: expected an error", value)
			}
		}
	})

	t.Run("http endpoint refused without opt-in", func(t *testing.T) {
		t.Setenv("DIYSDWAN_ORCHESTRATOR_ENDPOINT", "http://orchestrator.example/api/v1/report")
		t.Setenv("DIYSDWAN_ORCHESTRATOR_KEY", key)
		t.Setenv("DIYSDWAN_ORCHESTRATOR_ALLOW_HTTP", "")
		if _, _, err := ConfigFromEnv(); err == nil {
			t.Fatal("http endpoint accepted without DIYSDWAN_ORCHESTRATOR_ALLOW_HTTP")
		}
	})

	t.Run("http endpoint accepted with opt-in", func(t *testing.T) {
		t.Setenv("DIYSDWAN_ORCHESTRATOR_ENDPOINT", "http://orchestrator.example/api/v1/report")
		t.Setenv("DIYSDWAN_ORCHESTRATOR_KEY", key)
		t.Setenv("DIYSDWAN_ORCHESTRATOR_ALLOW_HTTP", "any")
		cfg, on, err := ConfigFromEnv()
		if err != nil || !on {
			t.Fatalf("http endpoint: on=%v err=%v", on, err)
		}
		if cfg.HTTPPolicy != HTTPAny {
			t.Errorf("HTTPPolicy = %q, want any", cfg.HTTPPolicy)
		}
	})

	t.Run("unknown http policy", func(t *testing.T) {
		t.Setenv("DIYSDWAN_ORCHESTRATOR_ENDPOINT", endpoint)
		t.Setenv("DIYSDWAN_ORCHESTRATOR_KEY", key)
		t.Setenv("DIYSDWAN_ORCHESTRATOR_ALLOW_HTTP", "yes")
		if _, _, err := ConfigFromEnv(); err == nil {
			t.Fatal("an unknown DIYSDWAN_ORCHESTRATOR_ALLOW_HTTP value was accepted")
		}
	})

	t.Run("bad key prefix", func(t *testing.T) {
		t.Setenv("DIYSDWAN_ORCHESTRATOR_ENDPOINT", endpoint)
		t.Setenv("DIYSDWAN_ORCHESTRATOR_KEY", "not-a-report-key")
		if _, _, err := ConfigFromEnv(); err == nil {
			t.Fatal("expected an error")
		}
	})

	t.Run("bad CA path", func(t *testing.T) {
		t.Setenv("DIYSDWAN_ORCHESTRATOR_ENDPOINT", endpoint)
		t.Setenv("DIYSDWAN_ORCHESTRATOR_KEY", key)
		t.Setenv("DIYSDWAN_ORCHESTRATOR_CA", filepath.Join(t.TempDir(), "missing.pem"))
		if _, _, err := ConfigFromEnv(); err == nil {
			t.Fatal("expected an error")
		}
	})

	t.Run("valid CA", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer srv.Close()
		path := writeTestCA(t, srv)
		t.Setenv("DIYSDWAN_ORCHESTRATOR_ENDPOINT", endpoint)
		t.Setenv("DIYSDWAN_ORCHESTRATOR_KEY", key)
		t.Setenv("DIYSDWAN_ORCHESTRATOR_CA", path)
		cfg, on, err := ConfigFromEnv()
		if err != nil || !on {
			t.Fatalf("on=%v err=%v", on, err)
		}
		if cfg.CAFile != path {
			t.Errorf("CAFile = %q, want %q", cfg.CAFile, path)
		}
	})

	t.Run("errors never contain the key", func(t *testing.T) {
		t.Setenv("DIYSDWAN_ORCHESTRATOR_ENDPOINT", "ftp://orchestrator.example/api/v1/report")
		t.Setenv("DIYSDWAN_ORCHESTRATOR_KEY", key)
		_, _, err := ConfigFromEnv()
		if err == nil {
			t.Fatal("expected an error")
		}
		if strings.Contains(err.Error(), key) {
			t.Errorf("error contains the report key: %v", err)
		}
	})
}

func TestPostOnceAccepted(t *testing.T) {
	const key = "diyo_test_secret"
	now := time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC)
	report := Build(testInput(now))
	body, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		if r.URL.Path != "/api/v1/report" {
			t.Errorf("path = %s", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+key {
			t.Errorf("Authorization = %q", got)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q", got)
		}
		got, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading body: %v", err)
		}
		var decoded Report
		if err := json.Unmarshal(got, &decoded); err != nil {
			t.Errorf("decoding report: %v", err)
		}
		if decoded.Schema != Schema || decoded.Kind != Kind {
			t.Errorf("decoded schema/kind = %q/%q", decoded.Schema, decoded.Kind)
		}
		w.WriteHeader(http.StatusAccepted)
		w.Write([]byte(`{"accepted":true,"project_id":"prj_test"}`))
	}))
	defer srv.Close()

	res, err := postOnce(context.Background(), srv.Client(), srv.URL+"/api/v1/report", HTTPNever, key, body)
	if err != nil {
		t.Fatalf("postOnce: %v", err)
	}
	if res.Status != http.StatusAccepted {
		t.Errorf("status = %d, want 202", res.Status)
	}
}

func TestRunAcceptedThenStops(t *testing.T) {
	const key = "diyo_test_secret"
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	cfg := Config{
		Endpoint: srv.URL + "/api/v1/report",
		Key:      key,
		Interval: 10 * time.Millisecond,
		CAFile:   writeTestCA(t, srv),
		Timeout:  2 * time.Second,
		logf:     func(string, ...any) {},
	}
	waited := time.Duration(0)
	cfg.sleep = func(_ context.Context, d time.Duration) bool {
		waited = d
		return false // stop after the first accepted report
	}

	Run(context.Background(), cfg, func() Report {
		return Report{Schema: Schema, Kind: Kind, Instance: Instance{ID: "test", Health: "ok"}}
	})
	if got := requests.Load(); got != 1 {
		t.Errorf("requests = %d, want 1", got)
	}
	if waited != 10*time.Millisecond {
		t.Errorf("wait = %s, want the configured interval", waited)
	}
}

func TestRunReportsOutageAfterFailure(t *testing.T) {
	const key = "diyo_test_secret"
	var calls atomic.Int32
	var bodies []Report
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report Report
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &report)
		bodies = append(bodies, report)
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	cfg := Config{
		Endpoint:   srv.URL + "/api/v1/report",
		Key:        key,
		Interval:   10 * time.Millisecond,
		CAFile:     writeTestCA(t, srv),
		Timeout:    2 * time.Second,
		OutagePath: filepath.Join(t.TempDir(), "reporter-outage.json"),
		logf:       func(string, ...any) {},
	}
	waits := 0
	cfg.sleep = func(_ context.Context, _ time.Duration) bool {
		waits++
		return waits == 1
	}

	Run(context.Background(), cfg, func() Report {
		return Report{Schema: Schema, Kind: Kind, Instance: Instance{ID: "test", Health: "ok"}}
	})
	if len(bodies) != 2 {
		t.Fatalf("requests = %d, want 2", len(bodies))
	}
	if bodies[0].Outage != nil {
		t.Fatal("first report should not carry an outage")
	}
	if bodies[1].Outage == nil || bodies[1].Outage.Failures != 1 ||
		bodies[1].Outage.LastError == "" || bodies[1].Outage.Start.IsZero() {
		t.Fatalf("second report outage = %+v", bodies[1].Outage)
	}
	if _, err := os.Stat(cfg.OutagePath); !os.IsNotExist(err) {
		t.Fatalf("outage state still exists: %v", err)
	}
}

func TestRunBackfillsSamplesAfterRecovery(t *testing.T) {
	const key = "diyo_test_secret"
	var calls atomic.Int32
	var bodies []Report
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report Report
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &report)
		bodies = append(bodies, report)
		if calls.Add(1) <= 2 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	cfg := Config{
		Endpoint:   srv.URL + "/api/v1/report",
		Key:        key,
		Interval:   time.Millisecond,
		CAFile:     writeTestCA(t, srv),
		Timeout:    2 * time.Second,
		OutagePath: filepath.Join(t.TempDir(), "reporter-outage.json"),
		logf:       func(string, ...any) {},
	}
	waits := 0
	cfg.sleep = func(_ context.Context, _ time.Duration) bool {
		waits++
		return waits < 4
	}

	Run(context.Background(), cfg, func() Report {
		return Report{
			Schema:      Schema,
			CollectedAt: time.Now().UTC().Format(time.RFC3339),
			Kind:        Kind,
			Instance:    Instance{ID: "test", Health: "ok"},
			Metrics:     []Metric{{Key: "cpu.percent", Unit: "percent", Value: 1.0}},
		}
	})
	if len(bodies) != 4 {
		t.Fatalf("requests = %d, want 4", len(bodies))
	}
	if len(bodies[0].Samples) != 0 || len(bodies[1].Samples) != 1 {
		t.Fatalf("samples before recovery = %d, %d", len(bodies[0].Samples), len(bodies[1].Samples))
	}
	if len(bodies[2].Samples) != 2 {
		t.Fatalf("recovery samples = %d, want 2", len(bodies[2].Samples))
	}
	if bodies[2].Outage == nil {
		t.Fatal("recovery report lost the outage marker")
	}
	if len(bodies[3].Samples) != 0 {
		t.Fatalf("later report repeated samples: %+v", bodies[3].Samples)
	}
}

func TestRunUnauthorizedDoesNotLogKey(t *testing.T) {
	const key = "diyo_secret_value"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":{"code":"unauthorized","message":"bad key"}}`))
	}))
	defer srv.Close()

	var logs bytes.Buffer
	cfg := Config{
		Endpoint: srv.URL + "/api/v1/report",
		Key:      key,
		Interval: time.Second,
		CAFile:   writeTestCA(t, srv),
		Timeout:  2 * time.Second,
		logf: func(format string, args ...any) {
			logs.WriteString(strings.TrimSpace(format) + "\n")
		},
	}
	waited := time.Duration(0)
	cfg.sleep = func(_ context.Context, d time.Duration) bool {
		waited = d
		return false
	}

	Run(context.Background(), cfg, func() Report {
		return Report{Schema: Schema, Kind: Kind, Instance: Instance{ID: "test", Health: "ok"}}
	})
	if waited != unauthorizedBackoff {
		t.Errorf("wait = %s, want %s", waited, unauthorizedBackoff)
	}
	if strings.Contains(logs.String(), key) {
		t.Errorf("log contains the report key:\n%s", logs.String())
	}
	if !strings.Contains(logs.String(), "401") {
		t.Errorf("log does not mention 401:\n%s", logs.String())
	}
}

func TestRunValidationErrorUsesInvalidBackoff(t *testing.T) {
	const key = "diyo_secret_value"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"error":{"code":"invalid_report","message":"bad field"}}`))
	}))
	defer srv.Close()

	var logs bytes.Buffer
	cfg := Config{
		Endpoint: srv.URL + "/api/v1/report",
		Key:      key,
		Interval: time.Second,
		CAFile:   writeTestCA(t, srv),
		Timeout:  2 * time.Second,
		logf: func(string, ...any) {
			logs.WriteString("logged\n")
		},
	}
	waited := time.Duration(0)
	cfg.sleep = func(_ context.Context, d time.Duration) bool {
		waited = d
		return false
	}
	Run(context.Background(), cfg, func() Report {
		return Report{Schema: Schema, Kind: Kind, Instance: Instance{ID: "test", Health: "ok"}}
	})
	if waited != invalidBackoff {
		t.Errorf("wait = %s, want %s", waited, invalidBackoff)
	}
	if strings.Contains(logs.String(), key) {
		t.Errorf("log contains the report key")
	}
}

func TestRunRetryAfter(t *testing.T) {
	const key = "diyo_secret_value"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	cfg := Config{
		Endpoint: srv.URL + "/api/v1/report",
		Key:      key,
		Interval: time.Second,
		CAFile:   writeTestCA(t, srv),
		Timeout:  2 * time.Second,
		logf:     func(string, ...any) {},
	}
	waited := time.Duration(0)
	cfg.sleep = func(_ context.Context, d time.Duration) bool {
		waited = d
		return false
	}
	Run(context.Background(), cfg, func() Report {
		return Report{Schema: Schema, Kind: Kind, Instance: Instance{ID: "test", Health: "ok"}}
	})
	if waited != 2*time.Second {
		t.Errorf("wait = %s, want Retry-After 2s", waited)
	}
}

func TestRunStopsOnContextCancel(t *testing.T) {
	const key = "diyo_test_secret"
	requested := make(chan struct{}, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case requested <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := Config{
		Endpoint: srv.URL + "/api/v1/report",
		Key:      key,
		Interval: 10 * time.Millisecond,
		CAFile:   writeTestCA(t, srv),
		Timeout:  2 * time.Second,
		logf:     func(string, ...any) {},
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(ctx, cfg, func() Report {
			return Report{Schema: Schema, Kind: Kind, Instance: Instance{ID: "test", Health: "ok"}}
		})
	}()

	select {
	case <-requested:
	case <-time.After(2 * time.Second):
		t.Fatal("reporter did not post")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("reporter did not stop on context cancellation")
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		raw  string
		want time.Duration
	}{
		{"seconds", "2", 2 * time.Second},
		{"capped seconds", "86400", 15 * time.Minute},
		{"empty", "", 0},
		{"garbage", "soon", 0},
		{"past date", now.Add(-time.Minute).Format(http.TimeFormat), 0},
		{"future date", now.Add(10 * time.Second).Format(http.TimeFormat), 10 * time.Second},
		{"capped date", now.Add(24 * time.Hour).Format(http.TimeFormat), 15 * time.Minute},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseRetryAfter(tc.raw, now); got != tc.want {
				t.Errorf("parseRetryAfter(%q) = %s, want %s", tc.raw, got, tc.want)
			}
		})
	}
}

func TestBackoffBounds(t *testing.T) {
	if got := nextBackoff(minBackoff); got != 2*minBackoff {
		t.Errorf("nextBackoff(%s) = %s", minBackoff, got)
	}
	if got := nextBackoff(4 * time.Minute); got != maxBackoff {
		t.Errorf("nextBackoff(4m) = %s, want the 5m cap", got)
	}
	for i := 0; i < 50; i++ {
		got := jitter(minBackoff)
		if got < minBackoff || got > minBackoff+minBackoff/4 {
			t.Fatalf("jitter(%s) = %s, outside its bounds", minBackoff, got)
		}
	}
}

func TestRedactionAndEndpointHost(t *testing.T) {
	if got := redact("failed with diyo_secret_value", "diyo_secret_value"); strings.Contains(got, "diyo_secret_value") {
		t.Errorf("redact left the key: %q", got)
	}
	if got := safeEndpoint("https://host.example/api/v1/report?token=secret"); got != "https://host.example/api/v1/report" {
		t.Errorf("safeEndpoint = %q", got)
	}
	for in, want := range map[string]string{
		"vpn.example.com:51820": "vpn.example.com",
		"vpn.example.com":       "vpn.example.com",
		"[2001:db8::1]:51820":   "2001:db8::1",
		"[2001:db8::1]":         "2001:db8::1",
		"":                      "",
	} {
		if got := endpointHost(in); got != want {
			t.Errorf("endpointHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func writeTestCA(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("writing test CA: %v", err)
	}
	return path
}

func metricByKey(metrics []Metric, key string) (Metric, bool) {
	for _, m := range metrics {
		if m.Key == key {
			return m, true
		}
	}
	return Metric{}, false
}

func mustMetric(t *testing.T, metrics []Metric, key string) Metric {
	t.Helper()
	m, ok := metricByKey(metrics, key)
	if !ok {
		t.Fatalf("metric %q not found in %+v", key, metrics)
	}
	return m
}

func stateByKey(states []State, key string) (State, bool) {
	for _, s := range states {
		if s.Key == key {
			return s, true
		}
	}
	return State{}, false
}

func mustState(t *testing.T, states []State, key string) State {
	t.Helper()
	s, ok := stateByKey(states, key)
	if !ok {
		t.Fatalf("state %q not found in %+v", key, states)
	}
	return s
}

func entityByID(entities []Entity, id string) (Entity, bool) {
	for _, e := range entities {
		if e.ID == id {
			return e, true
		}
	}
	return Entity{}, false
}

func mustEntity(t *testing.T, entities []Entity, id string) Entity {
	t.Helper()
	e, ok := entityByID(entities, id)
	if !ok {
		t.Fatalf("entity %q not found in %+v", id, entities)
	}
	return e
}

func TestPostOnceRefusesDisallowedScheme(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	// srv.URL is http://127.0.0.1:port: refused by default, allowed by the
	// private policy.
	if _, err := postOnce(context.Background(), srv.Client(), srv.URL+"/api/v1/report", HTTPNever, "diyo_k", []byte("{}")); err == nil {
		t.Fatal("postOnce sent the key over plain http without an http policy")
	}
	if called {
		t.Fatal("the request reached the server")
	}
	res, err := postOnce(context.Background(), srv.Client(), srv.URL+"/api/v1/report", HTTPPrivate, "diyo_k", []byte("{}"))
	if err != nil || res.Status != http.StatusAccepted {
		t.Fatalf("loopback http under the private policy: status %d, err %v", res.Status, err)
	}
}

func TestCheckEndpointScheme(t *testing.T) {
	cases := []struct {
		url    string
		policy HTTPPolicy
		ok     bool
	}{
		{"https://orch.example/api/v1/report", HTTPNever, true},
		{"http://orch.example/api/v1/report", HTTPNever, false},
		{"http://127.0.0.1/api/v1/report", HTTPNever, false},
		{"http://localhost:8080/api/v1/report", HTTPPrivate, true},
		{"http://127.0.0.1/api/v1/report", HTTPPrivate, true},
		{"http://[::1]/api/v1/report", HTTPPrivate, true},
		{"http://10.100.0.2/api/v1/report", HTTPPrivate, true},
		{"http://172.16.5.5/api/v1/report", HTTPPrivate, true},
		{"http://192.168.178.1/api/v1/report", HTTPPrivate, true},
		{"http://100.101.102.103/api/v1/report", HTTPPrivate, true},
		{"http://[fd00::1]/api/v1/report", HTTPPrivate, true},
		{"http://203.0.113.5/api/v1/report", HTTPPrivate, false},
		{"http://172.32.0.1/api/v1/report", HTTPPrivate, false},
		{"http://orch.internal/api/v1/report", HTTPPrivate, false},
		{"http://orch.example/api/v1/report", HTTPAny, true},
		{"ftp://orch.example/api/v1/report", HTTPAny, false},
	}
	for _, tc := range cases {
		u, err := url.Parse(tc.url)
		if err != nil {
			t.Fatal(err)
		}
		err = CheckEndpointScheme(u, tc.policy)
		if (err == nil) != tc.ok {
			t.Errorf("CheckEndpointScheme(%s, %s) = %v, want ok=%v", tc.url, tc.policy, err, tc.ok)
		}
	}
}

func TestParseHTTPPolicy(t *testing.T) {
	for in, want := range map[string]HTTPPolicy{"": HTTPNever, "never": HTTPNever, "OFF": HTTPNever, "private": HTTPPrivate, " any ": HTTPAny, "1": HTTPAny, "true": HTTPAny} {
		got, err := ParseHTTPPolicy(in)
		if err != nil || got != want {
			t.Errorf("ParseHTTPPolicy(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseHTTPPolicy("sometimes"); err == nil {
		t.Error("ParseHTTPPolicy accepted an unknown value")
	}
}

func TestRunUnknownIntegrationUsesInvalidBackoff(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		w.Write([]byte(`{"error":{"code":"unknown_integration","message":"not installed"}}`))
	}))
	defer srv.Close()

	cfg := Config{
		Endpoint: srv.URL + "/api/v1/report",
		Key:      "diyo_secret_value",
		Interval: time.Second,
		CAFile:   writeTestCA(t, srv),
		Timeout:  2 * time.Second,
		logf:     func(string, ...any) {},
	}
	waited := time.Duration(0)
	cfg.sleep = func(_ context.Context, d time.Duration) bool {
		waited = d
		return false
	}
	Run(context.Background(), cfg, func() Report {
		return Report{Schema: Schema, Kind: Kind, Instance: Instance{ID: "test", Health: "ok"}}
	})
	if waited != invalidBackoff {
		t.Errorf("wait = %s, want %s", waited, invalidBackoff)
	}
}

func TestRunIntegrationNotLoadedUsesRetryAfter(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(`{"error":{"code":"integration_not_loaded","message":"not loaded"}}`))
	}))
	defer srv.Close()

	cfg := Config{
		Endpoint: srv.URL + "/api/v1/report",
		Key:      "diyo_secret_value",
		Interval: time.Second,
		CAFile:   writeTestCA(t, srv),
		Timeout:  2 * time.Second,
		logf:     func(string, ...any) {},
	}
	waited := time.Duration(0)
	cfg.sleep = func(_ context.Context, d time.Duration) bool {
		waited = d
		return false
	}
	Run(context.Background(), cfg, func() Report {
		return Report{Schema: Schema, Kind: Kind, Instance: Instance{ID: "test", Health: "ok"}}
	})
	if waited != 2*time.Second {
		t.Errorf("wait = %s, want Retry-After 2s", waited)
	}
}

func TestRunWakePostsImmediately(t *testing.T) {
	const key = "diyo_secret_value"
	posts := make(chan struct{}, 4)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case posts <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	wake := make(chan struct{}, 1)
	cfg := Config{
		Endpoint: srv.URL + "/api/v1/report",
		Key:      key,
		// Only a wake can produce the second post inside the test deadline.
		Interval: time.Hour,
		CAFile:   writeTestCA(t, srv),
		Timeout:  2 * time.Second,
		logf:     func(string, ...any) {},
		Wake:     wake,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(ctx, cfg, func() Report {
			return Report{Schema: Schema, Kind: Kind, Instance: Instance{ID: "test", Health: "ok"}}
		})
	}()

	select {
	case <-posts:
	case <-time.After(2 * time.Second):
		t.Fatal("the first post never arrived")
	}
	wake <- struct{}{}
	select {
	case <-posts:
	case <-time.After(2 * time.Second):
		t.Fatal("the wake did not produce an immediate post")
	}
	cancel()
	<-done
}

func TestRunWithoutWakeUsesTheSleepSeam(t *testing.T) {
	const key = "diyo_secret_value"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	waited := make(chan time.Duration, 1)
	cfg := Config{
		Endpoint: srv.URL + "/api/v1/report",
		Key:      key,
		Interval: time.Hour,
		CAFile:   writeTestCA(t, srv),
		Timeout:  2 * time.Second,
		logf:     func(string, ...any) {},
		sleep: func(_ context.Context, d time.Duration) bool {
			select {
			case waited <- d:
			default:
			}
			return false
		},
	}
	Run(context.Background(), cfg, func() Report {
		return Report{Schema: Schema, Kind: Kind, Instance: Instance{ID: "test", Health: "ok"}}
	})
	select {
	case d := <-waited:
		if d != time.Hour {
			t.Fatalf("wait = %s, want the full interval", d)
		}
	default:
		t.Fatal("the sleep seam was not used")
	}
}
