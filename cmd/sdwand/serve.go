package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/endpointwatch"
	"github.com/hutchx86/diy-sdwan/internal/host"
	"github.com/hutchx86/diy-sdwan/internal/hubfw"
	"github.com/hutchx86/diy-sdwan/internal/hubwg"
	"github.com/hutchx86/diy-sdwan/internal/orchestrator"
	"github.com/hutchx86/diy-sdwan/internal/orchestrator/control"
	"github.com/hutchx86/diy-sdwan/internal/site"
	"github.com/hutchx86/diy-sdwan/internal/status"
	"github.com/hutchx86/diy-sdwan/internal/wgstats"
)

// endpointWatchConfig is the -check-hub-endpoint/-wanip-echo-url flags
// bundled together. See internal/endpointwatch's doc comment for why this
// only ever looks at the hub's own endpoint (hub-and-spoke only; a no-op
// under mesh topology since mesh isn't implemented yet).
type endpointWatchConfig struct {
	Enabled bool
	EchoURL string
}

// wgStatsConfig is the -wg-live-stats/-wg-iface flags bundled together.
// See internal/wgstats's doc comment: only meaningful when this process
// runs on the hub box itself, since that's the only side with a locally
// self-managed WireGuard interface to read.
type wgStatsConfig struct {
	Enabled   bool
	Interface string
}

// startHubForwarding reconciles the hub's iptables enforcement on startup and
// every 2 seconds, so exposure and disabled-peer changes apply promptly. It
// rewrites the chains only when the computed rule set changes or another
// tool removed or displaced them. The Reconciler keeps the previous set live
// until the new one is complete, so a rewrite never opens a gap.
func startHubForwarding(ctx context.Context, invPath, iface string) {
	fw := hubfw.Reconciler{Iface: iface}
	var last []hubfw.Rule
	appliedOnce := false
	apply := func() {
		inv, err := site.Load(invPath)
		if err != nil {
			log.Printf("sdwand: hub forwarding: loading inventory: %v", err)
			return
		}
		rules, err := hubfw.Desired(inv)
		if err != nil {
			log.Printf("sdwand: hub forwarding: %v", err)
			return
		}
		// Always reconcile once: an empty rule set is a real state that must
		// clear a chain left over from a previous run, not "nothing changed".
		// An unchanged rule set is re-applied only when another tool removed
		// or displaced the chains.
		if appliedOnce && slices.Equal(rules, last) {
			if fw.Intact(ctx, rules) {
				return
			}
			log.Printf("sdwand: hub forwarding: chains were changed outside sdwand, re-applying")
		}
		if err := fw.Apply(ctx, rules); err != nil {
			log.Printf("sdwand: hub forwarding: %v", err)
			return
		}
		last = rules
		appliedOnce = true
		log.Printf("sdwand: hub forwarding enforced (%d drop rules)", len(rules))
	}
	apply()
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				apply()
			}
		}
	}()
}

// cmdServe is the actual long-running daemon: it re-syncs every spoke's
// routes on a timer, and (if web.Addr is set) serves the management/
// statistics web UI, until asked to stop. This is the entry point systemd
// and the Docker image both run, see deploy/.
func cmdServe(invPath string, syncInterval time.Duration, web webConfig, watch endpointWatchConfig, wgStats wgStatsConfig, hubWG hubWGConfig) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	started := time.Now()
	hostStats := host.NewCollector()
	if hubWG.Enforce {
		startHubForwarding(ctx, invPath, hubWG.Iface)
	}

	repCfg, repEnvSet, err := orchestrator.ConfigFromEnv()
	if err != nil {
		return err
	}
	repMgr := orchestrator.NewManager(filepath.Join(filepath.Dir(invPath), "reporter.json"), repCfg, repEnvSet, log.Printf)

	tracker := status.NewTracker()
	driftTracker := endpointwatch.NewTracker()
	var fetchIP endpointwatch.Fetcher
	if watch.Enabled {
		fetchIP = endpointwatch.HTTPFetcher(watch.EchoURL, nil)
	}
	hubWGCache := hubwg.NewHashCache()

	uiServer := web.newUIServer(invPath, tracker, driftTracker, wgStats, hubWG, hubWGCache, repMgr)
	controlMgr := control.NewManager(filepath.Join(filepath.Dir(invPath), "control.json"), uiServer, log.Printf)
	uiServer.Control = controlMgr

	var httpServer *http.Server
	if web.Addr != "" {
		handler, err := web.buildHandler(uiServer)
		if err != nil {
			return err
		}
		httpServer = &http.Server{
			Addr:              web.Addr,
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       60 * time.Second,
			WriteTimeout:      120 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		go func() {
			log.Printf("sdwand: web UI listening on %s", web.Addr)
			if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("sdwand: web UI server error: %v", err)
			}
		}()
	}

	log.Printf("sdwand: starting, inventory=%s, sync-interval=%s", invPath, syncInterval)

	sync := func() {
		inv, err := site.Load(invPath)
		if err != nil {
			log.Printf("sdwand: loading inventory: %v", err)
			return
		}
		syncAllSpokes(ctx, inv, func(siteID string, err error) {
			tracker.Record(siteID, err)
			if err != nil {
				log.Printf("sdwand: syncing %q: %v", siteID, err)
				return
			}
			log.Printf("sdwand: synced %q", siteID)
		})

		if watch.Enabled && inv.Topology == site.TopologyHubSpoke {
			if hub := inv.Hub(); hub != nil {
				drift := endpointwatch.Check(ctx, *hub, fetchIP)
				driftTracker.Set(drift)
				if drift.Stale {
					log.Printf("sdwand: *** hub endpoint drifted: advertised %s, current public IP %s, "+
						"every spoke synced before this needs its .conf manually re-imported once the endpoint is updated (set-endpoint) ***",
						drift.Advertised, drift.Current)
				} else if drift.Err != "" {
					log.Printf("sdwand: checking hub endpoint drift: %s", drift.Err)
				}
			}
		}

		if hubWG.Enabled && inv.Topology == site.TopologyHubSpoke {
			if hub := inv.Hub(); hub != nil {
				applier := hubwg.Applier{Iface: hubWG.Iface, ConfigDir: hubWG.ConfigDir, Run: hubwg.ExecRunner()}
				applied, err := hubWGCache.GenerateAndApply(ctx, applier, hubwg.ExecRunner(), hubwg.DefaultForwardingDropIn, inv, *hub)
				if err != nil {
					log.Printf("sdwand: applying hub WireGuard config: %v", err)
				} else if applied {
					log.Printf("sdwand: applied hub WireGuard config to interface %q", hubWG.Iface)
				}
			}
		}
	}

	sync()

	// The reporter is independent of the web UI: it must run with -web-addr
	// empty and without OIDC. The manager starts it now if the environment or
	// reporter.json configured it; a later web UI save restarts it in place.
	var sampler *wgstats.Sampler
	if wgStats.Enabled {
		iface := wgStats.Interface
		if iface == "" {
			iface = "wg0"
		}
		sampler = wgstats.NewSampler(iface, wgstats.ExecRunner(), wgstats.DefaultRateInterval)
	}
	hostname, _ := os.Hostname()
	wgErrLogged := false
	certCache := newCertStatusCache(time.Minute)
	snapshot := func() orchestrator.Report {
		in := orchestrator.Input{
			Now:          time.Now(),
			Started:      started,
			SyncInterval: syncInterval,
			FallbackID:   hostname,
			Host:         hostStats.Sample(),
		}
		inv, err := site.Load(invPath)
		if err != nil {
			return orchestrator.Build(in)
		}
		in.Inventory = inv
		in.Status = tracker.All()
		in.Drift = driftTracker.Get()
		in.Capabilities = uiServer.ControlCapabilities()
		in.CertStatus = certCache.get(ctx, inv, uiServer.PinCert)
		if sampler != nil {
			stats, rates, err := sampler.Sample(ctx)
			if err != nil {
				if !wgErrLogged {
					log.Printf("sdwand: reporter: sampling WireGuard stats: %v", err)
					wgErrLogged = true
				}
			} else {
				wgErrLogged = false
				in.WgstatsAvailable = true
				in.Peers = stats.Peers
				in.Rates = rates
			}
		}
		return orchestrator.Build(in)
	}
	repMgr.Start(ctx, snapshot)

	// A control configuration error turns the control loop off and is shown
	// on the settings page; it must not stop route sync or the web UI.
	_ = controlMgr.Start(ctx, repMgr.Status())

	ticker := time.NewTicker(syncInterval)
	defer ticker.Stop()
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-ticker.C:
			sync()
		}
	}

	log.Print("sdwand: shutting down")
	if httpServer != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("sdwand: web UI shutdown: %v", err)
		}
	}
	return nil
}

// certStatuses checks each site's live console certificate against the
// pinned fingerprint for the report. A fetch failure is reported as
// unavailable, not as a changed certificate; the orchestrator only raises
// the red re-pin banner for changed.
func certStatuses(ctx context.Context, inv *site.Inventory, fetch func(context.Context, string) (string, error)) map[string]string {
	if inv == nil || fetch == nil {
		return nil
	}
	out := make(map[string]string)
	for _, st := range inv.Sites {
		if st.ConsoleAddr == "" {
			continue
		}
		if st.ConsoleCertFingerprint == "" {
			out[st.ID] = "unpinned"
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		fp, err := fetch(cctx, st.ConsoleAddr)
		cancel()
		switch {
		case err != nil:
			out[st.ID] = "unavailable"
		case strings.EqualFold(fp, st.ConsoleCertFingerprint):
			out[st.ID] = "ok"
		default:
			out[st.ID] = "changed"
		}
	}
	return out
}

type certStatusCache struct {
	mu     sync.Mutex
	ttl    time.Duration
	at     time.Time
	status map[string]string
}

func newCertStatusCache(ttl time.Duration) *certStatusCache {
	if ttl <= 0 {
		ttl = time.Minute
	}
	return &certStatusCache{ttl: ttl}
}

func (c *certStatusCache) get(ctx context.Context, inv *site.Inventory, fetch func(context.Context, string) (string, error)) map[string]string {
	c.mu.Lock()
	if c.status != nil && time.Since(c.at) < c.ttl {
		out := make(map[string]string, len(c.status))
		for k, v := range c.status {
			out[k] = v
		}
		c.mu.Unlock()
		return out
	}
	c.mu.Unlock()

	out := certStatuses(ctx, inv, fetch)
	c.mu.Lock()
	c.at = time.Now()
	c.status = out
	c.mu.Unlock()
	return out
}
