// Package webui is the sdwand's management/statistics web UI:
// server-rendered HTML, no JS framework, protected by whatever auth
// middleware the caller wraps it in (see cmd/sdwand, which wires
// in internal/oidcauth). This package itself has no opinion on auth, it
// just serves html/http, so it can be unit tested without a real IdP.
package webui

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/endpointwatch"
	"github.com/hutchx86/diy-sdwan/internal/firewallsync"
	"github.com/hutchx86/diy-sdwan/internal/hubwg"
	"github.com/hutchx86/diy-sdwan/internal/orchestrator"
	"github.com/hutchx86/diy-sdwan/internal/orchestrator/control"
	"github.com/hutchx86/diy-sdwan/internal/routesync"
	"github.com/hutchx86/diy-sdwan/internal/site"
	"github.com/hutchx86/diy-sdwan/internal/status"
	"github.com/hutchx86/diy-sdwan/internal/websession"
	"github.com/hutchx86/diy-sdwan/internal/wgconf"
	"github.com/hutchx86/diy-sdwan/internal/wgstats"
)

//go:embed templates/*.html
var templateFS embed.FS

// Each page template defines a block named "content"; parsing layout.html
// together with exactly one page file per template.Template avoids every
// page's "content" block colliding in one shared set (which is what a
// single template.ParseFS(templates/*.html) would do, silently picking
// whichever file parsed last).
var (
	dashboardTmpl = parsePage("dashboard.html")
	newSiteTmpl   = parsePage("new_site.html")
	wgconfTmpl    = parsePage("wgconf.html")
	settingsTmpl  = parsePage("settings.html")
	topologyTmpl  = parsePage("topology.html")
	deleteTmpl    = parsePage("delete_site.html")
	importTmpl    = parsePage("import.html")
)

func parsePage(file string) *template.Template {
	return template.Must(template.ParseFS(templateFS, "templates/layout.html", "templates/_exposure.html", "templates/"+file))
}

// errSiteNotFound signals, from inside a site.Update mutation, that the
// requested site id isn't in the inventory, so the handler can still
// answer 404 instead of rendering an edit form for a site that's gone.
var errSiteNotFound = errors.New("site not found")

// Reporter is the settings page's handle on the orchestrator reporter. The
// production implementation is *orchestrator.Manager; tests use a fake.
type Reporter interface {
	Status() orchestrator.Status
	Update(orchestrator.Config) error
	Disable() error
	// ReportNow posts one report immediately; it backs the
	// orchestrator.retry control action.
	ReportNow()
}

// ControlLoop is the settings page's handle on the control loop. The
// production implementation is *control.Manager. Reconfigure is called after
// every reporter or control key change, so the loop follows the settings
// without a restart.
type ControlLoop interface {
	Reconfigure(orchestrator.Status) error
	Status() control.LoopStatus
}

// Server holds everything the handlers need. InvPath is re-read on every
// request rather than cached in memory, simplest-correct model given the
// expected request volume (an admin UI, not a hot path), and it means the
// UI always reflects whatever the CLI or serve loop most recently wrote.
type Server struct {
	InvPath               string
	ClientFactory         routesync.ClientFactory
	FirewallClientFactory firewallsync.ClientFactory
	Status                *status.Tracker
	// EndpointDrift is nil in tests that don't care about it, render
	// treats that the same as "never checked yet".
	EndpointDrift *endpointwatch.Tracker
	// WGStatsRunner is nil unless live tunnel stats are wanted (and, in
	// practice, unless this process is running on the hub box itself:
	// see internal/wgstats). WGInterface defaults to "wg0" when empty, and
	// WGStatsInterval (the spacing between the two counter readings a
	// throughput rate is derived from) defaults to
	// wgstats.DefaultRateInterval when zero. The Sampler built from these
	// is cached in wgStatsSampler/wgStatsMu.
	WGStatsRunner   wgstats.Runner
	WGInterface     string
	WGStatsInterval time.Duration

	wgStatsMu      sync.Mutex
	wgStatsSampler *wgstats.Sampler
	// HubWGApplier is nil unless this process manages the hub's own
	// WireGuard interface (-manage-hub-wg, see internal/hubwg). When
	// set, every handler that adds/edits/removes a site re-applies the
	// hub's config afterward via HubWGCache, so wg0 cannot go stale after
	// a change made through the web UI (the CLI and serve's own periodic
	// loop already cover it).
	HubWGApplier    *hubwg.Applier
	HubWGForwardRun hubwg.Runner
	HubWGCache      *hubwg.HashCache
	// HubWGForwardingDropIn defaults to hubwg.DefaultForwardingDropIn
	// when empty, overridable so tests aren't stuck touching a real
	// system path (see hubwg.EnableForwarding/GenerateAndApply, which
	// take this for the same reason).
	HubWGForwardingDropIn string
	// PinCert fetches a console's HTTPS leaf-certificate SHA-256 (see
	// unifi.FetchCertFingerprint), backing the "pin certificate" button on
	// a site page. Nil leaves the button out / returns 503.
	PinCert func(ctx context.Context, addr string) (string, error)
	// Reporter, when non-nil, lets /settings configure the orchestrator
	// reporter. Nil in tests and in builds that do not wire it.
	Reporter Reporter
	// ControlKeyPath is control.json. Empty disables the control key form.
	ControlKeyPath string
	// Control is the running control loop, or nil when there is none (tests,
	// CLI-only use).
	Control ControlLoop
	// ControlKeyEnvSet is true when DIYSDWAN_ORCHESTRATOR_CONTROL_KEY wins.
	ControlKeyEnvSet bool
}

// syncAllSpokes reconciles routes and firewall policies for every non-hub
// site in inv, recording each result. Used after any inventory change that
// can alter more than just the edited site's desired state, adding or
// deleting a site, or changing its LAN subnets or exposure (see
// routesync.Desired, which every spoke computes from every other site).
func (s *Server) syncAllSpokes(ctx context.Context, inv *site.Inventory) {
	for _, st := range inv.Sites {
		if st.Role == site.RoleHub {
			continue
		}
		s.Status.Record(st.ID, s.syncSite(ctx, inv, st))
	}
}

// reapplyHubWG re-applies the hub's WireGuard config if this Server
// manages it (HubWGApplier != nil) and inv is hub-and-spoke with a hub
// present, a no-op otherwise (mesh topology, no hub yet, or
// -manage-hub-wg simply not enabled on this process). Errors are logged,
// not returned: a stale wg0 is worth surfacing in the log, but must
// never turn "the site was saved" into an HTTP error for the operator:
// the inventory write already succeeded and is the source of truth
// either way.
func (s *Server) reapplyHubWG(ctx context.Context, inv *site.Inventory) {
	if s.HubWGApplier == nil || inv.Topology != site.TopologyHubSpoke {
		return
	}
	hub := inv.Hub()
	if hub == nil {
		return
	}
	dropIn := s.HubWGForwardingDropIn
	if dropIn == "" {
		dropIn = hubwg.DefaultForwardingDropIn
	}
	applied, err := s.HubWGCache.GenerateAndApply(ctx, *s.HubWGApplier, s.HubWGForwardRun, dropIn, inv, *hub)
	if err != nil {
		log.Printf("webui: applying hub WireGuard config: %v", err)
	} else if applied {
		log.Printf("webui: applied hub WireGuard config to interface %q", s.HubWGApplier.Iface)
	}
}

// syncSite reconciles both routes and firewall policies for one non-hub
// site, mirroring cmd/sdwand's syncAllSpokes: on a subnet conflict,
// routesync.Reconcile has already paused its own managed routes and
// returned a *site.ConflictError, so firewallsync is paused explicitly
// too rather than skipped (firewallsync.Reconcile never got a chance to
// run, and for a conflict routesync found in a manually-created route, it
// never would have detected it anyway). A no-op for the hub.
func (s *Server) syncSite(ctx context.Context, inv *site.Inventory, target site.Site) error {
	if target.Role == site.RoleHub {
		return nil
	}
	err := routesync.Reconcile(ctx, s.ClientFactory, inv, target)
	var conflictErr *site.ConflictError
	switch {
	case errors.As(err, &conflictErr):
		if pauseErr := firewallsync.Pause(ctx, s.FirewallClientFactory, target); pauseErr != nil {
			err = fmt.Errorf("%w (additionally failed to pause firewall: %v)", err, pauseErr)
		}
	case err == nil:
		err = firewallsync.Reconcile(ctx, s.FirewallClientFactory, inv, target)
	}
	return err
}

// Routes returns the unauthenticated handler tree, wrap it in an auth
// middleware before serving it (see cmd/sdwand).
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleTopology)
	mux.HandleFunc("GET /sites", s.handleDashboard)
	mux.HandleFunc("GET /sites/new", s.handleNewSiteForm)
	mux.HandleFunc("POST /sites/new", s.handleCreateSite)
	mux.HandleFunc("POST /sites/{id}/sync", s.handleSyncSite)
	mux.HandleFunc("GET /sites/{id}/edit", s.handleEditSiteForm)
	mux.HandleFunc("POST /sites/{id}/edit", s.handleUpdateSite)
	mux.HandleFunc("GET /sites/{id}/wgconf", s.handleWGConf)
	mux.HandleFunc("GET /sites/{id}/wgconf/download", s.handleWGConfDownload)
	mux.HandleFunc("POST /sites/{id}/routes/{peer}/toggle", s.handleToggleRoutes)
	mux.HandleFunc("POST /sites/{id}/pin-cert", s.handlePinCert)
	mux.HandleFunc("GET /sites/{id}/delete", s.handleDeleteConfirmForm)
	mux.HandleFunc("POST /sites/{id}/delete", s.handleDeleteSite)
	mux.HandleFunc("GET /settings", s.handleSettingsForm)
	mux.HandleFunc("POST /settings/reporter", s.handleUpdateReporter)
	mux.HandleFunc("POST /settings/adopt", s.handleAdopt)
	mux.HandleFunc("POST /settings/reporter/retry", s.handleRetryReporter)
	mux.HandleFunc("POST /settings/control", s.handleUpdateControlKey)
	mux.HandleFunc("POST /theme", s.handleSetTheme)
	mux.HandleFunc("GET /topology", s.handleTopology)
	mux.HandleFunc("GET /export", s.handleExport)
	mux.HandleFunc("GET /import", s.handleImportForm)
	mux.HandleFunc("POST /import", s.handleImport)
	mux.HandleFunc("GET /throughput", s.handleThroughput)
	return mux
}

type siteView struct {
	site.Site
	Status     statusView
	Throughput throughputView
	// DisabledOut is the display names of peers whose routes out of this
	// site have been manually disabled (this site's own DisabledPeers);
	// DisabledIn is the names of sites that have disabled their routes to
	// this site. Either being non-empty drives the card's alarm pill.
	DisabledOut []string
	DisabledIn  []string
}

func (v siteView) HasDisabledRoutes() bool {
	return len(v.DisabledOut) > 0 || len(v.DisabledIn) > 0
}

type statusView struct {
	Known  bool
	OK     bool
	Err    string
	Paused bool
	When   string
}

func toStatusView(s status.SiteStatus, known bool) statusView {
	if !known {
		return statusView{}
	}
	return statusView{Known: true, OK: s.OK, Err: s.Err, Paused: s.Paused, When: s.LastSyncTime.Format(time.RFC3339)}
}

// throughputPollMillis is how often the monitoring pages poll the JSON
// throughput endpoint and update only the rate elements, without reloading
// the rest of the page. Two seconds is the shortest interval that reliably
// clears the sampler's one-second DefaultRateInterval, so each poll gets a
// fresh rate without forcing the sampler to wait an extra interval.
const throughputPollMillis = 2000

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	inv, err := site.Load(s.InvPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	perPeer, _, err := s.sampleThroughput(r.Context())
	if err != nil {
		log.Printf("webui: sampling throughput for dashboard: %v", err)
	}

	views := make([]siteView, 0, len(inv.Sites))
	for _, st := range inv.Sites {
		statusRecord, known := s.Status.Get(st.ID)
		v := siteView{Site: st, Status: toStatusView(statusRecord, known)}
		if rate, ok := perPeer[st.WireGuard.PublicKey]; ok {
			v.Throughput = rate
		}
		for _, pid := range st.DisabledPeers {
			name := pid
			if peer := inv.Find(pid); peer != nil {
				name = displayName(*peer)
			}
			v.DisabledOut = append(v.DisabledOut, name)
		}
		for _, other := range inv.Sites {
			if other.PeerDisabled(st.ID) {
				v.DisabledIn = append(v.DisabledIn, displayName(other))
			}
		}
		views = append(views, v)
	}

	s.render(w, r, dashboardTmpl, map[string]any{
		"Title":                "sites",
		"Topology":             inv.Topology,
		"Sites":                views,
		"ThroughputPollMillis": throughputPollMillis,
	})
}

// exposurePeer is one selectable peer in the exposure widget.
type exposurePeer struct {
	ID      string
	Name    string
	Subnets []string
}

// exposureView is what the shared "exposure" template needs. The widget is
// deliberately symmetric: one site set applies both ways, matching the
// default the operator wants (see site.Exposure). The stored model keeps
// egress and ingress separate so an asymmetric editor can be added later
// without a data migration.
type exposureView struct {
	// AllSites is the fully-open default, reach every site, reachable by
	// every site. When set, the detail controls are hidden and unused.
	AllSites bool
	Peers    []exposurePeer
	Sites    map[string]bool // selected peer IDs (when !AllSites)
	// HasSelectedSites mirrors len(Sites) > 0 for the template.
	HasSelectedSites bool

	// Egress subnet refinement: all of the selected sites' subnets, or a
	// chosen subset.
	EgressAllSubnets bool
	EgressSubnets    map[string]bool

	// Ingress subnet refinement: all of this site's own subnets, or a
	// chosen subset.
	IngressAllSubnets bool
	IngressSubnets    map[string]bool
	SelfSubnets       []string
}

// exposureViewFor builds the widget state for selfID from an existing
// exposure policy (nil = fully open). selfSubnets is selfID's declared LAN
// subnets, empty at add-site time (the operator is still typing them; the
// form's JS fills the checklist from the LAN-subnet inputs).
func exposureViewFor(inv *site.Inventory, selfID string, selfSubnets []string, e *site.Exposure) *exposureView {
	v := &exposureView{
		Sites:            map[string]bool{},
		EgressSubnets:    map[string]bool{},
		IngressSubnets:   map[string]bool{},
		SelfSubnets:      selfSubnets,
		EgressAllSubnets: true, IngressAllSubnets: true,
	}
	if inv == nil {
		v.AllSites = true
		return v
	}
	for _, s := range inv.Sites {
		if s.ID == selfID || s.Role == site.RoleHub {
			continue
		}
		v.Peers = append(v.Peers, exposurePeer{ID: s.ID, Name: displayName(s), Subnets: s.LANSubnets})
	}
	if e == nil || (e.EgressAll && e.IngressAll) {
		v.AllSites = true
		return v
	}
	// The editor is symmetric (one peer set, applied both ways), but the
	// stored policy is directional. Show a peer only when *both* directions
	// allow it, so a hand-edited asymmetric policy can only be narrowed by
	// editing, never silently widened (e.g. "egress to B but B may not
	// reach me" must not come back as "B may reach me" after a save).
	egressAllowed := allowedPeers(e.EgressAll, v.Peers, e.Egress)
	ingressAllowed := allowedPeers(e.IngressAll, v.Peers, e.Ingress)
	for id := range egressAllowed {
		if ingressAllowed[id] {
			v.Sites[id] = true
		}
	}
	for _, p := range e.Egress {
		if !p.AllSubnets {
			v.EgressAllSubnets = false
			for _, sn := range p.Subnets {
				v.EgressSubnets[sn] = true
			}
		}
	}
	for _, p := range e.Ingress {
		if !p.AllSubnets {
			v.IngressAllSubnets = false
			for _, sn := range p.Subnets {
				v.IngressSubnets[sn] = true
			}
		}
	}
	v.HasSelectedSites = len(v.Sites) > 0
	return v
}

// allowedPeers is the set of peer IDs a direction permits: every peer when
// the direction is all-open, otherwise just the explicitly listed ones.
func allowedPeers(all bool, peers []exposurePeer, entries []site.PeerExposure) map[string]bool {
	out := make(map[string]bool)
	if all {
		for _, p := range peers {
			out[p.ID] = true
		}
		return out
	}
	for _, p := range entries {
		out[p.SiteID] = true
	}
	return out
}

// exposureFromRequest parses the exposure widget's form fields back into a
// policy. Returns nil (fully open) when the form didn't render the widget at
// all, e.g. a non-browser client, presence of the hidden "exposure" marker
// is what distinguishes "widget omitted" from "widget submitted with the
// fully-open option off". All sites selected maps back to an explicit
// all-open policy; everything else is a restricted peer set.
func exposureFromRequest(inv *site.Inventory, r *http.Request) *site.Exposure {
	if !r.Form.Has("exposure") {
		return nil
	}
	if r.FormValue("allSites") != "" {
		return &site.Exposure{EgressAll: true, IngressAll: true}
	}
	selected := uniqueStrings(r.Form["site"])
	egressPicked := stringSet(r.Form["egressSubnet"])
	ingressPicked := uniqueStrings(r.Form["ingressSubnet"])
	egressAll := r.FormValue("egressAllSubnets") != ""
	ingressAll := r.FormValue("ingressAllSubnets") != ""
	e := &site.Exposure{}
	for _, sid := range selected {
		egress := site.PeerExposure{SiteID: sid, AllSubnets: egressAll}
		if !egressAll && inv != nil {
			if remote := inv.Find(sid); remote != nil {
				for _, sn := range remote.LANSubnets {
					if egressPicked[sn] {
						egress.Subnets = append(egress.Subnets, sn)
					}
				}
			}
		}
		e.Egress = append(e.Egress, egress)

		ingress := site.PeerExposure{SiteID: sid, AllSubnets: ingressAll}
		if !ingressAll {
			ingress.Subnets = append(ingress.Subnets, ingressPicked...)
		}
		e.Ingress = append(e.Ingress, ingress)
	}
	return e
}

// disabledLinkView is one administratively disabled route relationship, for
// the global alarm banner.
type disabledLinkView struct {
	SiteID, SiteName string
	PeerID, PeerName string
}

// disabledLinks returns every disabled egress relationship in inv, in site
// order. Used for the alarm banner and the overview marks.
func disabledLinks(inv *site.Inventory) []disabledLinkView {
	if inv == nil {
		return nil
	}
	var out []disabledLinkView
	for _, s := range inv.Sites {
		for _, pid := range s.DisabledPeers {
			name := pid
			if peer := inv.Find(pid); peer != nil {
				name = displayName(*peer)
			}
			out = append(out, disabledLinkView{
				SiteID: s.ID, SiteName: displayName(s),
				PeerID: pid, PeerName: name,
			})
		}
	}
	return out
}

// peerRouteView is one destination spoke's reachable subnets on the site
// detail page, grouped so the whole group shares a single enable/disable
// toggle (site.DisabledPeers is per-peer, not per-subnet).
type peerRouteView struct {
	SiteID   string
	SiteName string
	Disabled bool
	Subnets  []string
}

// groupByPeer folds routesync.ReachableSubnets into one entry per
// destination site, preserving the order the subnets were computed in.
func groupByPeer(subnets []routesync.ReachableSubnet) []peerRouteView {
	var out []peerRouteView
	index := make(map[string]int)
	for _, s := range subnets {
		i, ok := index[s.SiteID]
		if !ok {
			out = append(out, peerRouteView{SiteID: s.SiteID, SiteName: s.SiteName, Disabled: s.Disabled})
			i = len(out) - 1
			index[s.SiteID] = i
		}
		out[i].Subnets = append(out[i].Subnets, s.CIDR)
	}
	return out
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func stringSet(in []string) map[string]bool {
	out := make(map[string]bool, len(in))
	for _, s := range in {
		if s != "" {
			out[s] = true
		}
	}
	return out
}

func (s *Server) handleNewSiteForm(w http.ResponseWriter, r *http.Request) {
	inv, err := site.Load(s.InvPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.render(w, r, newSiteTmpl, map[string]any{
		"Title":    "add site",
		"Exposure": exposureViewFor(inv, "", nil, nil),
	})
}

func (s *Server) handleCreateSite(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}

	var lanSubnets []string
	for _, v := range r.Form["lanCIDR"] {
		if v != "" {
			lanSubnets = append(lanSubnets, v)
		}
	}

	id := r.FormValue("id")
	role := site.Role(r.FormValue("role"))
	kind := site.Kind(r.FormValue("kind"))
	certURL := r.FormValue("consoleCertURL")
	lanAddress := r.FormValue("lanAddress")
	inv, err := site.Update(s.InvPath, func(inv *site.Inventory) error {
		if kind == site.KindFritzbox {
			if _, err := inv.AddFritzbox(
				id, r.FormValue("name"), lanAddress, lanSubnets,
			); err != nil {
				return err
			}
		} else if _, err := inv.AddSite(
			id, r.FormValue("name"), r.FormValue("consoleAddr"), r.FormValue("apiKey"),
			lanSubnets, role,
		); err != nil {
			return err
		}
		if r.Form.Has("consoleCertURL") {
			if err := inv.SetConsoleCertURL(id, certURL); err != nil {
				return err
			}
		}
		if r.Form.Has("exposure") {
			if err := inv.SetExposure(id, exposureFromRequest(inv, r)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		// Re-render with the operator's exposure choices intact (self
		// subnets are the ones they just typed, since the new site may not
		// have been added yet).
		vi := inv
		if vi == nil {
			vi, _ = site.Load(s.InvPath)
		}
		s.render(w, r, newSiteTmpl, map[string]any{
			"Title": "add site", "Error": err.Error(),
			"ConsoleCertURL": certURL,
			"Kind":           kind,
			"LANAddress":     lanAddress,
			"Exposure":       exposureViewFor(vi, id, lanSubnets, exposureFromRequest(vi, r)),
		})
		return
	}
	s.reapplyHubWG(r.Context(), inv)
	s.syncAllSpokes(r.Context(), inv)
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) handleSyncSite(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	inv, err := site.Load(s.InvPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	target := inv.Find(id)
	if target == nil {
		http.NotFound(w, r)
		return
	}
	err = s.syncSite(context.Background(), inv, *target)
	s.Status.Record(id, err)
	http.Redirect(w, r, redirectTarget(r), http.StatusFound)
}

// redirectTarget returns the form field "return" if it's present and
// looks like a safe same-site relative path, else "/". Guards against an
// open-redirect via a protocol-relative ("//evil.com") or absolute URL
// smuggled into the field.
func redirectTarget(r *http.Request) string {
	ret := r.FormValue("return")
	if ret == "" {
		return "/"
	}
	u, err := url.Parse(ret)
	if err != nil || u.IsAbs() || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	if !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") || strings.Contains(u.Path, "\\") {
		return "/"
	}
	return u.RequestURI()
}

// handleEditSiteForm preserves links to the old standalone edit page by
// sending them to the site detail page, which now carries the edit form.
func (s *Server) handleEditSiteForm(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/sites/"+r.PathValue("id")+"/wgconf", http.StatusFound)
}

// handleUpdateSite saves a site's edited LAN subnets and exposure policy,
// then re-syncs routes for every non-hub site in the inventory, not just
// this one, every spoke's desired routes are computed from every *other*
// site's LAN subnets and exposure (see routesync.Desired), so a change here
// can affect what every other console needs pushed to it.
func (s *Server) handleUpdateSite(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}

	var subnets []string
	for _, v := range r.Form["lanCIDR"] {
		if v != "" {
			subnets = append(subnets, v)
		}
	}

	certURL := r.FormValue("consoleCertURL")
	lanAddress := r.FormValue("lanAddress")
	endpoint := strings.TrimSpace(r.FormValue("endpoint"))
	inv, err := site.Update(s.InvPath, func(inv *site.Inventory) error {
		target := inv.Find(id)
		if target == nil {
			return errSiteNotFound
		}
		if err := inv.SetLANSubnets(id, subnets); err != nil {
			return err
		}
		// Only the hub advertises an endpoint. It is baked into every spoke's
		// imported config, so changing it needs a manual re-import per spoke;
		// the form says so.
		if target.Role == site.RoleHub && r.Form.Has("endpoint") {
			if err := site.ValidateAdvertisedEndpoint(endpoint); err != nil {
				return err
			}
			target.WireGuard.AdvertisedEndpoint = endpoint
		}
		if target.IsFritzbox() && r.Form.Has("lanAddress") {
			if err := inv.SetFritzboxLANAddress(id, lanAddress); err != nil {
				return err
			}
		}
		if r.Form.Has("consoleCertURL") {
			if err := inv.SetConsoleCertURL(id, certURL); err != nil {
				return err
			}
		}
		if r.Form.Has("exposure") {
			if err := inv.SetExposure(id, exposureFromRequest(inv, r)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errSiteNotFound) {
			http.NotFound(w, r)
			return
		}
		vi := inv
		if vi == nil {
			vi, _ = site.Load(s.InvPath)
		}
		var target *site.Site
		if vi != nil {
			target = vi.Find(id)
		}
		if target == nil {
			http.NotFound(w, r)
			return
		}
		// Re-render the detail page with the submitted values so a rejected
		// edit keeps what the operator typed, not the saved inventory.
		data := s.siteDetailData(r, vi, target)
		data["LANSubnets"] = subnets
		data["ConsoleCertURL"] = certURL
		data["LANAddress"] = lanAddress
		data["AdvertisedEndpoint"] = endpoint
		data["Exposure"] = exposureViewFor(vi, id, subnets, exposureFromRequest(vi, r))
		data["FormError"] = err.Error()
		s.render(w, r, wgconfTmpl, data)
		return
	}

	s.syncAllSpokes(r.Context(), inv)
	s.reapplyHubWG(r.Context(), inv)

	dest := "/sites/" + id + "/wgconf"
	if len(inv.Warnings) > 0 {
		dest += "?notice=" + url.QueryEscape(strings.Join(inv.Warnings, "; "))
	}
	http.Redirect(w, r, dest, http.StatusFound)
}

// deleteConfirmWord is what the operator must type (exactly) on the delete
// confirmation page before a site is removed, a deliberate speed bump for
// an action that also tears down its console-side routes/policies.
const deleteConfirmWord = "Delete"

// handleDeleteConfirmForm renders the "type Delete to confirm" page for a
// site (GET /sites/{id}/delete). The dashboard and site-detail delete
// actions point here rather than posting straight to handleDeleteSite.
func (s *Server) handleDeleteConfirmForm(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	inv, err := site.Load(s.InvPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	target := inv.Find(id)
	if target == nil {
		http.NotFound(w, r)
		return
	}
	if target.Role == site.RoleHub {
		http.Error(w, "the hub can't be deleted this way", http.StatusBadRequest)
		return
	}
	s.render(w, r, deleteTmpl, map[string]any{
		"Title": "delete site", "SiteID": id, "SiteName": displayName(*target),
	})
}

// handleDeleteSite removes a spoke from the inventory, best-effort deletes
// what this daemon managed on its console, then re-syncs every remaining
// spoke because each one derives its state from every other site's subnets.
// The form must confirm the deletion exactly; otherwise nothing changes.
func (s *Server) handleDeleteSite(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}

	inv, err := site.Load(s.InvPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	target := inv.Find(id)
	if target == nil {
		http.NotFound(w, r)
		return
	}
	if target.Role == site.RoleHub {
		http.Error(w, "the hub can't be deleted this way", http.StatusBadRequest)
		return
	}
	if r.FormValue("confirm") != deleteConfirmWord {
		s.render(w, r, deleteTmpl, map[string]any{
			"Title": "delete site", "SiteID": id, "SiteName": displayName(*target),
			"Error": fmt.Sprintf("Type %q exactly to confirm.", deleteConfirmWord),
		})
		return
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
		if errors.Is(err, errSiteNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// A FRITZ!Box has no console to clean up on, its config is a manual
	// import and its routes/firewall live in the AVM UI, not something this
	// sdwand ever pushed.
	//
	// The inventory is already committed, so cleanup must not be cancelled
	// by a client disconnect: there is no future sync that could rediscover
	// the removed site.
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if removed.IsUniFi() {
		if err := routesync.Cleanup(cleanupCtx, s.ClientFactory, removed); err != nil {
			log.Printf("webui: cleaning up routes for deleted site %q: %v", id, err)
		}
		if err := firewallsync.Cleanup(cleanupCtx, s.FirewallClientFactory, removed); err != nil {
			log.Printf("webui: cleaning up firewall policies for deleted site %q: %v", id, err)
		}
	}

	s.syncAllSpokes(cleanupCtx, inv)
	s.reapplyHubWG(cleanupCtx, inv)

	http.Redirect(w, r, "/sites", http.StatusFound)
}

// siteDetailData builds the single site page: its current state, the edit
// form for its network and reachability policy, its route policy and the
// WireGuard config. handleUpdateSite reuses it to re-render after a rejected
// edit.
func (s *Server) siteDetailData(r *http.Request, inv *site.Inventory, target *site.Site) map[string]any {
	id := target.ID
	statusRecord, known := s.Status.Get(id)
	overlayCIDR := inv.OverlayCIDR
	if overlayCIDR == "" {
		overlayCIDR = site.DefaultOverlayCIDR
	}
	data := map[string]any{
		"Title":              "site",
		"SiteID":             id,
		"SiteName":           displayName(*target),
		"Role":               target.Role,
		"Kind":               string(siteKind(*target)),
		"ConsoleAddr":        target.ConsoleAddr,
		"FritzboxLANAddress": fritzboxLANAddress(*target),
		"LANSubnets":         target.LANSubnets,
		"LANAddress":         fritzboxLANAddress(*target),
		"ConsoleCertURL":     target.ConsoleCertURL,
		"AdvertisedEndpoint": target.WireGuard.AdvertisedEndpoint,
		"ListenPort":         target.WireGuard.ListenPort,
		"OverlayCIDR":        overlayCIDR,
		"PinnedCert":         target.ConsoleCertFingerprint,
		"CertURL":            target.ConsoleCertURL,
		"Status":             toStatusView(statusRecord, known),
		"Exposure":           exposureViewFor(inv, id, target.LANSubnets, target.Exposure),
	}

	// Reachable subnets and the config itself can fail independently (e.g.
	// a hub with no advertised endpoint yet breaks config generation but
	// not route computation), each gets its own error, so one failure
	// doesn't blank out information the other can still show.
	if reachable, err := routesync.ReachableSubnets(inv, *target); err != nil {
		data["ReachableErr"] = err.Error()
	} else {
		data["PeerRoutes"] = groupByPeer(reachable)
	}

	text, genErr := generateSiteConfig(inv, *target)
	if genErr != nil {
		data["ConfigError"] = genErr.Error()
	} else {
		data["Config"] = text
	}

	if live, err := s.liveTunnelView(r.Context(), inv, *target); err != nil {
		data["LiveErr"] = err.Error()
	} else if live != nil {
		data["Live"] = live
	}

	return data
}

func (s *Server) handleWGConf(w http.ResponseWriter, r *http.Request) {
	inv, err := site.Load(s.InvPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	target := inv.Find(r.PathValue("id"))
	if target == nil {
		http.NotFound(w, r)
		return
	}

	data := s.siteDetailData(r, inv, target)
	if e := r.URL.Query().Get("cert_error"); e != "" {
		data["CertError"] = e
	}
	if notice := r.URL.Query().Get("notice"); notice != "" {
		data["Notice"] = notice
	}
	s.render(w, r, wgconfTmpl, data)
}

// handleToggleRoutes turns the routes from one site (id) to one destination
// peer on or off: the peer is added to (or removed from) the site's
// DisabledPeers list, then the site is re-synced so routesync pushes the
// managed route with Enabled=false (or back to true). Only this site's own
// egress routes are affected, the peer's route back is its own setting.
// The button lives in the "Reachable through this tunnel" table on the site
// detail page, one per destination spoke.
func (s *Server) handleToggleRoutes(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	peer := r.PathValue("peer")

	inv, err := site.Update(s.InvPath, func(inv *site.Inventory) error {
		target := inv.Find(id)
		if target == nil {
			return errSiteNotFound
		}
		var peers []string
		removed := false
		for _, p := range target.DisabledPeers {
			if p == peer {
				removed = true
				continue
			}
			peers = append(peers, p)
		}
		if !removed {
			peers = append(peers, peer)
		}
		return inv.SetDisabledPeers(id, peers)
	})
	if err != nil {
		if errors.Is(err, errSiteNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if target := inv.Find(id); target != nil {
		s.Status.Record(id, s.syncSite(r.Context(), inv, *target))
	}
	http.Redirect(w, r, "/sites/"+id+"/wgconf", http.StatusFound)
}

// wgLiveView is the human-readable form of a spoke's current tunnel state
// on the hub, see internal/wgstats. Fields are pre-formatted so the
// template stays free of unit-conversion/time-math logic.
type wgLiveView struct {
	Connected        bool
	LastHandshake    string
	RxHuman, TxHuman string
	Keepalive        string
	// Current throughput, derived from two counter readings. RateRx/RateTx
	// are empty when no rate could be computed; RateWindow is the interval
	// it was averaged over (e.g. "1.0s").
	RateRx, RateTx string
	RateWindow     string
}

// wgSampler lazily builds (and caches) the Sampler for this server's
// configured runner, or returns nil when no runner is configured. Lazy so
// the Server can be constructed as a plain struct (as tests and web.go do)
// without wiring a Sampler up front, and cached so the previous counter
// reading survives between requests.
func (s *Server) wgSampler() *wgstats.Sampler {
	if s.WGStatsRunner == nil {
		return nil
	}
	s.wgStatsMu.Lock()
	defer s.wgStatsMu.Unlock()
	if s.wgStatsSampler == nil {
		iface := s.WGInterface
		if iface == "" {
			iface = "wg0"
		}
		s.wgStatsSampler = wgstats.NewSampler(iface, s.WGStatsRunner, s.WGStatsInterval)
	}
	return s.wgStatsSampler
}

// liveTunnelView collects and formats target's live tunnel state from the
// hub's own local WireGuard interface. Returns (nil, nil) when there's
// nothing to show, no WGStatsRunner configured, mesh topology, the hub
// itself, or a spoke that hasn't generated a WireGuard identity yet, so
// callers can tell "nothing to show" apart from "tried and failed".
func (s *Server) liveTunnelView(ctx context.Context, inv *site.Inventory, target site.Site) (*wgLiveView, error) {
	if inv.Topology != site.TopologyHubSpoke || target.Role != site.RoleSpoke || target.WireGuard.PublicKey == "" {
		return nil, nil
	}
	sampler := s.wgSampler()
	if sampler == nil {
		return nil, nil
	}
	ifaceStats, rates, err := sampler.Sample(ctx)
	if err != nil {
		return nil, err
	}
	peer, found := ifaceStats.PeerByPublicKey(target.WireGuard.PublicKey)
	if !found {
		return &wgLiveView{LastHandshake: "not connected yet, config not imported, or no handshake since"}, nil
	}
	view := &wgLiveView{
		Connected: !peer.LatestHandshake.IsZero(),
		RxHuman:   humanBytes(peer.RxBytes),
		TxHuman:   humanBytes(peer.TxBytes),
	}
	if view.Connected {
		view.LastHandshake = time.Since(peer.LatestHandshake).Round(time.Second).String() + " ago"
	} else {
		view.LastHandshake = "never"
	}
	if peer.PersistentKeepalive > 0 {
		view.Keepalive = fmt.Sprintf("every %ds", peer.PersistentKeepalive)
	} else {
		view.Keepalive = "off"
	}
	if rate, ok := rates[target.WireGuard.PublicKey]; ok {
		view.RateRx = humanRate(rate.RxBytesPerSec)
		view.RateTx = humanRate(rate.TxBytesPerSec)
		view.RateWindow = fmt.Sprintf("%.1fs", rate.Window.Seconds())
	}
	return view, nil
}

// humanBytes formats a byte count the way `wg show` itself does (KiB/MiB/
// GiB, one decimal place), familiar to anyone who's read `wg show`
// output directly.
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// humanRate formats a bytes-per-second figure as a human rate ("3.2 MiB/s").
func humanRate(bytesPerSec float64) string {
	if bytesPerSec < 0 {
		bytesPerSec = 0
	}
	return humanBytes(int64(bytesPerSec)) + "/s"
}

// throughputView is formatted live throughput for display. Window is only
// set on the hub-wide total (per-node captions stay terse); Known is false
// when no rate could be derived, so templates can omit the row entirely.
type throughputView struct {
	Known            bool
	RxHuman, TxHuman string
	Window           string
}

// sampleThroughput samples the hub's WireGuard interface once and returns
// per-peer throughput keyed by peer public key, plus the hub-wide total.
// Best-effort: returns empty values (not an error) when live stats aren't
// configured, and callers log-and-continue on a real error rather than
// failing the page. One sample serves every site on the page, since `wg
// show` reports all peers at once.
func (s *Server) sampleThroughput(ctx context.Context) (map[string]throughputView, throughputView, error) {
	sampler := s.wgSampler()
	if sampler == nil {
		return nil, throughputView{}, nil
	}
	_, rates, err := sampler.Sample(ctx)
	if err != nil {
		return nil, throughputView{}, err
	}
	per := make(map[string]throughputView, len(rates))
	var totalRx, totalTx float64
	var window time.Duration
	for pubKey, rate := range rates {
		per[pubKey] = throughputView{
			Known:   true,
			RxHuman: humanRate(rate.RxBytesPerSec),
			TxHuman: humanRate(rate.TxBytesPerSec),
		}
		totalRx += rate.RxBytesPerSec
		totalTx += rate.TxBytesPerSec
		window = rate.Window
	}
	if len(rates) == 0 {
		return per, throughputView{}, nil
	}
	return per, throughputView{
		Known:   true,
		RxHuman: humanRate(totalRx),
		TxHuman: humanRate(totalTx),
		Window:  fmt.Sprintf("%.1fs", window.Seconds()),
	}, nil
}

// throughputSample is the JSON shape the monitoring pages poll. The
// human-formatted strings match what the server-rendered page shows, so the
// browser replaces one text node instead of re-rendering the page.
type throughputSample struct {
	Known  bool   `json:"known"`
	Rx     string `json:"rx"`
	Tx     string `json:"tx"`
	Window string `json:"window,omitempty"`
}

type throughputResponse struct {
	Total throughputSample            `json:"total"`
	Sites map[string]throughputSample `json:"sites"`
}

func jsonThroughput(v throughputView) throughputSample {
	return throughputSample{Known: v.Known, Rx: v.RxHuman, Tx: v.TxHuman, Window: v.Window}
}

// handleThroughput serves the live rates for the page's poll script. It is
// registered under the same auth middleware as the pages themselves, so a
// request without a session is redirected to login exactly like the HTML.
func (s *Server) handleThroughput(w http.ResponseWriter, r *http.Request) {
	inv, err := site.Load(s.InvPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	perPeer, total, err := s.sampleThroughput(r.Context())
	if err != nil {
		log.Printf("webui: sampling throughput for JSON: %v", err)
		http.Error(w, "throughput sampling failed", http.StatusInternalServerError)
		return
	}
	resp := throughputResponse{
		Total: jsonThroughput(total),
		Sites: make(map[string]throughputSample, len(inv.Sites)),
	}
	for _, st := range inv.Sites {
		if rate, ok := perPeer[st.WireGuard.PublicKey]; ok {
			resp.Sites[st.ID] = jsonThroughput(rate)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Printf("webui: encoding throughput response: %v", err)
	}
}

// handleWGConfDownload serves the same config as handleWGConf, but as a
// plain-text file download instead of rendered HTML, for the "download"
// button on that page.
func (s *Server) handleWGConfDownload(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	conf, err := s.generateWGConf(w, r, id)
	if err != nil {
		return // generateWGConf already wrote the 404/500 response
	}
	if conf.genErr != nil {
		http.Error(w, conf.genErr.Error(), http.StatusUnprocessableEntity)
		return
	}
	filename := id
	if !site.ValidID(filename) {
		filename = "sdwand"
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.conf"`, filename))
	w.Write([]byte(conf.text))
}

// handlePinCert fetches the site's console certificate and stores its
// SHA-256 fingerprint in the inventory, so later connections verify it (see
// internal/protocol/unifi's TLS support). Trust-on-first-use, the fetch itself isn't
// authenticated. Errors are surfaced back on the site page rather than as a
// bare HTTP error, so the operator keeps their context.
func (s *Server) handlePinCert(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.PinCert == nil {
		http.Error(w, "certificate pinning is not available in this configuration", http.StatusServiceUnavailable)
		return
	}

	inv, err := site.Load(s.InvPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	target := inv.Find(id)
	if target == nil {
		http.NotFound(w, r)
		return
	}

	fp, err := s.PinCert(r.Context(), target.ConsoleAddr)
	if err != nil {
		http.Redirect(w, r, "/sites/"+id+"/wgconf?cert_error="+url.QueryEscape(err.Error()), http.StatusFound)
		return
	}
	if _, err := site.Update(s.InvPath, func(inv *site.Inventory) error {
		t := inv.Find(id)
		if t == nil {
			return errSiteNotFound
		}
		t.ConsoleCertFingerprint = fp
		return nil
	}); err != nil {
		if errors.Is(err, errSiteNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/sites/"+id+"/wgconf", http.StatusFound)
}

type wgConfResult struct {
	text   string
	genErr error // an expected, user-facing failure (e.g. hub not fully configured yet)
}

// generateWGConf loads the inventory and looks up id, writing a 404/500
// response directly (returning a non-nil error so the caller stops) for
// infrastructure failures. A config-generation failure (missing hub
// endpoint, wrong topology, etc.) is not treated as an HTTP error, it's
// returned in wgConfResult.genErr for the caller to display in-page.
func (s *Server) generateWGConf(w http.ResponseWriter, r *http.Request, id string) (wgConfResult, error) {
	inv, err := site.Load(s.InvPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return wgConfResult{}, err
	}
	target := inv.Find(id)
	if target == nil {
		http.NotFound(w, r)
		return wgConfResult{}, fmt.Errorf("no site %q", id)
	}
	text, genErr := generateSiteConfig(inv, *target)
	return wgConfResult{text: text, genErr: genErr}, nil
}

// generateSiteConfig renders the right WireGuard config for target: a
// client config for a UniFi spoke (wgconf.SpokeConfig), an AVM-flavoured
// one for a FRITZ!Box (wgconf.FritzboxConfig), or the hub's server config
// (wgconf.HubConfig). `serve -manage-hub-wg` applies the hub config
// automatically; this page is for viewing or downloading it, for example
// for `hub-apply` on a box that does not run -manage-hub-wg.
func generateSiteConfig(inv *site.Inventory, target site.Site) (string, error) {
	switch {
	case target.Role == site.RoleHub:
		return wgconf.HubConfig(inv, target)
	case target.IsFritzbox():
		return wgconf.FritzboxConfig(inv, target)
	default:
		return wgconf.SpokeConfig(inv, target)
	}
}

// siteKind is a site's Kind with the zero value normalized to KindUniFi,
// for display.
func siteKind(s site.Site) site.Kind {
	if s.Kind == "" {
		return site.KindUniFi
	}
	return s.Kind
}

// fritzboxLANAddress returns a site's FRITZ!Box LAN address, or "" for
// every other kind (nil-safe for templates).
func fritzboxLANAddress(s site.Site) string {
	if s.Fritzbox == nil {
		return ""
	}
	return s.Fritzbox.LANAddress
}

func (s *Server) handleSettingsForm(w http.ResponseWriter, r *http.Request) {
	s.renderSettings(w, r, s.reporterView(""))
}

func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, rep *reporterView) {
	s.renderSettingsWithControlError(w, r, rep, "")
}

func (s *Server) renderSettingsWithControlError(w http.ResponseWriter, r *http.Request, rep *reporterView, controlErr string) {
	data := map[string]any{"Title": "settings"}
	if rep != nil {
		data["Reporter"] = rep
	}
	set, loadErr := s.controlKeySet()
	if controlErr == "" {
		controlErr = loadErr
	}
	data["ControlKeySet"] = set
	data["ControlKeyManagedByEnv"] = s.ControlKeyEnvSet
	if s.Control != nil {
		loop := s.Control.Status()
		data["ControlLoop"] = loop
		if controlErr == "" {
			controlErr = loop.Error
		}
	}
	if controlErr != "" {
		data["ControlKeyError"] = controlErr
	}
	s.render(w, r, settingsTmpl, data)
}

// reconfigureControl re-derives the control loop after a reporter or key
// change. Its error is not returned: the change itself succeeded, and the
// settings page shows the loop's error from Control.Status.
func (s *Server) reconfigureControl() {
	if s.Control == nil || s.Reporter == nil {
		return
	}
	_ = s.Control.Reconfigure(s.Reporter.Status())
}

func (s *Server) controlKeySet() (bool, string) {
	if s.ControlKeyPath == "" {
		return false, ""
	}
	key, err := control.LoadKeyFile(s.ControlKeyPath)
	if err != nil {
		return false, err.Error()
	}
	return key != "", ""
}

// reporterView is the settings page's read model. It never carries the key,
// only whether one is stored.
type reporterView struct {
	Enabled         bool
	Source          string
	Endpoint        string
	IntervalSeconds int
	CAFile          string
	KeySet          bool
	ReadOnly        bool
	Error           string
	LastError       string
	// HTTPPolicy is "never", "private" or "any".
	HTTPPolicy string
}

func (s *Server) reporterView(errMsg string) *reporterView {
	if s.Reporter == nil {
		return nil
	}
	st := s.Reporter.Status()
	seconds := int(st.Interval.Seconds())
	if seconds <= 0 {
		seconds = 30
	}
	view := &reporterView{
		Enabled:         st.Enabled,
		Source:          st.Source,
		Endpoint:        st.Endpoint,
		IntervalSeconds: seconds,
		CAFile:          st.CAFile,
		KeySet:          st.KeySet,
		ReadOnly:        st.ReadOnly,
		Error:           st.Error,
		LastError:       st.LastError,
		HTTPPolicy:      st.HTTPPolicy.String(),
	}
	if errMsg != "" {
		view.Error = errMsg
	}
	return view
}

// handleRetryReporter posts one report immediately. It backs the Retry now
// button on the settings page and is harmless when no loop is running.
func (s *Server) handleRetryReporter(w http.ResponseWriter, r *http.Request) {
	if s.Reporter == nil {
		http.Error(w, "orchestrator reporter is not available in this configuration", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	s.Reporter.ReportNow()
	http.Redirect(w, r, "/settings", http.StatusFound)
}

// handleUpdateReporter saves the orchestrator reporter configuration. The
// key arrives in a POST body (never a URL), is handed straight to the
// manager, and is never rendered back.
func (s *Server) handleUpdateReporter(w http.ResponseWriter, r *http.Request) {
	if s.Reporter == nil {
		http.Error(w, "orchestrator reporter is not available in this configuration", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}

	if r.FormValue("enabled") == "" {
		if err := s.Reporter.Disable(); err != nil {
			s.renderSettings(w, r, s.reporterView(err.Error()))
			return
		}
		s.reconfigureControl()
		http.Redirect(w, r, "/settings", http.StatusFound)
		return
	}

	interval := 30
	if raw := strings.TrimSpace(r.FormValue("interval")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			view := s.reporterView("Interval must be a positive number of seconds.")
			view.Enabled = true
			view.Endpoint = strings.TrimSpace(r.FormValue("endpoint"))
			view.CAFile = strings.TrimSpace(r.FormValue("caFile"))
			s.renderSettings(w, r, view)
			return
		}
		interval = n
	}

	policy, policyErr := orchestrator.ParseHTTPPolicy(r.FormValue("allowHTTP"))
	cfg := orchestrator.Config{
		Endpoint:   strings.TrimSpace(r.FormValue("endpoint")),
		Key:        strings.TrimSpace(r.FormValue("key")),
		Interval:   time.Duration(interval) * time.Second,
		CAFile:     strings.TrimSpace(r.FormValue("caFile")),
		HTTPPolicy: policy,
	}
	err := policyErr
	if err == nil {
		err = s.Reporter.Update(cfg)
	}
	if err != nil {
		view := s.reporterView(err.Error())
		view.Enabled = true
		view.Endpoint = cfg.Endpoint
		view.IntervalSeconds = interval
		view.CAFile = cfg.CAFile
		view.HTTPPolicy = policy.String()
		s.renderSettings(w, r, view)
		return
	}
	s.reconfigureControl()
	http.Redirect(w, r, "/settings", http.StatusFound)
}

// handleAdopt redeems a one-time orchestrator token and stores the returned
// reporter and control keys. The token is consumed before local persistence,
// so a local write failure is reported explicitly and is never retried.
func (s *Server) handleAdopt(w http.ResponseWriter, r *http.Request) {
	if s.Reporter == nil {
		http.Error(w, "orchestrator reporter is not available in this configuration", http.StatusServiceUnavailable)
		return
	}
	status := s.Reporter.Status()
	if status.ReadOnly {
		s.renderSettings(w, r, s.reporterView("The reporter is configured by the service environment; adoption cannot override it."))
		return
	}
	if s.ControlKeyEnvSet {
		s.renderSettings(w, r, s.reporterView("The control key is configured by DIYSDWAN_ORCHESTRATOR_CONTROL_KEY; adoption cannot override it."))
		return
	}
	if s.ControlKeyPath == "" {
		http.Error(w, "control key storage is not configured", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	policy, err := orchestrator.ParseHTTPPolicy(r.FormValue("allowHTTP"))
	if err != nil {
		s.renderSettings(w, r, s.reporterView(err.Error()))
		return
	}
	endpoint := strings.TrimSpace(r.FormValue("endpoint"))
	token := strings.TrimSpace(r.FormValue("token"))
	caFile := strings.TrimSpace(r.FormValue("caFile"))
	enrolled, err := orchestrator.RedeemEnrollment(r.Context(), endpoint, token, caFile, policy, 10*time.Second)
	if err != nil {
		view := s.reporterView(err.Error())
		view.Endpoint = endpoint
		view.CAFile = caFile
		view.HTTPPolicy = policy.String()
		s.renderSettings(w, r, view)
		return
	}
	interval := time.Duration(enrolled.IntervalSeconds) * time.Second
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if err := s.Reporter.Update(orchestrator.Config{
		Endpoint:   enrolled.ReportEndpoint,
		Key:        enrolled.ReportKey,
		Interval:   interval,
		CAFile:     caFile,
		HTTPPolicy: policy,
	}); err != nil {
		s.renderSettings(w, r, s.reporterView("The token was redeemed but the report key could not be saved: "+err.Error()))
		return
	}
	// The reporter now points at the new endpoint. Reconfigure the control loop
	// on every path, even if the returned control key cannot be stored, so it
	// cannot keep polling the previous orchestrator.
	defer s.reconfigureControl()
	if enrolled.ControlKey != "" {
		if err := control.CheckKey(s.Reporter.Status(), enrolled.ControlKey); err != nil {
			s.renderSettings(w, r, s.reporterView("The report key was saved, but the control key is unusable: "+err.Error()))
			return
		}
		if err := control.SaveKeyFile(s.ControlKeyPath, enrolled.ControlKey); err != nil {
			s.renderSettings(w, r, s.reporterView("The report key was saved, but the control key could not be stored: "+err.Error()))
			return
		}
	}
	http.Redirect(w, r, "/settings", http.StatusFound)
}

// handleUpdateControlKey stores or clears the orchestrator control key and
// reconfigures the running control loop, so the change applies at once.
func (s *Server) handleUpdateControlKey(w http.ResponseWriter, r *http.Request) {
	if s.ControlKeyEnvSet {
		s.renderSettingsWithControlError(w, r, s.reporterView(""),
			"The control key is configured by DIYSDWAN_ORCHESTRATOR_CONTROL_KEY.")
		return
	}
	if s.ControlKeyPath == "" {
		http.Error(w, "control key storage is not configured", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	var opErr error
	if r.FormValue("clear") != "" {
		opErr = control.ClearKeyFile(s.ControlKeyPath)
	} else if key := strings.TrimSpace(r.FormValue("controlKey")); key != "" {
		if s.Reporter == nil || strings.TrimSpace(s.Reporter.Status().Endpoint) == "" {
			opErr = errors.New("set and save the report endpoint before adding a control key")
		} else if err := control.CheckKey(s.Reporter.Status(), key); err != nil {
			// Refuse a key the loop could not use, rather than storing it
			// and failing later.
			opErr = err
		} else {
			opErr = control.SaveKeyFile(s.ControlKeyPath, key)
		}
	}
	if opErr != nil {
		s.renderSettingsWithControlError(w, r, s.reporterView(""), opErr.Error())
		return
	}
	s.reconfigureControl()
	http.Redirect(w, r, "/settings", http.StatusFound)
}

// handleExport downloads the current inventory as a bundle file (the same
// format `sdwand backup` writes). With ?redact=1 the secrets are
// stripped first, safe to share, but only usable as an import -merge
// source, never a standalone restore. Served with Content-Disposition so
// a browser saves rather than renders it.
func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	inv, err := site.Load(s.InvPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	redact := r.URL.Query().Get("redact") != ""
	data, err := site.NewBundle(inv, redact).Marshal()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	name := fmt.Sprintf("sdwand-export-%s.json", time.Now().UTC().Format("20060102T150405Z"))
	if redact {
		name = fmt.Sprintf("sdwand-export-redacted-%s.json", time.Now().UTC().Format("20060102T150405Z"))
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Write(data) //nolint:errcheck // client disconnect; nothing useful to do
}

// importView is the import page's state: an optional result after a
// successful apply, or an error to redisplay.
type importView struct {
	Error  string
	Result *importResultView
}

type importResultView struct {
	Replaced   bool
	Added      []string
	Updated    []string
	Skipped    []string
	SafetyCopy string
}

func (s *Server) handleImportForm(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, importTmpl, map[string]any{"Title": "import"})
}

// handleImport applies an uploaded bundle. The semantics mirror the CLI:
// without "merge" it replaces the whole inventory (refusing a non-empty
// one unless "force"), and a redacted bundle can only be merged. After any
// successful change the hub's WireGuard peers are re-applied if this
// process manages them, so wg0 can't go stale from an import (the same
// guarantee the add/edit/delete handlers already give).
func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	const maxBundle = 8 << 20
	// Cap the whole request body, not just what ParseMultipartForm keeps in
	// memory, otherwise an oversized upload is streamed to a temp file
	// before the LimitReader below ever sees it.
	r.Body = http.MaxBytesReader(w, r.Body, websession.MaxUploadBytes)
	if err := r.ParseMultipartForm(maxBundle); err != nil {
		s.renderImport(w, r, importView{Error: "could not read the upload: " + err.Error()})
		return
	}
	file, _, err := r.FormFile("bundle")
	if err != nil {
		s.renderImport(w, r, importView{Error: "choose a bundle file to import"})
		return
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxBundle+1))
	if err != nil {
		s.renderImport(w, r, importView{Error: "reading the upload: " + err.Error()})
		return
	}
	if len(data) > maxBundle {
		s.renderImport(w, r, importView{Error: "bundle is larger than 8 MiB"})
		return
	}

	b, err := site.ParseBundle(data)
	if err != nil {
		s.renderImport(w, r, importView{Error: err.Error()})
		return
	}

	merge := r.FormValue("merge") != ""
	overwrite := r.FormValue("overwrite") != ""
	force := r.FormValue("force") != ""

	if merge {
		var res site.MergeResult
		if _, err := site.Update(s.InvPath, func(inv *site.Inventory) error {
			r, err := inv.MergeFrom(&b.Inventory, b.Redacted, overwrite)
			if err != nil {
				return err
			}
			res = r
			return nil
		}); err != nil {
			s.renderImport(w, r, importView{Error: err.Error()})
			return
		}
		s.reapplyHubWGSafe(r)
		s.renderImport(w, r, importView{Result: &importResultView{
			Added: res.Added, Updated: res.Updated, Skipped: res.Skipped,
		}})
		return
	}

	if b.Redacted {
		s.renderImport(w, r, importView{Error: "this bundle is redacted (secrets stripped), a redacted export can only be merged into an existing inventory; tick \"merge\" instead of replacing"})
		return
	}
	if err := b.Inventory.ValidateSecrets(); err != nil {
		s.renderImport(w, r, importView{Error: "bundle is missing credentials: " + err.Error()})
		return
	}
	current, err := site.Load(s.InvPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if len(current.Sites) > 0 && !force {
		s.renderImport(w, r, importView{Error: fmt.Sprintf("the current inventory has %d site(s); tick \"replace anyway\" to overwrite it (a pre-restore safety copy will be saved)", len(current.Sites))})
		return
	}
	safety, err := site.Restore(s.InvPath, &b.Inventory, true)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.reapplyHubWGSafe(r)
	s.renderImport(w, r, importView{Result: &importResultView{Replaced: true, SafetyCopy: safety}})
}

func (s *Server) renderImport(w http.ResponseWriter, r *http.Request, v importView) {
	s.render(w, r, importTmpl, map[string]any{"Title": "import", "View": v})
}

// reapplyHubWGSafe reloads the (now changed) inventory and re-applies the
// hub's WireGuard config, swallowing load errors into the log, the import
// itself already succeeded, and a re-apply failure must not turn that into
// an HTTP error for the operator.
func (s *Server) reapplyHubWGSafe(r *http.Request) {
	inv, err := site.Load(s.InvPath)
	if err != nil {
		log.Printf("webui: reloading inventory after import: %v", err)
		return
	}
	s.reapplyHubWG(r.Context(), inv)
}

// topoNode is a fully-positioned SVG node, all coordinates precomputed
// here rather than in the template, since html/template has no floating-
// point math of its own.
type topoNode struct {
	ID      string
	Name    string
	Address string // ConsoleAddr
	X, Y    float64
	// Label coordinates point radially outward from the hub, so a node's
	// caption never lies on the line connecting it to the hub. Anchor is
	// the SVG text-anchor for the block ("middle" for mostly-vertical
	// spokes, "start"/"end" for side ones).
	NameX, NameY float64
	AddrX, AddrY float64
	RateX, RateY float64
	Anchor       string
	StatusClass  string // "ok" | "fail" | "unknown", matches the CSS in layout.html
	// R is the node circle's radius. Kept on the node so the drawn circle
	// and the viewBox bounds that account for it can't disagree.
	R float64
	// Warn is true when this site is one end of a manually disabled route
	// relationship (either it disabled routes to a peer, or a peer disabled
	// routes to it), the star view draws it distinctly and the legend
	// explains it.
	Warn bool
}

// topoLabelPositions returns the three caption anchor points for a spoke
// node plus the SVG text-anchor to use. (ux, uy) is the node's unit vector
// from the hub, so every point is placed radially *outward*, strictly
// beyond the node, away from the hub, which is what keeps a node's captions
// from landing on the line connecting it to the hub (the topmost spoke used
// to have its text rendered there). Mostly-vertical spokes stack the three
// lines along the radius; side spokes stack them vertically and anchor them
// to grow away from the hub.
func topoLabelPositions(x, y, ux, uy, gap, lineGap float64) (nameX, nameY, addrX, addrY, rateX, rateY float64, anchor string) {
	// Upper, horizontally-offset spokes put their captions to the side,
	// growing away from the hub. Every other spoke stacks them directly
	// above (points up) or below (points down) the node, the lower spokes
	// read far better with their text underneath than alongside.
	if uy <= 0 && math.Abs(ux) > math.Abs(uy) {
		ax, ay := x+ux*gap, y+uy*gap
		anchor = "start"
		if ux < 0 {
			anchor = "end"
		}
		return ax, ay - lineGap, ax, ay, ax, ay + lineGap, anchor
	}
	dir := 1.0
	if uy < 0 {
		dir = -1
	}
	ay := y + dir*gap
	return x, ay, x, ay + dir*lineGap, x, ay + dir*2*lineGap, "middle"
}

// topoBBox accumulates the extent of the drawn star (node circles and their
// captions) so the SVG viewBox can crop to it, rather than leaving the empty
// corners a padded square canvas produces.
type topoBBox struct {
	minX, minY, maxX, maxY float64
	init                   bool
}

func (b *topoBBox) add(x, y float64) {
	if !b.init {
		b.minX, b.minY, b.maxX, b.maxY = x, y, x, y
		b.init = true
		return
	}
	b.minX = math.Min(b.minX, x)
	b.minY = math.Min(b.minY, y)
	b.maxX = math.Max(b.maxX, x)
	b.maxY = math.Max(b.maxY, y)
}

func (b *topoBBox) circle(cx, cy, r float64) {
	b.add(cx-r, cy-r)
	b.add(cx+r, cy+r)
}

// text expands the box to cover a caption at (x, y) with the given SVG
// text-anchor and estimated width; font is the line height.
func (b *topoBBox) text(x, y, w, font float64, anchor string) {
	if w <= 0 {
		return
	}
	var x0, x1 float64
	switch anchor {
	case "start":
		x0, x1 = x, x+w
	case "end":
		x0, x1 = x-w, x
	default:
		x0, x1 = x-w/2, x+w/2
	}
	b.add(x0, y-font/2)
	b.add(x1, y+font/2)
}

type topologyView struct {
	Topology    site.Topology
	Unsupported bool // true when Topology isn't hub-and-spoke, star view only makes sense there
	HasHub      bool
	// SpokeCount and the status counts are used by the overview KPI strip.
	SpokeCount     int
	HealthyCount   int
	AttentionCount int
	// MinX/MinY/Width/Height are the SVG viewBox, cropped to the drawn
	// content (nodes + captions) so the map fills its box instead of leaving
	// the empty corners of a padded square.
	MinX   float64
	MinY   float64
	Width  float64
	Height float64
	Hub    topoNode
	Spokes []topoNode
	// Peers is per-spoke info for the panel beside the map. The live
	// throughput lives here rather than on the map: as captions they were the
	// widest thing on it by far, forcing the star to shrink away from the box.
	Peers []topoPeerInfo
	// Hub throughput summed across every peer, derived from two counter
	// readings (see internal/wgstats). All empty when live stats aren't
	// available; RateWindow is the averaging interval.
	RateRx, RateTx, RateWindow string
}

// topoPeerInfo is one row of the info panel beside the star map.
type topoPeerInfo struct {
	ID   string
	Name string
	Rate string // empty when live stats aren't available
}

// handleTopology renders the star view: hub in the center, spokes evenly
// spaced around it, connecting lines colored by each spoke's last sync
// status. Only defined for hub-and-spoke topology, see wgconf's own doc
// comment for the same "mesh not implemented yet" boundary.
func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	inv, err := site.Load(s.InvPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	view := topologyView{Topology: inv.Topology}
	if inv.Topology != site.TopologyHubSpoke {
		view.Unsupported = true
		s.render(w, r, topologyTmpl, map[string]any{"Title": "overview", "View": view, "ThroughputPollMillis": throughputPollMillis})
		return
	}

	hub := inv.Hub()
	if hub == nil {
		s.render(w, r, topologyTmpl, map[string]any{"Title": "overview", "View": view, "ThroughputPollMillis": throughputPollMillis})
		return
	}
	view.HasHub = true

	var spokes []site.Site
	for _, st := range inv.Sites {
		if st.Role == site.RoleSpoke {
			spokes = append(spokes, st)
		}
	}
	view.SpokeCount = len(spokes)

	// One sample covers both the per-spoke node captions and the hub-wide
	// total. Best-effort and non-fatal: a stats failure shouldn't take down
	// the topology page, so it's logged and the rates are simply omitted.
	perPeer, total, sampleErr := s.sampleThroughput(r.Context())
	if sampleErr != nil {
		log.Printf("webui: sampling hub throughput for topology: %v", sampleErr)
	}
	if total.Known {
		view.RateRx, view.RateTx, view.RateWindow = total.RxHuman, total.TxHuman, total.Window
	}

	rates := make(map[string]string, len(spokes)) // site id -> formatted caption
	for _, sp := range spokes {
		if rate, ok := perPeer[sp.WireGuard.PublicKey]; ok {
			rates[sp.ID] = fmt.Sprintf("↓ %s ↑ %s", rate.RxHuman, rate.TxHuman)
		}
	}
	// Per-spoke throughput for the panel beside the map (kept off the map
	// itself: as captions they were the widest thing on it by far).
	for _, sp := range spokes {
		view.Peers = append(view.Peers, topoPeerInfo{ID: sp.ID, Name: displayName(sp), Rate: rates[sp.ID]})
	}

	// Sites at either end of a manually disabled route relationship, so each
	// involved spoke node is drawn as a warning.
	disabled := make(map[string]bool)
	for _, l := range disabledLinks(inv) {
		disabled[l.SiteID] = true
		disabled[l.PeerID] = true
	}

	const (
		baseRadius = 270.0
		hubRadius  = 56.0
		nodeRadius = 36.0
		lineGap    = 16.0
		labelGap   = 66.0 // node centre to the nearest caption line; clears the node circle + stroke at every spoke angle
	)
	radius := baseRadius
	if n := len(spokes); n > 8 {
		radius += float64(n-8) * 14 // spread out further so labels don't collide once crowded
	}

	// Caption widths are estimated from character count for the viewBox
	// bounds. Only static content is measured here now (the live throughput
	// moved to the info panel), so the map can't resize on refresh.
	estWidth := func(s string) float64 { return float64(len(s)) * 7.0 }
	// An arbitrary origin: the viewBox below is positioned relative to the
	// hub, so the absolute value cancels out.
	center := 1000.0

	// Hub captions are placed *inside* the circle: lines radiate from the
	// hub in every direction, so any external caption would cross at least
	// one of them. The filled circle hides the lines beneath it.
	view.Hub = topoNode{
		ID: hub.ID, Name: displayName(*hub), X: center, Y: center,
		NameX: center, NameY: center - 7, AddrX: center, AddrY: center + 11,
		StatusClass: "hub", R: hubRadius,
	}

	n := len(spokes)
	for i, sp := range spokes {
		angle := -math.Pi/2 + float64(i)*(2*math.Pi/float64(n))
		ux, uy := math.Cos(angle), math.Sin(angle)
		x := center + radius*ux
		y := center + radius*uy
		statusRecord, known := s.Status.Get(sp.ID)
		class := "unknown"
		if known {
			if statusRecord.OK {
				class = "ok"
				view.HealthyCount++
			} else {
				class = "fail"
				view.AttentionCount++
			}
		}

		// Captions sit radially outward from the node, never between it and
		// the hub, so the line connecting the two is never crossed. See
		// topoLabelPositions.
		addr := sp.ConsoleAddr
		if sp.IsFritzbox() {
			addr = fritzboxLANAddress(sp)
		}
		node := topoNode{
			ID: sp.ID, Name: displayName(sp), Address: addr,
			X: x, Y: y, StatusClass: class, Warn: disabled[sp.ID], R: nodeRadius,
		}
		node.NameX, node.NameY, node.AddrX, node.AddrY, node.RateX, node.RateY, node.Anchor =
			topoLabelPositions(x, y, ux, uy, labelGap, lineGap)
		view.Spokes = append(view.Spokes, node)
	}

	// Bounds of everything actually drawn (node circles + static captions).
	box := &topoBBox{}
	box.circle(view.Hub.X, view.Hub.Y, view.Hub.R+3) // +3 ≈ half the circle stroke
	box.text(view.Hub.NameX, view.Hub.NameY, estWidth("HUB"), 11, "middle")
	box.text(view.Hub.AddrX, view.Hub.AddrY, estWidth(view.Hub.Name), 12, "middle")
	for _, nd := range view.Spokes {
		box.circle(nd.X, nd.Y, nd.R+3)
		box.text(nd.NameX, nd.NameY, estWidth(nd.Name), 12, nd.Anchor)
		box.text(nd.AddrX, nd.AddrY, estWidth(nd.Address), 10, nd.Anchor)
	}
	// Crop the viewBox tight to the drawn content, plus a small even margin
	// so the spokes' text isn't flush against the box edge. No forced
	// square: the map keeps its own wider-than-tall aspect.
	const mapPad = 20.0
	view.MinX = box.minX - mapPad
	view.MinY = box.minY - mapPad
	view.Width = (box.maxX - box.minX) + 2*mapPad
	view.Height = (box.maxY - box.minY) + 2*mapPad

	s.render(w, r, topologyTmpl, map[string]any{"Title": "overview", "View": view, "ThroughputPollMillis": throughputPollMillis})
}

func displayName(s site.Site) string {
	if s.Name != "" {
		return s.Name
	}
	return s.ID
}

// render executes tmpl with data, plus EndpointDrift and the per-user accent
// merged in so every page (via layout.html) can show the drift banner and the
// accent picker without every handler having to remember them. The
// disabled-route alarm is injected the same way, from a fresh read of the
// inventory.
func (s *Server) render(w http.ResponseWriter, r *http.Request, tmpl *template.Template, data map[string]any) {
	data["Accent"] = accentName(r)
	data["AccentOptions"] = accentThemes
	data["CurrentPath"] = r.URL.RequestURI()
	csrf := ""
	if session, ok := websession.SessionFromContext(r.Context()); ok {
		csrf = session.CSRF
	}
	data["CSRF"] = csrf
	if s.EndpointDrift != nil {
		data["EndpointDrift"] = s.EndpointDrift.Get()
	}
	if inv, err := site.Load(s.InvPath); err == nil {
		if links := disabledLinks(inv); len(links) > 0 {
			data["DisabledLinks"] = links
		}
	} else {
		log.Printf("webui: loading inventory for disabled-route alarm: %v", err)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := tmpl.ExecuteTemplate(w, "layout", data); err != nil {
		http.Error(w, fmt.Sprintf("template error: %v", err), http.StatusInternalServerError)
	}
}
