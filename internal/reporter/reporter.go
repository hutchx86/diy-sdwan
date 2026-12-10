// Package reporter posts the daemon's monitoring state to a diy-orchestrator
// as a diy.info/v1 report. The orchestrator is a push receiver: it issues a
// per-project report key, and the project posts to it on a timer. The key
// comes from the environment and is never logged, stored in the inventory,
// or placed in a URL.
package reporter

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/endpointwatch"
	"github.com/hutchx86/diy-sdwan/internal/hoststats"
	"github.com/hutchx86/diy-sdwan/internal/site"
	"github.com/hutchx86/diy-sdwan/internal/status"
	"github.com/hutchx86/diy-sdwan/internal/wgstats"
)

const (
	// Schema and Kind are fixed for this reporter. The orchestrator binds a
	// project to the first kind it sees, so changing Kind needs a project
	// change on that side, not a code change here.
	Schema = "diy.info/v1"
	Kind   = "diy-sdwan"
	Model  = "WireGuard hub"
	// Version is the report's instance.version. The daemon does not expose a
	// build version today, so the handoff's fallback applies.
	Version = "main"

	maxReportBytes = 256 << 10
	maxErrorBytes  = 4 << 10
	maxSamples     = 480

	defaultInterval     = 30 * time.Second
	defaultTimeout      = 10 * time.Second
	defaultSyncInterval = 5 * time.Minute
	minBackoff          = 30 * time.Second
	maxBackoff          = 5 * time.Minute
	unauthorizedBackoff = 5 * time.Minute
	invalidBackoff      = 5 * time.Minute
	peerUpWindow        = 3 * time.Minute
)

// Report is the diy.info/v1 payload. Field names and units match the
// orchestrator's docs/api.md.
type Report struct {
	Schema       string   `json:"schema"`
	CollectedAt  string   `json:"collected_at,omitempty"`
	Kind         string   `json:"kind"`
	Instance     Instance `json:"instance"`
	Metrics      []Metric `json:"metrics,omitempty"`
	States       []State  `json:"states,omitempty"`
	Entities     []Entity `json:"entities,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
	Outage       *Outage  `json:"outage,omitempty"`
	Samples      []Sample `json:"samples,omitempty"`
}

// Sample is one buffered metric reading sent after a delivery outage. The
// orchestrator inserts it at CollectedAt so the chart fills the gap.
type Sample struct {
	CollectedAt string             `json:"collected_at"`
	Metrics     map[string]float64 `json:"metrics"`
}

// Outage describes a period in which reports could not be delivered.
type Outage struct {
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	Failures  int       `json:"failures"`
	LastError string    `json:"last_error,omitempty"`
	Restarted bool      `json:"restarted,omitempty"`
}

// Instance describes the daemon. Adopted is omitted: sdwand is not adopted by
// a console.
type Instance struct {
	ID            string `json:"id"`
	Name          string `json:"name,omitempty"`
	Model         string `json:"model,omitempty"`
	Version       string `json:"version,omitempty"`
	Address       string `json:"address,omitempty"`
	UptimeSeconds int64  `json:"uptime_seconds,omitempty"`
	Health        string `json:"health"`
}

// Metric is one named reading. Value is deliberately any: the schema allows
// numbers, strings and booleans.
type Metric struct {
	Key   string `json:"key"`
	Label string `json:"label,omitempty"`
	Unit  string `json:"unit"`
	Value any    `json:"value"`
}

// State is one named fact with a severity.
type State struct {
	Key      string `json:"key"`
	Label    string `json:"label,omitempty"`
	Value    any    `json:"value"`
	Severity string `json:"severity"`
}

// Entity is a site or peer inside the report.
type Entity struct {
	ID      string   `json:"id"`
	Kind    string   `json:"kind"`
	Name    string   `json:"name,omitempty"`
	Health  string   `json:"health"`
	Metrics []Metric `json:"metrics,omitempty"`
	States  []State  `json:"states,omitempty"`
}

// Input is the state the payload builder needs. It is kept independent of the
// web UI's unexported types so the reporter can run with -web-addr unset and
// without OIDC.
type Input struct {
	Inventory *site.Inventory
	Status    map[string]status.SiteStatus
	Drift     endpointwatch.Status

	// Peers and Rates are only meaningful when WgstatsAvailable is true. A nil
	// slice/map with WgstatsAvailable true means the interface has no peers.
	Peers            []wgstats.PeerStats
	Rates            map[string]wgstats.Rate
	WgstatsAvailable bool

	Now          time.Time
	Started      time.Time
	SyncInterval time.Duration
	FallbackID   string

	// Capabilities are the control actions this daemon implements. The
	// orchestrator hides and rejects anything not listed.
	Capabilities []string
	// CertStatus maps a site ID to ok, changed, unpinned or unavailable.
	// Empty or absent means the reporter did not check the console cert.
	CertStatus map[string]string
	// Host is the local CPU, memory, storage and temperature sample.
	Host hoststats.Snapshot
}

// Build turns a snapshot of the daemon's state into a diy.info/v1 report.
func Build(in Input) Report {
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	started := in.Started
	if started.IsZero() {
		started = now
	}

	r := Report{
		Schema:      Schema,
		CollectedAt: now.UTC().Format(time.RFC3339),
		Kind:        Kind,
		Instance: Instance{
			Model:         Model,
			Version:       Version,
			UptimeSeconds: uptime(started, now),
			Health:        "ok",
		},
	}

	if in.Inventory == nil {
		r.Instance.ID = fallbackID(in.FallbackID)
		r.Instance.Name = r.Instance.ID
		r.Instance.Health = "error"
		r.States = append(r.States, State{
			Key: "inventory", Label: "Inventory", Value: "unreadable", Severity: "error",
		})
		return r
	}

	inv := in.Inventory
	if hub := inv.Hub(); hub != nil {
		r.Instance.ID = hub.ID
		r.Instance.Name = displayName(*hub)
		r.Instance.Address = endpointHost(hub.WireGuard.AdvertisedEndpoint)
	} else {
		r.Instance.ID = fallbackID(in.FallbackID)
		r.Instance.Name = r.Instance.ID
	}

	r.Instance.Health = healthOf(inv, in.Status, in.Drift)
	r.Metrics = buildMetrics(in, now)
	r.States = buildStates(in, now)
	r.Entities = buildEntities(in, now)
	r.Capabilities = in.Capabilities
	return r
}

// trimReportSamples drops the oldest samples until the encoded report fits
// max bytes. It returns the number kept; the caller is expected to discard
// the unsent buffer so the same body is not rebuilt forever.
func trimReportSamples(report *Report, max int) int {
	for len(report.Samples) > 0 {
		body, err := json.Marshal(report)
		if err == nil && len(body) <= max {
			return len(report.Samples)
		}
		report.Samples = report.Samples[1:]
	}
	return 0
}

// sampleMetrics keeps only numeric readings for the backfill buffer.
func sampleMetrics(report Report) map[string]float64 {
	out := make(map[string]float64, len(report.Metrics))
	for _, metric := range report.Metrics {
		switch value := metric.Value.(type) {
		case float64:
			out[metric.Key] = value
		case float32:
			out[metric.Key] = float64(value)
		case int:
			out[metric.Key] = float64(value)
		case int64:
			out[metric.Key] = float64(value)
		case json.Number:
			if number, err := value.Float64(); err == nil {
				out[metric.Key] = number
			}
		}
	}
	return out
}

// Config is the reporter's runtime configuration. The exported fields are the
// handoff's configuration contract; the rest are test seams.
type Config struct {
	Endpoint string
	Key      string
	Interval time.Duration
	CAFile   string
	Timeout  time.Duration
	// OutagePath persists the current relay outage across restarts. Empty
	// keeps it in memory only.
	OutagePath string
	// HTTPPolicy says whether a plain-http endpoint is accepted. The zero
	// value requires https.
	HTTPPolicy HTTPPolicy
	// Wake, when set, cuts the interval wait short so the agent can report
	// immediately after an orchestrator.retry command.
	Wake <-chan struct{}
	// status receives the latest delivery outcome for the settings page. An
	// empty string means the last attempt succeeded.
	status func(string)

	logf  func(format string, args ...any)
	sleep func(ctx context.Context, d time.Duration) bool
}

// ConfigFromEnv reads the reporter configuration. It returns on=false when
// neither the endpoint nor the key is set, so existing deployments keep
// working. Setting one without the other is a startup error.
func ConfigFromEnv() (Config, bool, error) {
	endpoint := strings.TrimSpace(os.Getenv("DIY_ORCHESTRATOR_ENDPOINT"))
	key := strings.TrimSpace(os.Getenv("DIY_ORCHESTRATOR_KEY"))

	switch {
	case endpoint == "" && key == "":
		return Config{}, false, nil
	case endpoint == "":
		return Config{}, false, errors.New("DIY_ORCHESTRATOR_ENDPOINT is required when DIY_ORCHESTRATOR_KEY is set")
	case key == "":
		return Config{}, false, errors.New("DIY_ORCHESTRATOR_KEY is required when DIY_ORCHESTRATOR_ENDPOINT is set")
	}

	cfg := Config{
		Endpoint: endpoint,
		Key:      key,
		Interval: defaultInterval,
		Timeout:  defaultTimeout,
	}

	if raw := strings.TrimSpace(os.Getenv("DIY_ORCHESTRATOR_INTERVAL")); raw != "" {
		secs, err := strconv.Atoi(raw)
		if err != nil || secs <= 0 {
			return Config{}, false, fmt.Errorf("DIY_ORCHESTRATOR_INTERVAL must be a positive number of seconds, got %q", raw)
		}
		cfg.Interval = time.Duration(secs) * time.Second
	}
	cfg.CAFile = strings.TrimSpace(os.Getenv("DIY_ORCHESTRATOR_CA"))
	policy, err := ParseHTTPPolicy(os.Getenv("DIY_ORCHESTRATOR_ALLOW_HTTP"))
	if err != nil {
		return Config{}, false, fmt.Errorf("DIY_ORCHESTRATOR_ALLOW_HTTP: %w", err)
	}
	cfg.HTTPPolicy = policy

	if err := validateConfig(cfg); err != nil {
		return Config{}, false, fmt.Errorf("DIY_ORCHESTRATOR_*: %w", err)
	}
	return cfg, true, nil
}

// validateConfig is shared by the environment and the web UI. It never
// includes the key in an error.
func validateConfig(cfg Config) error {
	if cfg.Endpoint == "" {
		return errors.New("endpoint is required")
	}
	if cfg.Key == "" {
		return errors.New("key is required")
	}
	if !strings.HasPrefix(cfg.Key, "diyo_") {
		return errors.New("key does not look like a report key (expected diyo_<id>_<secret>)")
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil {
		return fmt.Errorf("parsing endpoint: %w", err)
	}
	if u.Host == "" {
		return errors.New("endpoint must include a host")
	}
	if err := CheckEndpointScheme(u, cfg.HTTPPolicy); err != nil {
		return err
	}
	if u.User != nil {
		return errors.New("endpoint must not contain userinfo")
	}
	if cfg.Interval <= 0 {
		return errors.New("interval must be a positive number of seconds")
	}
	if cfg.CAFile != "" {
		if _, err := loadCAPool(cfg.CAFile); err != nil {
			return err
		}
	}
	return nil
}

func loadCAPool(path string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading CA bundle %s: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("CA bundle %s contains no PEM certificates", path)
	}
	return pool, nil
}

func (c Config) client() (*http.Client, error) {
	var pool *x509.CertPool
	if c.CAFile != "" {
		p, err := loadCAPool(c.CAFile)
		if err != nil {
			return nil, err
		}
		pool = p
	}

	base, _ := http.DefaultTransport.(*http.Transport)
	if base == nil {
		base = &http.Transport{}
	}
	tr := base.Clone()
	tlsCfg := &tls.Config{}
	if tr.TLSClientConfig != nil {
		tlsCfg = tr.TLSClientConfig.Clone()
	}
	tlsCfg.MinVersion = tls.VersionTLS12
	tlsCfg.InsecureSkipVerify = false
	if pool != nil {
		tlsCfg.RootCAs = pool
	}
	tr.TLSClientConfig = tlsCfg
	// ProxyFromEnvironment sends plain HTTP requests, including their bearer
	// headers, to the proxy. A private http endpoint must go direct.
	if strings.HasPrefix(strings.ToLower(c.Endpoint), "http://") {
		tr.Proxy = nil
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		// A report carries a bearer key. Never follow a redirect to another
		// host: the key must only ever go to the configured endpoint.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// NewHTTPClient builds the reporter's HTTPS client policy for another
// outbound loop, so the control client verifies certificates the same way.
func NewHTTPClient(endpoint, caFile string, timeout time.Duration) (*http.Client, error) {
	return Config{Endpoint: endpoint, CAFile: caFile, Timeout: timeout}.client()
}

type outageState struct {
	Start     time.Time `json:"start"`
	Failures  int       `json:"failures"`
	LastError string    `json:"last_error,omitempty"`
	Restarted bool      `json:"restarted,omitempty"`
}

func loadOutage(path string) (*outageState, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var state outageState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	if state.Start.IsZero() {
		return nil, nil
	}
	return &state, nil
}

func saveOutage(path string, state *outageState) error {
	if path == "" {
		return nil
	}
	if state == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".reporter-outage-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// Run posts a report immediately, then on the configured interval until ctx
// is cancelled. Failures back off without printing the key or the payload.
func Run(ctx context.Context, cfg Config, snapshot func() Report) {
	logf := cfg.logf
	if logf == nil {
		logf = log.Printf
	}
	sleep := cfg.sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	if snapshot == nil {
		logf("reporter: no snapshot function; not starting")
		return
	}
	var snapshotMu sync.Mutex
	safeSnapshot := func() Report {
		snapshotMu.Lock()
		defer snapshotMu.Unlock()
		return snapshot()
	}

	client, err := cfg.client()
	if err != nil {
		logf("reporter: %v", err)
		return
	}
	interval := cfg.Interval
	if interval <= 0 {
		interval = defaultInterval
	}
	logf("reporter: posting to %s every %s", safeEndpoint(cfg.Endpoint), interval)

	sampler := newSampleRing(maxSamples)
	sampleInterval := 5 * time.Second
	if interval < sampleInterval {
		sampleInterval = interval
	}
	if sampleInterval >= time.Second {
		samplerCtx, cancelSampler := context.WithCancel(ctx)
		stopSampler := sampler.start(samplerCtx, sampleInterval, func() Sample {
			report := safeSnapshot()
			return Sample{CollectedAt: report.CollectedAt, Metrics: sampleMetrics(report)}
		})
		// Builtin defers run LIFO: the last registered runs first, so cancel
		// the sampler and then wait for it to exit.
		defer stopSampler()
		defer cancelSampler()
	}

	// sleepOrWake honours the Wake channel when the manager supplied one; the
	// plain sleep seam keeps the tests deterministic.
	sleepOrWake := func(d time.Duration) bool {
		if cfg.Wake == nil {
			return sleep(ctx, d)
		}
		if d <= 0 {
			return ctx.Err() == nil
		}
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-cfg.Wake:
			return true
		case <-timer.C:
			return true
		}
	}

	outage, err := loadOutage(cfg.OutagePath)
	if err != nil {
		logf("reporter: reading outage state: %v", err)
	}
	if outage != nil {
		outage.Restarted = true
		if err := saveOutage(cfg.OutagePath, outage); err != nil {
			logf("reporter: saving outage state: %v", err)
		}
	}
	recordFailure := func(text string) {
		if outage == nil {
			outage = &outageState{Start: time.Now().UTC()}
		}
		outage.Failures++
		outage.LastError = truncate(redact(text, cfg.Key), 300)
		if err := saveOutage(cfg.OutagePath, outage); err != nil {
			logf("reporter: saving outage state: %v", err)
		}
	}
	clearOutage := func() {
		if outage == nil {
			return
		}
		outage = nil
		if err := saveOutage(cfg.OutagePath, nil); err != nil {
			logf("reporter: clearing outage state: %v", err)
		}
	}
	setStatus := func(message string) {
		if cfg.status != nil {
			cfg.status(redact(message, cfg.Key))
		}
	}

	backoff := minBackoff
	accepted := false
	var samples []Sample
	for {
		report := safeSnapshot()
		if outage != nil {
			report.Outage = &Outage{
				Start: outage.Start, End: time.Now().UTC(), Failures: outage.Failures,
				LastError: outage.LastError, Restarted: outage.Restarted,
			}
		}
		reportAt, atErr := time.Parse(time.RFC3339Nano, report.CollectedAt)
		if atErr == nil {
			samples = filterSamples(samples, reportAt)
			sampler.prune(reportAt)
		}
		if metrics := sampleMetrics(report); len(metrics) > 0 {
			samples = append(samples, Sample{CollectedAt: report.CollectedAt, Metrics: metrics})
			if len(samples) > maxSamples {
				samples = samples[len(samples)-maxSamples:]
			}
		}
		report.Samples = mergeSamples(samples, sampler.snapshotBefore(report.CollectedAt), report.CollectedAt)
		if atErr == nil {
			report.Samples = filterSamples(report.Samples, reportAt)
		}
		body, err := json.Marshal(report)
		if err != nil {
			logf("reporter: encoding report: %v", err)
			if !sleepOrWake(interval) {
				return
			}
			continue
		}
		if len(body) > maxReportBytes {
			kept := trimReportSamples(&report, maxReportBytes)
			samples = nil
			sampler.clear()
			body, err = json.Marshal(report)
			if err != nil {
				logf("reporter: encoding trimmed report: %v", err)
				if !sleepOrWake(interval) {
					return
				}
				continue
			}
			logf("reporter: report trimmed to %d newest samples to fit %d bytes", kept, maxReportBytes)
			if len(body) > maxReportBytes {
				logf("reporter: report is still %d bytes without room for samples", len(body))
			}
		}

		res, err := postOnce(ctx, client, cfg.Endpoint, cfg.HTTPPolicy, cfg.Key, body)
		var wait time.Duration
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return
			}
			accepted = false
			logf("reporter: POST failed: %s", redact(err.Error(), cfg.Key))
			recordFailure(err.Error())
			setStatus("POST failed: " + err.Error())
			wait = jitter(backoff)
			backoff = nextBackoff(backoff)
		case res.Status == http.StatusAccepted:
			if !accepted {
				logf("reporter: report accepted")
				accepted = true
			}
			clearOutage()
			setStatus("")
			samples = nil
			sampler.dropThrough(report.CollectedAt)
			backoff = minBackoff
			wait = interval
		case res.Status == http.StatusUnauthorized:
			accepted = false
			logf("reporter: report rejected (401): the key is revoked or expired; retrying in %s", unauthorizedBackoff)
			setStatus("report rejected: key revoked or expired")
			wait = unauthorizedBackoff
		case res.Status == http.StatusTooManyRequests:
			accepted = false
			wait = res.RetryAfter
			if wait <= 0 {
				wait = unauthorizedBackoff
			}
			logf("reporter: rate limited (429); retrying in %s", wait)
			setStatus("report rate limited")
		case res.Status == http.StatusUnprocessableEntity:
			accepted = false
			wait = invalidBackoff
			logf("reporter: integration not installed (422 %s); not resending unchanged; retrying in %s",
				res.describe(cfg.Key), wait)
			setStatus("report rejected: integration not installed")
		case res.Status == http.StatusServiceUnavailable:
			accepted = false
			wait = res.RetryAfter
			if wait <= 0 {
				wait = minBackoff
			}
			logf("reporter: integration not loaded (503 %s); retrying in %s",
				res.describe(cfg.Key), wait)
			setStatus("report paused: integration not loaded")
		case res.Status == http.StatusBadRequest ||
			res.Status == http.StatusConflict ||
			res.Status == http.StatusRequestEntityTooLarge:
			accepted = false
			// The rejected body may contain a poisoned or oversized sample.
			// Discard the backfill so the next attempt carries the current
			// report only instead of resending the same failure forever.
			samples = nil
			sampler.clear()
			detail := res.describe(cfg.Key)
			if detail == "" {
				detail = fmt.Sprintf("HTTP %d", res.Status)
			}
			logf("reporter: report rejected: HTTP %d %s; dropping backfill and retrying in %s",
				res.Status, res.describe(cfg.Key), invalidBackoff)
			recordFailure(detail)
			setStatus("report rejected, backfill dropped: " + detail)
			wait = invalidBackoff
		default:
			accepted = false
			wait = jitter(backoff)
			logf("reporter: report failed: HTTP %d %s; retrying in %s",
				res.Status, res.describe(cfg.Key), wait)
			detail := res.describe(cfg.Key)
			if detail == "" {
				detail = fmt.Sprintf("HTTP %d", res.Status)
			}
			recordFailure(detail)
			setStatus("report failed: " + detail)
			backoff = nextBackoff(backoff)
		}
		if !sleepOrWake(wait) {
			return
		}
	}
}

type postResult struct {
	Status       int
	RetryAfter   time.Duration
	ErrorCode    string
	ErrorMessage string
}

func (r postResult) describe(key string) string {
	parts := make([]string, 0, 2)
	if r.ErrorCode != "" {
		parts = append(parts, r.ErrorCode)
	}
	if r.ErrorMessage != "" {
		parts = append(parts, truncate(redact(r.ErrorMessage, key), 256))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, ": ")
}

func postOnce(ctx context.Context, client *http.Client, endpoint string, policy HTTPPolicy, key string, body []byte) (postResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return postResult{}, err
	}
	// validateConfig already checked this; re-checking at send time keeps the
	// key from ever leaving over a disallowed scheme, whatever built cfg.
	if err := CheckEndpointScheme(req.URL, policy); err != nil {
		return postResult{}, fmt.Errorf("refusing endpoint: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "sdwand-reporter")

	resp, err := client.Do(req)
	if err != nil {
		return postResult{}, err
	}
	defer resp.Body.Close()

	res := postResult{
		Status:     resp.StatusCode,
		RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBytes))
	if len(data) > 0 {
		var payload struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(data, &payload) == nil {
			res.ErrorCode = payload.Error.Code
			res.ErrorMessage = payload.Error.Message
		}
	}
	return res, nil
}

func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs <= 0 {
			return 0
		}
		return min(time.Duration(secs)*time.Second, 15*time.Minute)
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := t.Sub(now); d > 0 {
			return min(d, 15*time.Minute)
		}
	}
	return 0
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	out := d + time.Duration(rand.Int64N(int64(d/4)+1))
	if out > maxBackoff {
		return maxBackoff
	}
	return out
}

func nextBackoff(d time.Duration) time.Duration {
	if d < minBackoff {
		d = minBackoff
	}
	d *= 2
	if d > maxBackoff {
		return maxBackoff
	}
	return d
}

func redact(s, key string) string {
	if key == "" {
		return s
	}
	return strings.ReplaceAll(s, key, "[redacted]")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func safeEndpoint(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "invalid URL"
	}
	return u.Scheme + "://" + u.Host + u.Path
}

func uptime(started, now time.Time) int64 {
	d := now.Sub(started)
	if d < 0 {
		return 0
	}
	return int64(d.Seconds())
}

func fallbackID(id string) string {
	if id == "" {
		return "sdwand"
	}
	return id
}

func displayName(s site.Site) string {
	if s.Name != "" {
		return s.Name
	}
	return s.ID
}

func endpointHost(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return strings.Trim(addr, "[]")
}

func siteKind(s site.Site) string {
	if s.Role == site.RoleHub {
		return "hub"
	}
	if s.IsFritzbox() {
		return "fritzbox"
	}
	return "unifi"
}

func exposureSummary(e *site.Exposure) string {
	if e == nil || (e.EgressAll && e.IngressAll) {
		return "open"
	}
	return "restricted"
}

func syncable(s site.Site) bool {
	return s.Role != site.RoleHub && !s.IsFritzbox()
}

func healthOf(inv *site.Inventory, st map[string]status.SiteStatus, drift endpointwatch.Status) string {
	if drift.Stale {
		return "degraded"
	}
	for _, s := range inv.Sites {
		if !syncable(s) {
			continue
		}
		rec, ok := st[s.ID]
		if !ok || !rec.OK {
			return "degraded"
		}
	}
	return "ok"
}

func buildMetrics(in Input, now time.Time) []Metric {
	inv := in.Inventory
	out := []Metric{
		metric("sites.total", "Sites", "count", len(inv.Sites)),
		metric("sites.syncing", "Syncing", "count", trackedSites(inv, in.Status)),
		metric("peers.total", "Peers", "count", peerCount(inv)),
	}
	if in.WgstatsAvailable {
		out = append(out, metric("peers.up", "Peers up", "count", peersUp(in.Peers, now)))
		if rx, tx, ok := totals(in.Rates); ok {
			out = append(out,
				metric("rx.bytes_per_second", "RX", "bytes_per_second", rx),
				metric("tx.bytes_per_second", "TX", "bytes_per_second", tx),
			)
		}
	}
	if in.Host.CPUPercent != nil {
		out = append(out, metric("cpu.percent", "CPU", "percent", *in.Host.CPUPercent))
	}
	if in.Host.MemTotalBytes > 0 {
		out = append(out,
			metric("mem.used_bytes", "Memory used", "bytes", in.Host.MemUsedBytes),
			metric("mem.total_bytes", "Memory total", "bytes", in.Host.MemTotalBytes),
		)
	}
	if in.Host.StorageTotalBytes > 0 {
		out = append(out,
			metric("storage.used_bytes", "Storage used", "bytes", in.Host.StorageUsedBytes),
			metric("storage.total_bytes", "Storage total", "bytes", in.Host.StorageTotalBytes),
		)
	}
	if in.Host.TempCelsius != nil {
		out = append(out, metric("temp.celsius", "Temp", "celsius", *in.Host.TempCelsius))
	}
	return out
}

func buildStates(in Input, now time.Time) []State {
	inv := in.Inventory
	out := []State{
		{Key: "topology", Label: "Topology", Value: string(inv.Topology), Severity: "info"},
		lastSyncState(inv, in.Status, now, in.SyncInterval),
	}

	drift := State{Key: "endpoint_drift", Label: "Endpoint drift", Value: "none", Severity: "ok"}
	switch {
	case in.Drift.Stale:
		drift.Value = in.Drift.Advertised
		if drift.Value == "" {
			drift.Value = "stale"
		}
		drift.Severity = "warn"
	case in.Drift.Err != "":
		drift.Value = "check failed"
		drift.Severity = "warn"
	}
	return append(out, drift)
}

func lastSyncState(inv *site.Inventory, st map[string]status.SiteStatus, now time.Time, syncInterval time.Duration) State {
	var newest time.Time
	seen := false
	for _, s := range inv.Sites {
		if !syncable(s) {
			continue
		}
		rec, ok := st[s.ID]
		if !ok {
			continue
		}
		if !seen || rec.LastSyncTime.After(newest) {
			newest = rec.LastSyncTime
			seen = true
		}
	}
	if !seen || newest.IsZero() {
		return State{Key: "last_sync", Label: "Last sync", Value: "never", Severity: "warn"}
	}
	if syncInterval <= 0 {
		syncInterval = defaultSyncInterval
	}
	age := now.Sub(newest)
	if age < 0 {
		age = 0
	}
	severity := "ok"
	if age > 2*syncInterval {
		severity = "warn"
	}
	return State{
		Key: "last_sync", Label: "Last sync",
		Value: age.Round(time.Second).String(), Severity: severity,
	}
}

func buildEntities(in Input, now time.Time) []Entity {
	inv := in.Inventory
	peers := peerMap(in.Peers)
	out := make([]Entity, 0, len(inv.Sites)+len(in.Peers))
	for _, s := range inv.Sites {
		out = append(out, siteEntity(in, s, peers, now))
	}
	if in.WgstatsAvailable {
		out = append(out, peerEntities(in, peers, now)...)
	}
	return out
}

func siteEntity(in Input, s site.Site, peers map[string]wgstats.PeerStats, now time.Time) Entity {
	rec, hasRec := in.Status[s.ID]
	e := Entity{
		ID:     s.ID,
		Kind:   "site",
		Name:   displayName(s),
		Health: siteHealth(s, rec, hasRec, in, peers, now),
	}
	disabledSeverity := "info"
	if len(s.DisabledPeers) > 0 {
		disabledSeverity = "warn"
	}
	e.States = append(e.States,
		State{Key: "role", Label: "Role", Value: string(s.Role), Severity: "info"},
		State{Key: "type", Label: "Type", Value: siteKind(s), Severity: "info"},
		syncState(s, rec, hasRec),
		State{Key: "lan_subnets", Label: "LAN subnets", Value: strings.Join(s.LANSubnets, ", "), Severity: "info"},
		State{Key: "disabled_peers", Label: "Disabled peers", Value: strings.Join(s.DisabledPeers, ", "), Severity: disabledSeverity},
		State{Key: "exposure", Label: "Exposure", Value: exposureSummary(s.Exposure), Severity: "info"},
	)
	if s.Exposure != nil {
		if raw, err := json.Marshal(s.Exposure); err == nil {
			e.States = append(e.States, State{
				Key: "exposure_json", Label: "Exposure policy", Value: string(raw), Severity: "info",
			})
		}
	}
	if s.ConsoleCertURL != "" {
		e.States = append(e.States, State{
			Key: "console_cert_url", Label: "Console certificate URL", Value: s.ConsoleCertURL, Severity: "info",
		})
	}
	if s.WireGuard.AdvertisedEndpoint != "" {
		e.States = append(e.States, State{
			Key: "endpoint", Label: "Endpoint", Value: s.WireGuard.AdvertisedEndpoint, Severity: "info",
		})
	}
	if cert := in.CertStatus[s.ID]; cert != "" {
		severity := "info"
		switch cert {
		case "ok":
			severity = "ok"
		case "changed":
			severity = "error"
		case "unavailable":
			severity = "warn"
		}
		e.States = append(e.States, State{
			Key: "cert_status", Label: "Certificate", Value: cert, Severity: severity,
		})
	}

	if !in.WgstatsAvailable {
		return e
	}

	if s.Role == site.RoleHub {
		e.Metrics = append(e.Metrics, metric("peers.up", "Peers up", "count", peersUp(in.Peers, now)))
		if rx, tx, ok := totals(in.Rates); ok {
			e.Metrics = append(e.Metrics,
				metric("rx.bytes_per_second", "RX", "bytes_per_second", rx),
				metric("tx.bytes_per_second", "TX", "bytes_per_second", tx),
			)
		}
		if hs, ok := newestHandshake(in.Peers); ok {
			e.States = append(e.States, State{
				Key: "last_handshake", Label: "Last handshake",
				Value: hs.UTC().Format(time.RFC3339), Severity: "info",
			})
		}
		return e
	}

	if s.WireGuard.PublicKey != "" {
		p, ok := peers[s.WireGuard.PublicKey]
		if ok {
			e.Metrics = append(e.Metrics, metric("peers.up", "Peers up", "count", boolCount(peerUp(p, now))))
			if !p.LatestHandshake.IsZero() {
				e.States = append(e.States, State{
					Key: "last_handshake", Label: "Last handshake",
					Value: p.LatestHandshake.UTC().Format(time.RFC3339), Severity: "info",
				})
			}
		} else {
			e.Metrics = append(e.Metrics, metric("peers.up", "Peers up", "count", 0))
		}
		if rate, ok := in.Rates[s.WireGuard.PublicKey]; ok {
			e.Metrics = append(e.Metrics,
				metric("rx.bytes_per_second", "RX", "bytes_per_second", rate.RxBytesPerSec),
				metric("tx.bytes_per_second", "TX", "bytes_per_second", rate.TxBytesPerSec),
			)
		}
	}
	return e
}

func syncState(s site.Site, rec status.SiteStatus, has bool) State {
	if s.Role == site.RoleHub || s.IsFritzbox() {
		return State{Key: "sync", Label: "Sync", Value: "not applicable", Severity: "info"}
	}
	if !has {
		return State{Key: "sync", Label: "Sync", Value: "never", Severity: "warn"}
	}
	if rec.Paused {
		value := "paused"
		if rec.Err != "" {
			value = "paused: " + rec.Err
		}
		return State{Key: "sync", Label: "Sync", Value: value, Severity: "warn"}
	}
	if rec.OK {
		return State{Key: "sync", Label: "Sync", Value: "ok", Severity: "ok"}
	}
	value := rec.Err
	if value == "" {
		value = "failed"
	}
	return State{Key: "sync", Label: "Sync", Value: value, Severity: "error"}
}

func siteHealth(s site.Site, rec status.SiteStatus, hasRec bool, in Input, peers map[string]wgstats.PeerStats, now time.Time) string {
	if s.Role == site.RoleHub {
		if in.Drift.Stale {
			return "degraded"
		}
		return "ok"
	}
	if s.IsFritzbox() {
		if !in.WgstatsAvailable {
			return "unknown"
		}
		p, ok := peers[s.WireGuard.PublicKey]
		if !ok {
			return "unknown"
		}
		if peerUp(p, now) {
			return "ok"
		}
		return "degraded"
	}
	if !hasRec {
		return "unknown"
	}
	if rec.OK {
		return "ok"
	}
	if rec.Paused {
		return "degraded"
	}
	return "error"
}

func peerEntities(in Input, peers map[string]wgstats.PeerStats, now time.Time) []Entity {
	names := make(map[string]string, len(in.Inventory.Sites))
	for _, s := range in.Inventory.Sites {
		if s.WireGuard.PublicKey != "" {
			names[s.WireGuard.PublicKey] = displayName(s)
		}
	}

	out := make([]Entity, 0, len(peers))
	for key, p := range peers {
		name := names[key]
		if name == "" {
			name = shortKey(key)
		}
		health := "unknown"
		if peerUp(p, now) {
			health = "ok"
		}
		e := Entity{ID: key, Kind: "peer", Name: name, Health: health}
		e.Metrics = []Metric{
			metric("rx.bytes", "RX", "bytes", p.RxBytes),
			metric("tx.bytes", "TX", "bytes", p.TxBytes),
		}
		if rate, ok := in.Rates[key]; ok {
			e.Metrics = append(e.Metrics,
				metric("rx.bytes_per_second", "RX rate", "bytes_per_second", rate.RxBytesPerSec),
				metric("tx.bytes_per_second", "TX rate", "bytes_per_second", rate.TxBytesPerSec),
			)
		}
		value := "never"
		severity := "warn"
		if !p.LatestHandshake.IsZero() {
			value = p.LatestHandshake.UTC().Format(time.RFC3339)
			severity = "ok"
		}
		e.States = append(e.States, State{
			Key: "last_handshake", Label: "Last handshake", Value: value, Severity: severity,
		})
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func metric(key, label, unit string, value any) Metric {
	return Metric{Key: key, Label: label, Unit: unit, Value: value}
}

func trackedSites(inv *site.Inventory, st map[string]status.SiteStatus) int {
	n := 0
	for _, s := range inv.Sites {
		if !syncable(s) {
			continue
		}
		if _, ok := st[s.ID]; ok {
			n++
		}
	}
	return n
}

func peerCount(inv *site.Inventory) int {
	if inv.Hub() == nil {
		return len(inv.Sites)
	}
	return len(inv.Sites) - 1
}

func peersUp(peers []wgstats.PeerStats, now time.Time) int {
	n := 0
	for _, p := range peers {
		if peerUp(p, now) {
			n++
		}
	}
	return n
}

func peerUp(p wgstats.PeerStats, now time.Time) bool {
	if p.LatestHandshake.IsZero() {
		return false
	}
	return now.Sub(p.LatestHandshake) <= peerUpWindow
}

func newestHandshake(peers []wgstats.PeerStats) (time.Time, bool) {
	var newest time.Time
	ok := false
	for _, p := range peers {
		if p.LatestHandshake.IsZero() {
			continue
		}
		if !ok || p.LatestHandshake.After(newest) {
			newest = p.LatestHandshake
			ok = true
		}
	}
	return newest, ok
}

func totals(rates map[string]wgstats.Rate) (rx, tx float64, ok bool) {
	if len(rates) == 0 {
		return 0, 0, false
	}
	for _, r := range rates {
		rx += r.RxBytesPerSec
		tx += r.TxBytesPerSec
	}
	return rx, tx, true
}

func peerMap(peers []wgstats.PeerStats) map[string]wgstats.PeerStats {
	out := make(map[string]wgstats.PeerStats, len(peers))
	for _, p := range peers {
		out[p.PublicKey] = p
	}
	return out
}

func boolCount(b bool) int {
	if b {
		return 1
	}
	return 0
}

func shortKey(key string) string {
	if len(key) <= 12 {
		return key
	}
	return key[:12] + "..."
}
