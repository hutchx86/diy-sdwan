// Package control implements the diy-sdwan side of the orchestrator's
// control plane: a short poll for queued actions, execution through an
// Executor, and a result POST. The reporter remains a separate outbound
// loop; this one is enabled only when a control key is configured.
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/core"
	"github.com/hutchx86/diy-sdwan/internal/orchestrator"
)

const (
	DefaultInterval           = 5 * time.Second
	DefaultTimeout            = 10 * time.Second
	minBackoff                = 5 * time.Second
	maxBackoff                = time.Minute
	unauthorizedBackoff       = 5 * time.Minute
	unknownIntegrationBackoff = 60 * time.Second
	maxRecent                 = 100
	runTimeout                = 50 * time.Second
)

var errUnauthorized = errors.New("control: unauthorized")

type pollError struct {
	status     int
	retryAfter time.Duration
	code       string
}

func (e *pollError) Error() string { return fmt.Sprintf("unexpected HTTP %d", e.status) }

func pollRetryAfter(err error) time.Duration {
	var pe *pollError
	if errors.As(err, &pe) {
		return pe.retryAfter
	}
	return 0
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

// Config is the control loop's runtime configuration. Endpoint is the
// orchestrator base URL, not the report URL; ConfigFromEnv derives it from
// the reporter endpoint.
type Config struct {
	Endpoint    string
	Key         string
	CAFile      string
	HistoryPath string
	Interval    time.Duration
	Timeout     time.Duration

	sleep      func(ctx context.Context, d time.Duration) bool
	httpClient *http.Client
	status     func(string)
	caDigest   string
}

// Executor runs one action and returns its result payload.
type Executor interface {
	ExecuteControl(ctx context.Context, action string, params map[string]any) (any, error)
}

// ConfigFromEnv reads DIYSDWAN_ORCHESTRATOR_CONTROL_KEY and derives the API base
// from the reporter endpoint. It returns on=false when the key is unset, so
// existing deployments keep monitoring without control.
func ConfigFromEnv(reportEndpoint, caFile string, policy orchestrator.HTTPPolicy) (Config, bool, error) {
	return configForKey(reportEndpoint, caFile, policy, strings.TrimSpace(core.Env("CONTROL_KEY")))
}

// ConfigFromEnvOrFile prefers DIYSDWAN_ORCHESTRATOR_CONTROL_KEY and otherwise reads
// control.json, which the settings page writes. A missing file means control
// is off. policy is the reporter's plain-http policy: the control loop talks
// to the same orchestrator and carries a more powerful key, so it never
// accepts a scheme the reporter would refuse.
func ConfigFromEnvOrFile(reportEndpoint, caFile string, policy orchestrator.HTTPPolicy, keyPath string) (Config, bool, error) {
	key := strings.TrimSpace(core.Env("CONTROL_KEY"))
	if key == "" {
		var err error
		key, err = LoadKeyFile(keyPath)
		if err != nil {
			return Config{}, false, err
		}
	}
	return configForKey(reportEndpoint, caFile, policy, key)
}

func configForKey(reportEndpoint, caFile string, policy orchestrator.HTTPPolicy, key string) (Config, bool, error) {
	if key == "" {
		return Config{}, false, nil
	}
	if !strings.HasPrefix(key, "diyo_") {
		return Config{}, false, errors.New("control key does not look like a control key (expected diyo_<id>_<secret>)")
	}
	base, err := controlBase(reportEndpoint, policy)
	if err != nil {
		return Config{}, false, err
	}
	caFile = strings.TrimSpace(caFile)
	return Config{
		Endpoint: base,
		Key:      key,
		CAFile:   caFile,
		Interval: DefaultInterval,
		Timeout:  DefaultTimeout,
		caDigest: caVersion(caFile),
	}, true, nil
}

// controlBase turns a full /api/v1/report URL into the API base. The
// report endpoint is the only orchestrator URL the operator configures, so
// the control loop reuses its scheme, host and path prefix.
func controlBase(reportEndpoint string, policy orchestrator.HTTPPolicy) (string, error) {
	raw := strings.TrimSpace(reportEndpoint)
	if raw == "" {
		return "", errors.New("a control key is set but no orchestrator report endpoint is configured")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("parsing orchestrator endpoint: %w", err)
	}
	if u.Host == "" {
		return "", errors.New("orchestrator endpoint must include a host")
	}
	if err := orchestrator.CheckEndpointScheme(u, policy); err != nil {
		return "", fmt.Errorf("orchestrator endpoint: %w", err)
	}
	if u.User != nil {
		return "", errors.New("orchestrator endpoint must not contain userinfo")
	}
	path := strings.TrimSuffix(u.Path, "/")
	if !strings.HasSuffix(path, "/api/v1/report") {
		return "", fmt.Errorf("orchestrator endpoint %q must end in /api/v1/report", raw)
	}
	u.Path = strings.TrimSuffix(path, "/api/v1/report")
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimSuffix(u.String(), "/"), nil
}

type command struct {
	ID         string         `json:"id"`
	Action     string         `json:"action"`
	Params     map[string]any `json:"params"`
	Attempts   int            `json:"attempts"`
	LeaseUntil string         `json:"lease_until"`
}

type nextResponse struct {
	Command *command `json:"command"`
}

type outcome struct {
	status string
	value  any
	err    string
	at     time.Time
}

// Client polls the orchestrator and executes one command at a time.
type Client struct {
	base     string
	key      string
	interval time.Duration
	http     *http.Client
	pollHTTP *http.Client
	exec     Executor
	logf     func(format string, args ...any)
	sleep    func(ctx context.Context, d time.Duration) bool
	status   func(string)

	mu      sync.Mutex
	done    map[string]outcome
	order   []string
	history map[string]string
	// historyOrder lists history's ids, oldest first, for trimming.
	historyOrder []string
	historyErr   string
	statePath    string
}

// New builds a control client. The HTTP client uses the reporter's TLS
// policy unless a test supplies one.
func New(cfg Config, exec Executor, logf func(format string, args ...any)) (*Client, error) {
	if exec == nil {
		return nil, errors.New("control: executor is required")
	}
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, errors.New("control: endpoint is required")
	}
	if strings.TrimSpace(cfg.Key) == "" {
		return nil, errors.New("control: key is required")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if logf == nil {
		logf = log.Printf
	}
	hc := cfg.httpClient
	if hc == nil {
		var err error
		hc, err = orchestrator.NewHTTPClient(cfg.Endpoint, cfg.CAFile, cfg.Timeout)
		if err != nil {
			return nil, err
		}
	}
	sleep := cfg.sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	pollHTTP := *hc
	if pollHTTP.Timeout < 30*time.Second {
		pollHTTP.Timeout = 30 * time.Second
	}
	client := &Client{
		base:      strings.TrimSuffix(cfg.Endpoint, "/"),
		key:       cfg.Key,
		interval:  cfg.Interval,
		pollHTTP:  &pollHTTP,
		http:      hc,
		exec:      exec,
		logf:      logf,
		sleep:     sleep,
		status:    cfg.status,
		done:      make(map[string]outcome),
		history:   make(map[string]string),
		statePath: cfg.HistoryPath,
	}
	client.loadHistory()
	if client.historyErr != "" {
		logf("control: history %s: %s", cfg.HistoryPath, client.historyErr)
	}
	return client, nil
}

// maxHistory bounds how many command ids are remembered across restarts.
const maxHistory = 200

func (c *Client) loadHistory() {
	if c.statePath == "" {
		return
	}
	data, err := os.ReadFile(c.statePath)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		c.historyErr = err.Error()
		return
	}
	var payload struct {
		Seen  map[string]string `json:"seen"`
		Order []string          `json:"order"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		c.historyErr = err.Error()
		return
	}
	if payload.Seen == nil {
		c.historyErr = "seen map is missing"
		return
	}
	for id, status := range payload.Seen {
		c.history[id] = status
	}
	ordered := make(map[string]bool, len(payload.Order))
	for _, id := range payload.Order {
		ordered[id] = true
	}
	// A file written before the order was saved has ids with no known age.
	// They count as the oldest.
	for id := range c.history {
		if !ordered[id] {
			c.historyOrder = append(c.historyOrder, id)
		}
	}
	c.historyOrder = append(c.historyOrder, payload.Order...)
}

func (c *Client) saveStatus(id, status string) error {
	if c.statePath == "" {
		return nil
	}
	updated := make(map[string]string, len(c.history)+1)
	for key, value := range c.history {
		updated[key] = value
	}
	updated[id] = status
	order := make([]string, 0, len(updated))
	for _, key := range c.historyOrder {
		if _, ok := updated[key]; ok && key != id {
			order = append(order, key)
		}
	}
	order = append(order, id)
	for len(order) > maxHistory {
		delete(updated, order[0])
		order = order[1:]
	}
	data, err := json.Marshal(map[string]any{"seen": updated, "order": order})
	if err != nil {
		return err
	}
	dir := filepath.Dir(c.statePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".control-history-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, c.statePath); err != nil {
		return err
	}
	c.history = updated
	c.historyOrder = order
	return nil
}

// Run polls until ctx is cancelled. It logs only command IDs and HTTP
// statuses, never parameters, results or the control key.
func (c *Client) Run(ctx context.Context) {
	backoff := c.interval
	for {
		cmd, err := c.next(ctx)
		if err != nil {
			if errors.Is(err, errUnauthorized) {
				c.logf("control: unauthorized; check DIYSDWAN_ORCHESTRATOR_CONTROL_KEY")
				c.setStatus("unauthorized; check the control key")
				if !c.sleep(ctx, unauthorizedBackoff) {
					return
				}
				continue
			}
			var pe *pollError
			if errors.As(err, &pe) && pe.code == "unknown_integration" {
				c.logf("control: integration is not installed; retrying in %s", unknownIntegrationBackoff)
				c.setStatus("integration is not installed")
				if !c.sleep(ctx, unknownIntegrationBackoff) {
					return
				}
				continue
			}
			c.logf("control: polling: %v", err)
			c.setStatus("polling: " + err.Error())
			if retry := pollRetryAfter(err); retry > 0 {
				if !c.sleep(ctx, retry) {
					return
				}
				continue
			}
			if !c.sleep(ctx, jitter(backoff)) {
				return
			}
			if backoff < maxBackoff {
				backoff *= 2
				if backoff > maxBackoff {
					backoff = maxBackoff
				}
			}
			continue
		}
		backoff = c.interval
		c.setStatus("")
		if cmd == nil {
			if !c.sleep(ctx, c.interval) {
				return
			}
			continue
		}
		c.handle(ctx, cmd)
		if !c.sleep(ctx, c.interval) {
			return
		}
	}
}

func (c *Client) setStatus(message string) {
	if c.status == nil {
		return
	}
	if c.historyErr != "" {
		if message == "" {
			message = "control history unreadable"
		} else {
			message += "; control history unreadable"
		}
	}
	c.status(message)
}

func (c *Client) next(ctx context.Context) (*command, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/v1/commands?wait=25s", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	resp, err := c.pollHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNoContent:
		return nil, nil
	case http.StatusUnauthorized:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return nil, errUnauthorized
	case http.StatusOK:
	default:
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		code := ""
		var payload struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if json.Unmarshal(data, &payload) == nil {
			code = payload.Error.Code
		}
		return nil, &pollError{
			status:     resp.StatusCode,
			retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
			code:       code,
		}
	}

	var out nextResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("decoding command: %w", err)
	}
	if out.Command == nil || out.Command.ID == "" {
		return nil, errors.New("empty command")
	}
	return out.Command, nil
}

// retryableAction reports whether re-executing a command that was persisted
// as "running" before a restart is safe. Reads and desired-state setters are
// idempotent; create/delete/toggle operations are not.
func retryableAction(action string) bool {
	switch action {
	case "site.sync", "site.update", "site.config", "routes.set_enabled",
		"endpoint.set", "cert.pin", "hub.apply":
		return true
	}
	return false
}

func (c *Client) handle(ctx context.Context, cmd *command) {
	if c.historyErr != "" {
		c.post(ctx, cmd.ID, outcome{status: "failed", err: "state_unreadable: " + c.historyErr})
		return
	}
	if prior, ok := c.recent(cmd.ID); ok {
		c.post(ctx, cmd.ID, prior)
		return
	}
	if status, ok := c.history[cmd.ID]; ok {
		if status == "running" && retryableAction(cmd.Action) {
			// The daemon died after persisting "running" but before (or
			// during) an idempotent action. Re-executing it is safe and
			// preserves the orchestrator's at-least-once attempt budget.
			delete(c.history, cmd.ID)
		} else {
			res := outcome{status: "failed", err: "duplicate_failed"}
			switch status {
			case "succeeded":
				res = outcome{status: "succeeded", value: map[string]any{"duplicate": true}}
			case "running":
				res.err = "result_unknown: command was started before the control loop restarted"
			}
			c.post(ctx, cmd.ID, res)
			return
		}
	}
	if err := c.saveStatus(cmd.ID, "running"); err != nil {
		c.post(ctx, cmd.ID, outcome{status: "failed", err: "state_not_writable: " + err.Error()})
		return
	}

	runCtx, cancel := context.WithTimeout(ctx, runTimeout)
	value, err := c.exec.ExecuteControl(runCtx, cmd.Action, cmd.Params)
	cancel()

	res := outcome{status: "succeeded", value: value, at: time.Now()}
	if err != nil {
		res = outcome{status: "failed", err: err.Error(), at: time.Now()}
	}
	if saveErr := c.saveStatus(cmd.ID, res.status); saveErr != nil {
		c.logf("control: persist result status for %s: %v", cmd.ID, saveErr)
	}
	c.remember(cmd.ID, res)
	c.post(ctx, cmd.ID, res)
}

func (c *Client) post(ctx context.Context, id string, res outcome) {
	payload := map[string]any{"status": res.status}
	if res.status == "succeeded" {
		payload["result"] = res.value
	} else {
		payload["error"] = res.err
	}
	body, err := json.Marshal(payload)
	if err != nil {
		c.logf("control: encoding result for %s: %v", id, err)
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.base+"/api/v1/commands/"+url.PathEscape(id)+"/result", bytes.NewReader(body))
	if err != nil {
		c.logf("control: building result request for %s: %v", id, err)
		return
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		c.logf("control: posting result for %s: %v", id, err)
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		c.logf("control: result for %s rejected with HTTP %d", id, resp.StatusCode)
	}
}

func (c *Client) recent(id string) (outcome, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	res, ok := c.done[id]
	return res, ok
}

func (c *Client) remember(id string, res outcome) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.done[id]; !ok {
		c.order = append(c.order, id)
	}
	c.done[id] = res
	for len(c.order) > maxRecent {
		old := c.order[0]
		c.order = c.order[1:]
		delete(c.done, old)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	half := d / 2
	return half + time.Duration(rand.Int63n(int64(half)+1))
}
