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
	"strings"
	"sync"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/reporter"
)

const (
	DefaultInterval     = 5 * time.Second
	DefaultTimeout      = 10 * time.Second
	minBackoff          = 5 * time.Second
	maxBackoff          = time.Minute
	unauthorizedBackoff = 5 * time.Minute
	maxRecent           = 100
	runTimeout          = 50 * time.Second
)

var errUnauthorized = errors.New("control: unauthorized")

// Config is the control loop's runtime configuration. Endpoint is the
// orchestrator base URL, not the report URL; ConfigFromEnv derives it from
// the reporter endpoint.
type Config struct {
	Endpoint string
	Key      string
	CAFile   string
	Interval time.Duration
	Timeout  time.Duration

	logf       func(format string, args ...any)
	sleep      func(ctx context.Context, d time.Duration) bool
	httpClient *http.Client
}

// Executor runs one action and returns its result payload.
type Executor interface {
	ExecuteControl(ctx context.Context, action string, params map[string]any) (any, error)
}

// ConfigFromEnv reads DIY_ORCHESTRATOR_CONTROL_KEY and derives the API base
// from the reporter endpoint. It returns on=false when the key is unset, so
// existing deployments keep monitoring without control.
func ConfigFromEnv(reportEndpoint, caFile string) (Config, bool, error) {
	return configForKey(reportEndpoint, caFile, strings.TrimSpace(os.Getenv("DIY_ORCHESTRATOR_CONTROL_KEY")))
}

// ConfigFromEnvOrFile prefers DIY_ORCHESTRATOR_CONTROL_KEY and otherwise reads
// control.json, which the settings page writes. A missing file means control
// is off.
func ConfigFromEnvOrFile(reportEndpoint, caFile, keyPath string) (Config, bool, error) {
	key := strings.TrimSpace(os.Getenv("DIY_ORCHESTRATOR_CONTROL_KEY"))
	if key == "" {
		var err error
		key, err = LoadKeyFile(keyPath)
		if err != nil {
			return Config{}, false, err
		}
	}
	return configForKey(reportEndpoint, caFile, key)
}

func configForKey(reportEndpoint, caFile, key string) (Config, bool, error) {
	if key == "" {
		return Config{}, false, nil
	}
	if !strings.HasPrefix(key, "diyo_") {
		return Config{}, false, errors.New("control key does not look like a control key (expected diyo_<id>_<secret>)")
	}
	base, err := controlBase(reportEndpoint)
	if err != nil {
		return Config{}, false, err
	}
	return Config{
		Endpoint: base,
		Key:      key,
		CAFile:   strings.TrimSpace(caFile),
		Interval: DefaultInterval,
		Timeout:  DefaultTimeout,
	}, true, nil
}

// controlBase turns a full /api/v1/report URL into the API base. The
// report endpoint is the only orchestrator URL the operator configures, so
// the control loop reuses its scheme, host and path prefix.
func controlBase(reportEndpoint string) (string, error) {
	raw := strings.TrimSpace(reportEndpoint)
	if raw == "" {
		return "", errors.New("a control key is set but no orchestrator report endpoint is configured")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("parsing orchestrator endpoint: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", errors.New("orchestrator endpoint must use http or https")
	}
	if u.Host == "" {
		return "", errors.New("orchestrator endpoint must include a host")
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
	exec     Executor
	logf     func(format string, args ...any)
	sleep    func(ctx context.Context, d time.Duration) bool

	mu    sync.Mutex
	done  map[string]outcome
	order []string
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
		hc, err = reporter.NewHTTPClient(cfg.CAFile, cfg.Timeout)
		if err != nil {
			return nil, err
		}
	}
	sleep := cfg.sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	return &Client{
		base:     strings.TrimSuffix(cfg.Endpoint, "/"),
		key:      cfg.Key,
		interval: cfg.Interval,
		http:     hc,
		exec:     exec,
		logf:     logf,
		sleep:    sleep,
		done:     make(map[string]outcome),
	}, nil
}

// Run polls until ctx is cancelled. It logs only command IDs and HTTP
// statuses, never parameters, results or the control key.
func (c *Client) Run(ctx context.Context) {
	backoff := c.interval
	for {
		cmd, err := c.next(ctx)
		if err != nil {
			if errors.Is(err, errUnauthorized) {
				c.logf("control: unauthorized; check DIY_ORCHESTRATOR_CONTROL_KEY")
				if !c.sleep(ctx, unauthorizedBackoff) {
					return
				}
				continue
			}
			c.logf("control: polling: %v", err)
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

func (c *Client) next(ctx context.Context) (*command, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/v1/commands", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	resp, err := c.http.Do(req)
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
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return nil, fmt.Errorf("unexpected HTTP %d", resp.StatusCode)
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

func (c *Client) handle(ctx context.Context, cmd *command) {
	if prior, ok := c.recent(cmd.ID); ok {
		c.post(ctx, cmd.ID, prior)
		return
	}

	runCtx, cancel := context.WithTimeout(ctx, runTimeout)
	value, err := c.exec.ExecuteControl(runCtx, cmd.Action, cmd.Params)
	cancel()

	res := outcome{status: "succeeded", value: value, at: time.Now()}
	if err != nil {
		res = outcome{status: "failed", err: err.Error(), at: time.Now()}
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
