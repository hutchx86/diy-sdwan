// Package endpointwatch detects when the hub's advertised WireGuard
// endpoint no longer matches the box's current public IP.
//
// Only the hub's address matters: spokes dial out, and WireGuard updates a
// peer's endpoint on the next handshake. An imported spoke config cannot be
// updated over the console API, so drift is reported to the operator, who
// must re-import affected configs. A DDNS hostname avoids the problem
// entirely, and Check skips the lookup for hostname endpoints.
package endpointwatch

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/site"
)

// DefaultIPEchoURL is queried for this host's current public IP when no
// override is configured. ipify returns the caller's source IP as plain
// text and nothing else, no auth, no rate-limit surprises for the
// once-per-sync-interval call volume this package makes.
const DefaultIPEchoURL = "https://api.ipify.org"

const defaultTimeout = 10 * time.Second

// Fetcher returns the caller's current public IP.
type Fetcher func(ctx context.Context) (string, error)

// HTTPFetcher builds a Fetcher that GETs url and expects the whole
// response body to be a single IP address (ipify's contract, and every
// drop-in-compatible alternative's). A non-2xx status or a body that
// doesn't parse as an IP is an error, not a silently-wrong answer.
func HTTPFetcher(url string, client *http.Client) Fetcher {
	if client == nil {
		client = &http.Client{Timeout: defaultTimeout}
	}
	return func(ctx context.Context) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return "", fmt.Errorf("endpointwatch: building request: %w", err)
		}
		resp, err := client.Do(req)
		if err != nil {
			return "", fmt.Errorf("endpointwatch: fetching current public IP from %s: %w", url, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
		if err != nil {
			return "", fmt.Errorf("endpointwatch: reading response from %s: %w", url, err)
		}
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("endpointwatch: %s returned %s: %s", url, resp.Status, strings.TrimSpace(string(body)))
		}
		ip := strings.TrimSpace(string(body))
		if net.ParseIP(ip) == nil {
			return "", fmt.Errorf("endpointwatch: %s returned a non-IP response: %q", url, ip)
		}
		return ip, nil
	}
}

// Status is the outcome of the most recent Check.
type Status struct {
	// Checked is false until the hub has an AdvertisedEndpoint set at
	// all, nothing to compare yet, distinct from having checked and
	// found no drift.
	Checked bool
	// IsHostname is true when AdvertisedEndpoint's host is a DNS name
	// rather than a raw IP, Check does not call the Fetcher in this
	// case (see the package doc comment), and Stale is always false.
	IsHostname bool
	Stale      bool
	Advertised string // the host part of the hub's AdvertisedEndpoint
	Current    string // this host's current public IP, when known
	CheckedAt  time.Time
	Err        string // set when the Fetcher itself failed; Stale is meaningless then
}

// Check compares hub's advertised endpoint against its actual current
// public IP, as reported by fetch. Only the host is compared, a port
// change isn't a WAN-IP-drift problem and isn't this package's concern.
func Check(ctx context.Context, hub site.Site, fetch Fetcher) Status {
	if hub.WireGuard.AdvertisedEndpoint == "" {
		return Status{}
	}
	host, _, err := net.SplitHostPort(hub.WireGuard.AdvertisedEndpoint)
	if err != nil {
		return Status{Checked: true, CheckedAt: time.Now(), Err: fmt.Sprintf("advertised endpoint %q is not host:port: %v", hub.WireGuard.AdvertisedEndpoint, err)}
	}
	if net.ParseIP(host) == nil {
		return Status{Checked: true, IsHostname: true, Advertised: host, CheckedAt: time.Now()}
	}

	current, err := fetch(ctx)
	if err != nil {
		return Status{Checked: true, Advertised: host, CheckedAt: time.Now(), Err: err.Error()}
	}
	return Status{
		Checked:    true,
		Advertised: host,
		Current:    current,
		Stale:      current != host,
		CheckedAt:  time.Now(),
	}
}

// Tracker holds the single most recent Status, there is only ever one
// hub in a hub-and-spoke inventory, so unlike status.Tracker this isn't
// keyed by site ID.
type Tracker struct {
	mu sync.RWMutex
	s  Status
}

func NewTracker() *Tracker {
	return &Tracker{}
}

func (t *Tracker) Set(s Status) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.s = s
}

func (t *Tracker) Get() Status {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.s
}
