// Package wgstats reads live WireGuard handshakes and traffic counters from
// the kernel with the wg CLI.
//
// It only reads the hub's local interface, which sdwand owns directly.
// Spoke tunnels live on UniFi consoles as imported clients, and no console
// API exposes their live state.
package wgstats

import (
	"bufio"
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PeerStats is one peer's line from `wg show <iface> dump`.
type PeerStats struct {
	PublicKey           string
	Endpoint            string // "" if never connected
	AllowedIPs          []string
	LatestHandshake     time.Time // zero value if no handshake yet
	RxBytes             int64
	TxBytes             int64
	PersistentKeepalive int // seconds; 0 means off
}

// InterfaceStats is one local WireGuard interface's current state. The
// interface's own private key is deliberately not part of this struct:
// wgstats has no business surfacing it anywhere (matches how site.Site's
// PrivateKey/APIKey are treated: never logged, never displayed).
type InterfaceStats struct {
	Interface  string
	PublicKey  string
	ListenPort int
	Peers      []PeerStats
}

// Runner executes `wg show <iface> dump` (or an equivalent) and returns
// its raw stdout. A seam for tests, ExecRunner is the real
// implementation used in production.
type Runner func(ctx context.Context, iface string) (string, error)

// ExecRunner shells out to the real `wg` binary. Requires `wg` on PATH
// and enough privilege to read WireGuard interface state (root or
// CAP_NET_ADMIN), see packaging/ for how the systemd unit grants that.
func ExecRunner() Runner {
	return func(ctx context.Context, iface string) (string, error) {
		out, err := exec.CommandContext(ctx, "wg", "show", iface, "dump").Output()
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				return "", fmt.Errorf("wgstats: wg show %s dump: %w: %s", iface, err, strings.TrimSpace(string(exitErr.Stderr)))
			}
			return "", fmt.Errorf("wgstats: running wg show %s dump: %w", iface, err)
		}
		return string(out), nil
	}
}

// Collect runs the Runner and parses its output.
func Collect(ctx context.Context, iface string, run Runner) (InterfaceStats, error) {
	dump, err := run(ctx, iface)
	if err != nil {
		return InterfaceStats{}, err
	}
	return Parse(iface, dump)
}

// Parse reads `wg show <iface> dump` output: an optional first line
// describing the interface itself (private-key, public-key, listen-port,
// fwmark), then one line per peer (public-key, preshared-key, endpoint,
// allowed-ips, latest-handshake, rx-bytes, tx-bytes, persistent-
// keepalive). Fields are tab-separated; "(none)" marks an empty
// endpoint/preshared-key, "off" marks no persistent-keepalive. See `man
// wg`'s "dump" description.
func Parse(iface, dump string) (InterfaceStats, error) {
	stats := InterfaceStats{Interface: iface}
	scanner := bufio.NewScanner(strings.NewReader(dump))
	first := true
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r\n")
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")

		if first {
			first = false
			// fields[0] is the interface's own private key, never kept.
			if len(fields) < 3 {
				return InterfaceStats{}, fmt.Errorf("wgstats: malformed interface line (want >= 3 fields, got %d): %q", len(fields), line)
			}
			stats.PublicKey = fields[1]
			port, err := strconv.Atoi(fields[2])
			if err != nil {
				return InterfaceStats{}, fmt.Errorf("wgstats: malformed listen-port %q: %w", fields[2], err)
			}
			stats.ListenPort = port
			continue
		}

		if len(fields) < 8 {
			return InterfaceStats{}, fmt.Errorf("wgstats: malformed peer line (want 8 fields, got %d): %q", len(fields), line)
		}
		peer := PeerStats{PublicKey: fields[0]}
		if fields[2] != "(none)" {
			peer.Endpoint = fields[2]
		}
		if fields[3] != "" {
			peer.AllowedIPs = strings.Split(fields[3], ",")
		}
		handshakeUnix, err := strconv.ParseInt(fields[4], 10, 64)
		if err != nil {
			return InterfaceStats{}, fmt.Errorf("wgstats: malformed latest-handshake %q: %w", fields[4], err)
		}
		if handshakeUnix > 0 {
			peer.LatestHandshake = time.Unix(handshakeUnix, 0)
		}
		rx, err := strconv.ParseInt(fields[5], 10, 64)
		if err != nil {
			return InterfaceStats{}, fmt.Errorf("wgstats: malformed rx-bytes %q: %w", fields[5], err)
		}
		peer.RxBytes = rx
		tx, err := strconv.ParseInt(fields[6], 10, 64)
		if err != nil {
			return InterfaceStats{}, fmt.Errorf("wgstats: malformed tx-bytes %q: %w", fields[6], err)
		}
		peer.TxBytes = tx
		if fields[7] != "off" {
			ka, err := strconv.Atoi(fields[7])
			if err != nil {
				return InterfaceStats{}, fmt.Errorf("wgstats: malformed persistent-keepalive %q: %w", fields[7], err)
			}
			peer.PersistentKeepalive = ka
		}
		stats.Peers = append(stats.Peers, peer)
	}
	if err := scanner.Err(); err != nil {
		return InterfaceStats{}, fmt.Errorf("wgstats: reading wg dump output: %w", err)
	}
	return stats, nil
}

// PeerByPublicKey returns the peer matching pubKey, or false if none of
// the interface's current peers match, e.g. a spoke whose config was
// generated but never actually imported yet.
func (s InterfaceStats) PeerByPublicKey(pubKey string) (PeerStats, bool) {
	for _, p := range s.Peers {
		if p.PublicKey == pubKey {
			return p, true
		}
	}
	return PeerStats{}, false
}

// DefaultRateInterval is the default minimum spacing between the two
// counter readings a throughput rate is derived from (see Sampler). One
// second reads as "current" while being long enough that the rate isn't
// dominated by counter jitter.
const DefaultRateInterval = time.Second

// DefaultMaxRateWindow bounds how stale the previous reading may be before
// Sampler discards it and takes a fresh short measurement instead.
// Without it, a view after a long idle gap would report an average over
// that entire gap, which is not "current" throughput at all.
const DefaultMaxRateWindow = 5 * time.Second

// Rate is one peer's throughput over some measurement window, derived from
// two byte-counter samples, WireGuard's counters are cumulative, so a rate
// is the only way to show "current speed" from them (see Rates).
type Rate struct {
	RxBytesPerSec float64
	TxBytesPerSec float64
	Window        time.Duration // the interval the deltas were actually measured over
}

// Rates derives per-peer throughput by differencing two samples of the same
// interface taken elapsed apart, keyed by peer public key. A peer absent
// from prev is skipped (nothing to difference against); a negative delta
// (counter reset, or a peer removed and re-added between samples) clamps to
// zero rather than reporting negative throughput. elapsed <= 0 yields no
// rates.
func Rates(prev, cur InterfaceStats, elapsed time.Duration) map[string]Rate {
	out := make(map[string]Rate, len(cur.Peers))
	secs := elapsed.Seconds()
	if secs <= 0 {
		return out
	}
	for _, p := range cur.Peers {
		before, ok := prev.PeerByPublicKey(p.PublicKey)
		if !ok {
			continue
		}
		rx := float64(p.RxBytes - before.RxBytes)
		tx := float64(p.TxBytes - before.TxBytes)
		if rx < 0 {
			rx = 0
		}
		if tx < 0 {
			tx = 0
		}
		out[p.PublicKey] = Rate{RxBytesPerSec: rx / secs, TxBytesPerSec: tx / secs, Window: elapsed}
	}
	return out
}

// Sampler holds one interface's previous `wg show` sample so it can compute
// current per-peer throughput on demand. Sampling is a read-modify-write
// over the kernel's cumulative counters, so calls are serialized; each
// Sample makes at least minInterval elapse between the two readings it
// differences, and the previous reading is kept between calls so a repeat
// view (after the interval) doesn't have to wait again.
//
// Only ever points at the hub's own local interface, see this package's
// doc comment for why spokes have no equivalent.
type Sampler struct {
	iface       string
	run         Runner
	minInterval time.Duration
	maxWindow   time.Duration
	now         func() time.Time // seam for tests

	mu       sync.Mutex
	prev     InterfaceStats
	prevAt   time.Time
	havePrev bool
}

// NewSampler returns a Sampler for iface. A non-positive minInterval uses
// DefaultRateInterval; a non-positive maxWindow uses DefaultMaxRateWindow.
func NewSampler(iface string, run Runner, minInterval time.Duration) *Sampler {
	if minInterval <= 0 {
		minInterval = DefaultRateInterval
	}
	return &Sampler{iface: iface, run: run, minInterval: minInterval, maxWindow: DefaultMaxRateWindow, now: time.Now}
}

// Sample reads the interface and returns its current InterfaceStats plus
// each peer's throughput. When no usable previous reading exists (the first
// call, or the last one is older than maxWindow), it takes an initial
// reading, waits out minInterval, then reads again, so it always returns a
// rate rather than nothing, at the cost of one short delay on the very first
// view or a view after a long idle gap.
func (s *Sampler) Sample(ctx context.Context) (InterfaceStats, map[string]Rate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	maxWindow := s.maxWindow
	if maxWindow <= 0 {
		maxWindow = DefaultMaxRateWindow
	}
	if s.havePrev && s.now().Sub(s.prevAt) > maxWindow {
		s.havePrev = false // too stale to call a rate derived from it "current"
	}

	if !s.havePrev {
		base, err := Collect(ctx, s.iface, s.run)
		if err != nil {
			return InterfaceStats{}, nil, err
		}
		s.prev = base
		s.prevAt = s.now()
		s.havePrev = true
	}

	if wait := s.minInterval - s.now().Sub(s.prevAt); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return InterfaceStats{}, nil, ctx.Err()
		}
	}

	cur, err := Collect(ctx, s.iface, s.run)
	if err != nil {
		return InterfaceStats{}, nil, err
	}
	at := s.now()
	rates := Rates(s.prev, cur, at.Sub(s.prevAt))
	s.prev = cur
	s.prevAt = at
	return cur, rates, nil
}
