package wgstats

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// Real `wg show wg0 dump` output shape: interface line, then one line per
// peer. Tab-separated, as documented in `man wg`.
const sampleDump = "hubPrivKeyBase64==\thubPubKeyBase64==\t51820\toff\n" +
	"spokeAPubKey==\t(none)\t203.0.113.9:51820\t10.100.0.2/32,10.0.1.0/24\t1700000000\t1048576\t2097152\t25\n" +
	"spokeBPubKey==\t(none)\t(none)\t10.100.0.3/32,10.0.2.0/24\t0\t0\t0\toff\n"

func TestParse_InterfaceLine(t *testing.T) {
	got, err := Parse("wg0", sampleDump)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got.Interface != "wg0" || got.PublicKey != "hubPubKeyBase64==" || got.ListenPort != 51820 {
		t.Errorf("got %+v", got)
	}
}

func TestParse_NeverDropsThePrivateKeyIntoAnyField(t *testing.T) {
	got, _ := Parse("wg0", sampleDump)
	// The interface line's first field (private key) must not leak into
	// PublicKey or anywhere else in the struct.
	if got.PublicKey == "hubPrivKeyBase64==" {
		t.Fatal("private key leaked into PublicKey field")
	}
}

func TestParse_PeerWithActiveHandshake(t *testing.T) {
	got, err := Parse("wg0", sampleDump)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	peer, ok := got.PeerByPublicKey("spokeAPubKey==")
	if !ok {
		t.Fatal("expected to find spokeA's peer")
	}
	if peer.Endpoint != "203.0.113.9:51820" {
		t.Errorf("Endpoint = %q", peer.Endpoint)
	}
	wantAllowed := []string{"10.100.0.2/32", "10.0.1.0/24"}
	if len(peer.AllowedIPs) != 2 || peer.AllowedIPs[0] != wantAllowed[0] || peer.AllowedIPs[1] != wantAllowed[1] {
		t.Errorf("AllowedIPs = %v, want %v", peer.AllowedIPs, wantAllowed)
	}
	if !peer.LatestHandshake.Equal(time.Unix(1700000000, 0)) {
		t.Errorf("LatestHandshake = %v", peer.LatestHandshake)
	}
	if peer.RxBytes != 1048576 || peer.TxBytes != 2097152 {
		t.Errorf("RxBytes/TxBytes = %d/%d", peer.RxBytes, peer.TxBytes)
	}
	if peer.PersistentKeepalive != 25 {
		t.Errorf("PersistentKeepalive = %d, want 25", peer.PersistentKeepalive)
	}
}

func TestParse_PeerNeverConnected(t *testing.T) {
	got, err := Parse("wg0", sampleDump)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	peer, ok := got.PeerByPublicKey("spokeBPubKey==")
	if !ok {
		t.Fatal("expected to find spokeB's peer")
	}
	if peer.Endpoint != "" {
		t.Errorf("Endpoint = %q, want empty for (none)", peer.Endpoint)
	}
	if !peer.LatestHandshake.IsZero() {
		t.Errorf("LatestHandshake = %v, want zero value for a never-connected peer", peer.LatestHandshake)
	}
	if peer.PersistentKeepalive != 0 {
		t.Errorf("PersistentKeepalive = %d, want 0 for off", peer.PersistentKeepalive)
	}
}

func TestParse_UnknownPeerNotFound(t *testing.T) {
	got, _ := Parse("wg0", sampleDump)
	if _, ok := got.PeerByPublicKey("nope=="); ok {
		t.Fatal("expected no match for an unknown public key")
	}
}

func TestParse_EmptyDumpIsJustAnInterfaceWithNoPeers(t *testing.T) {
	got, err := Parse("wg0", "hubPriv==\thubPub==\t51820\toff\n")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(got.Peers) != 0 {
		t.Errorf("expected no peers, got %d", len(got.Peers))
	}
}

func TestParse_MalformedLineIsAnError(t *testing.T) {
	if _, err := Parse("wg0", "too\tfew\tfields\n"); err == nil {
		t.Fatal("expected an error for a line with too few fields to be an interface line")
	}
}

func TestCollect_PropagatesRunnerError(t *testing.T) {
	wantErr := errors.New("wg: command not found")
	_, err := Collect(context.Background(), "wg0", func(context.Context, string) (string, error) {
		return "", wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Errorf("got %v, want %v", err, wantErr)
	}
}

func TestCollect_ParsesRunnerOutput(t *testing.T) {
	got, err := Collect(context.Background(), "wg0", func(context.Context, string) (string, error) {
		return sampleDump, nil
	})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(got.Peers) != 2 {
		t.Errorf("got %d peers, want 2", len(got.Peers))
	}
}

func statsWith(rx, tx int64) InterfaceStats {
	return InterfaceStats{Peers: []PeerStats{{PublicKey: "spoke", RxBytes: rx, TxBytes: tx}}}
}

func TestRates_ComputesPerPeerThroughputOverWindow(t *testing.T) {
	prev := statsWith(1000, 2000)
	cur := statsWith(1000+4096, 2000+8192)

	got := Rates(prev, cur, 2*time.Second)
	r, ok := got["spoke"]
	if !ok {
		t.Fatalf("no rate for spoke; got %v", got)
	}
	if r.RxBytesPerSec != 2048 || r.TxBytesPerSec != 4096 {
		t.Errorf("rate = %+v, want Rx=2048 Tx=4096", r)
	}
	if r.Window != 2*time.Second {
		t.Errorf("Window = %v, want 2s", r.Window)
	}
}

func TestRates_ClampsCounterResetToZero(t *testing.T) {
	// A peer removed and re-added between samples restarts its counters at
	// a lower value; that must read as 0 B/s, never negative.
	got := Rates(statsWith(5000, 5000), statsWith(100, 200), time.Second)
	if r := got["spoke"]; r.RxBytesPerSec != 0 || r.TxBytesPerSec != 0 {
		t.Errorf("rate = %+v, want both 0 after a counter reset", r)
	}
}

func TestRates_SkipsPeersAbsentFromPreviousSample(t *testing.T) {
	got := Rates(InterfaceStats{}, statsWith(100, 100), time.Second)
	if _, ok := got["spoke"]; ok {
		t.Error("a peer with no previous reading has nothing to difference against and must be skipped")
	}
}

func TestRates_NoRatesForNonPositiveElapsed(t *testing.T) {
	got := Rates(statsWith(0, 0), statsWith(100, 100), 0)
	if len(got) != 0 {
		t.Errorf("expected no rates for a zero interval, got %v", got)
	}
}

// stepClock is a manually-advanced clock so Sampler tests can pin the exact
// measurement interval without sleeping.
type stepClock struct{ t time.Time }

func (c *stepClock) now() time.Time          { return c.t }
func (c *stepClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func TestSampler_ReturnsRatesKeyedByPublicKey(t *testing.T) {
	clk := &stepClock{t: time.Unix(1700000000, 0)}
	var calls int
	run := func(context.Context, string) (string, error) {
		calls++
		rx := 1000
		if calls == 2 {
			clk.advance(time.Second)
			rx = 1000 + 2048
		}
		return fmt.Sprintf("priv\tpub\t51820\toff\nspoke\t(none)\t(none)\t10.100.0.2/32\t1700000000\t%d\t0\toff\n", rx), nil
	}
	s := &Sampler{iface: "wg0", run: run, now: clk.now} // minInterval 0: no forced wait

	stats, rates, err := s.Sample(context.Background())
	if err != nil {
		t.Fatalf("Sample: %v", err)
	}
	if len(stats.Peers) != 1 {
		t.Fatalf("got %d peers, want 1", len(stats.Peers))
	}
	r, ok := rates["spoke"]
	if !ok {
		t.Fatalf("no rate for spoke; got %v", rates)
	}
	if r.RxBytesPerSec != 2048 {
		t.Errorf("RxBytesPerSec = %v, want 2048", r.RxBytesPerSec)
	}
	if r.Window != time.Second {
		t.Errorf("Window = %v, want 1s", r.Window)
	}
}

func TestSampler_StaleReadingForcesFreshMeasurement(t *testing.T) {
	clk := &stepClock{t: time.Unix(1700000000, 0)}
	var calls int
	run := func(context.Context, string) (string, error) {
		calls++
		return "priv\tpub\t51820\toff\nspoke\t(none)\t(none)\t10.100.0.2/32\t1700000000\t0\t0\toff\n", nil
	}
	s := &Sampler{iface: "wg0", run: run, now: clk.now}

	// First view: a baseline reading plus the one it's differenced against.
	if _, _, err := s.Sample(context.Background()); err != nil {
		t.Fatalf("Sample: %v", err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2 (baseline + current)", calls)
	}

	// A second view a moment later reuses the previous reading: one call.
	clk.advance(time.Second)
	if _, _, err := s.Sample(context.Background()); err != nil {
		t.Fatalf("Sample: %v", err)
	}
	if calls != 3 {
		t.Fatalf("calls = %d, want 3 (no fresh baseline when the reading isn't stale)", calls)
	}

	// After a long idle gap the reading is too stale to call a rate derived
	// from it "current", so a fresh baseline + current pair is taken again.
	clk.advance(DefaultMaxRateWindow + time.Second)
	if _, _, err := s.Sample(context.Background()); err != nil {
		t.Fatalf("Sample: %v", err)
	}
	if calls != 5 {
		t.Fatalf("calls = %d, want 5 (fresh baseline after staleness)", calls)
	}
}

func TestSampler_PropagatesRunnerError(t *testing.T) {
	wantErr := errors.New("wg: command not found")
	s := &Sampler{iface: "wg0", run: func(context.Context, string) (string, error) {
		return "", wantErr
	}, now: time.Now}
	if _, _, err := s.Sample(context.Background()); !errors.Is(err, wantErr) {
		t.Errorf("got %v, want %v", err, wantErr)
	}
}

func TestNewSampler_DefaultsInterval(t *testing.T) {
	run := func(context.Context, string) (string, error) { return "", nil }
	for _, in := range []time.Duration{0, -time.Second} {
		if got := NewSampler("wg0", run, in).minInterval; got != DefaultRateInterval {
			t.Errorf("NewSampler(_, _, %v).minInterval = %v, want %v", in, got, DefaultRateInterval)
		}
	}
	if got := NewSampler("wg0", run, 3*time.Second).minInterval; got != 3*time.Second {
		t.Errorf("NewSampler ignored an explicit interval: got %v", got)
	}
}
