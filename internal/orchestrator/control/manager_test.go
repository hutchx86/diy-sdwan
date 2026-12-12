package control

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/orchestrator"
)

type nopExecutor struct{}

func (nopExecutor) ExecuteControl(context.Context, string, map[string]any) (any, error) {
	return nil, nil
}

// fakeRunner blocks until cancelled and records how many run at once.
type fakeRunner struct {
	endpoint string
	started  chan string
	active   *atomic.Int32
	max      *atomic.Int32
	linger   time.Duration
}

func (f fakeRunner) Run(ctx context.Context) {
	n := f.active.Add(1)
	defer f.active.Add(-1)
	for {
		old := f.max.Load()
		if n <= old || f.max.CompareAndSwap(old, n) {
			break
		}
	}
	f.started <- f.endpoint
	<-ctx.Done()
	// A slow shutdown, like an in-flight command finishing.
	time.Sleep(f.linger)
}

func newTestManager(t *testing.T) (*Manager, string, chan string, *atomic.Int32) {
	t.Helper()
	t.Setenv("DIYSDWAN_ORCHESTRATOR_CONTROL_KEY", "")
	keyPath := filepath.Join(t.TempDir(), "control.json")
	started := make(chan string, 8)
	var active, max atomic.Int32
	m := NewManager(keyPath, nopExecutor{}, func(string, ...any) {})
	m.newClient = func(cfg Config, _ Executor, _ func(string, ...any)) (runner, error) {
		return fakeRunner{endpoint: cfg.Endpoint, started: started, active: &active, max: &max, linger: 50 * time.Millisecond}, nil
	}
	return m, keyPath, started, &max
}

func waitStarted(t *testing.T, started chan string) string {
	t.Helper()
	select {
	case ep := <-started:
		return ep
	case <-time.After(2 * time.Second):
		t.Fatal("control loop did not start")
		return ""
	}
}

func TestManagerConfigErrorIsNotFatal(t *testing.T) {
	m, keyPath, _, _ := newTestManager(t)
	if err := SaveKeyFile(keyPath, "diyo_id_secret"); err != nil {
		t.Fatal(err)
	}
	// A key with no report endpoint (for example a reporter.json that failed
	// validation) must leave the loop off with an error, not panic or exit.
	err := m.Start(context.Background(), orchestrator.Status{})
	if err == nil {
		t.Fatal("Start accepted a key without an endpoint")
	}
	st := m.Status()
	if st.Running || st.Error == "" {
		t.Fatalf("status = %+v, want off with an error", st)
	}
}

func TestManagerLooseKeyFileIsNotFatal(t *testing.T) {
	m, keyPath, _, _ := newTestManager(t)
	if err := SaveKeyFile(keyPath, "diyo_id_secret"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	st := orchestrator.Status{Endpoint: "https://orch.example/api/v1/report"}
	if err := m.Start(context.Background(), st); err == nil {
		t.Fatal("Start accepted a group-readable key file")
	}
	if got := m.Status(); got.Running || got.Error == "" {
		t.Fatalf("status = %+v, want off with an error", got)
	}
}

func TestManagerFollowsReporterAndKeyChanges(t *testing.T) {
	m, keyPath, started, max := newTestManager(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := orchestrator.Status{Endpoint: "https://one.example/api/v1/report"}
	if err := m.Start(ctx, st); err != nil {
		t.Fatalf("Start without a key: %v", err)
	}
	if m.Status().Running {
		t.Fatal("loop runs without a key")
	}

	if err := SaveKeyFile(keyPath, "diyo_id_secret"); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconfigure(st); err != nil {
		t.Fatalf("Reconfigure: %v", err)
	}
	if got := waitStarted(t, started); got != "https://one.example" {
		t.Fatalf("polling %q", got)
	}

	// An unchanged configuration keeps the running loop.
	if err := m.Reconfigure(st); err != nil {
		t.Fatal(err)
	}
	select {
	case ep := <-started:
		t.Fatalf("unchanged config restarted the loop (%s)", ep)
	case <-time.After(30 * time.Millisecond):
	}

	// Two endpoint changes in a row: the loops must never overlap, even
	// though the middle one is cancelled before it starts.
	if err := m.Reconfigure(orchestrator.Status{Endpoint: "https://two.example/api/v1/report"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconfigure(orchestrator.Status{Endpoint: "https://three.example/api/v1/report"}); err != nil {
		t.Fatal(err)
	}
	if got := waitStarted(t, started); got != "https://three.example" {
		t.Fatalf("polling %q, want the latest endpoint", got)
	}
	if got := max.Load(); got != 1 {
		t.Fatalf("%d control loops ran at once, want 1", got)
	}

	// A plain-http endpoint without the policy turns the loop off.
	if err := m.Reconfigure(orchestrator.Status{Endpoint: "http://three.example/api/v1/report"}); err == nil {
		t.Fatal("http endpoint accepted without a policy")
	}
	if st := m.Status(); st.Running || st.Error == "" {
		t.Fatalf("status = %+v, want off with an error", st)
	}

	if err := ClearKeyFile(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconfigure(st); err != nil {
		t.Fatal(err)
	}
	if got := m.Status(); got.Running || got.Error != "" {
		t.Fatalf("status = %+v, want off without error", got)
	}
}

func TestCheckKeyAppliesHTTPPolicy(t *testing.T) {
	st := orchestrator.Status{Endpoint: "http://10.0.0.5/api/v1/report"}
	if err := CheckKey(st, "diyo_id_secret"); err == nil {
		t.Fatal("http endpoint accepted without a policy")
	}
	st.HTTPPolicy = orchestrator.HTTPPrivate
	if err := CheckKey(st, "diyo_id_secret"); err != nil {
		t.Fatalf("private policy: %v", err)
	}
}

func TestSameConfigDetectsCAContentChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := Config{Endpoint: "https://orch.example", Key: "diyo_x", CAFile: path, caDigest: caVersion(path)}
	b := a
	if !sameConfig(a, b) {
		t.Fatal("identical config should match")
	}
	if err := os.WriteFile(path, []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.caDigest = caVersion(path)
	if sameConfig(a, b) {
		t.Fatal("a CA replaced at the same path must force a client rebuild")
	}
}

func TestRetryableAction(t *testing.T) {
	for _, action := range []string{"site.sync", "site.update", "routes.set_enabled", "endpoint.set", "hub.apply"} {
		if !retryableAction(action) {
			t.Errorf("%s should be retryable", action)
		}
	}
	for _, action := range []string{"site.create", "site.delete"} {
		if retryableAction(action) {
			t.Errorf("%s must not be retried automatically", action)
		}
	}
}
