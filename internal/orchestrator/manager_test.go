package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestManager_EnvReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reporter.json")
	cfg := Config{
		Endpoint: "https://orchestrator.example/api/v1/report",
		Key:      "diyo_env_secret",
		Interval: 30 * time.Second,
		Timeout:  10 * time.Second,
	}
	m := NewManager(path, cfg, true, func(string, ...any) {})
	st := m.Status()
	if !st.Enabled || !st.ReadOnly || st.Source != SourceEnvironment || !st.KeySet {
		t.Errorf("status = %+v, want an enabled environment config", st)
	}
	if err := m.Update(Config{Endpoint: "https://other.example/report", Key: "diyo_ui_secret", Interval: time.Second}); !errors.Is(err, ErrManagedByEnv) {
		t.Errorf("Update error = %v, want ErrManagedByEnv", err)
	}
	if err := m.Disable(); !errors.Is(err, ErrManagedByEnv) {
		t.Errorf("Disable error = %v, want ErrManagedByEnv", err)
	}
}

func TestManager_UpdatePersistAndDisable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reporter.json")
	var logs strings.Builder
	m := NewManager(path, Config{}, false, func(format string, _ ...any) {
		logs.WriteString(format + "\n")
	})
	if st := m.Status(); st.Enabled || st.Source != SourceDisabled {
		t.Fatalf("initial status = %+v, want disabled", st)
	}

	cfg := Config{
		Endpoint: "https://orchestrator.example/api/v1/report",
		Key:      "diyo_ui_secret",
		Interval: 45 * time.Second,
		Timeout:  10 * time.Second,
	}
	if err := m.Update(cfg); err != nil {
		t.Fatalf("Update: %v", err)
	}
	st := m.Status()
	if !st.Enabled || st.Source != SourceUI || !st.KeySet || st.Interval != 45*time.Second {
		t.Errorf("status = %+v", st)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("mode = %o, want 0600", got)
	}
	var onDisk fileConfig
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := json.Unmarshal(data, &onDisk); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if onDisk.Key != cfg.Key || onDisk.Endpoint != cfg.Endpoint {
		t.Errorf("on-disk config = %+v", onDisk)
	}

	// A blank key keeps the stored key, so the UI never has to echo it.
	if err := m.Update(Config{Endpoint: cfg.Endpoint, Interval: 60 * time.Second, Timeout: 10 * time.Second}); err != nil {
		t.Fatalf("Update without key: %v", err)
	}
	data, _ = os.ReadFile(path)
	onDisk = fileConfig{}
	_ = json.Unmarshal(data, &onDisk)
	if onDisk.Key != cfg.Key {
		t.Errorf("blank-key update lost the stored key")
	}
	if st := m.Status(); st.Interval != 60*time.Second || !st.KeySet {
		t.Errorf("status after blank-key update = %+v", st)
	}

	if err := m.Disable(); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if st := m.Status(); st.Enabled || st.KeySet || st.Source != SourceDisabled {
		t.Errorf("status after disable = %+v", st)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("reporter.json still exists after Disable: %v", err)
	}
}

func TestManager_LoadsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reporter.json")
	cfg := Config{
		Endpoint: "https://orchestrator.example/api/v1/report",
		Key:      "diyo_file_secret",
		Interval: 20 * time.Second,
		Timeout:  10 * time.Second,
	}
	if err := writeFile(path, cfg); err != nil {
		t.Fatalf("writeFile: %v", err)
	}
	m := NewManager(path, Config{}, false, func(string, ...any) {})
	st := m.Status()
	if !st.Enabled || st.ReadOnly || st.Source != SourceUI || !st.KeySet || st.Interval != 20*time.Second {
		t.Errorf("status = %+v", st)
	}
	if st.Endpoint != cfg.Endpoint {
		t.Errorf("endpoint = %q", st.Endpoint)
	}
}

func TestManager_CorruptFileRecovers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reporter.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := NewManager(path, Config{}, false, func(string, ...any) {})
	st := m.Status()
	if st.Enabled || st.Error == "" {
		t.Errorf("status = %+v, want disabled with an error", st)
	}
	if err := m.Update(Config{
		Endpoint: "https://orchestrator.example/api/v1/report",
		Key:      "diyo_fixed_secret",
		Interval: 30 * time.Second,
		Timeout:  10 * time.Second,
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if st := m.Status(); !st.Enabled || st.Error != "" {
		t.Errorf("status after fix = %+v", st)
	}
}

func TestValidateConfigHTTPNeedsOptIn(t *testing.T) {
	cfg := Config{Endpoint: "http://orchestrator.example/api/v1/report", Key: "diyo_x", Interval: time.Second}
	if err := validateConfig(cfg); err == nil {
		t.Fatal("http endpoint accepted without an http policy")
	}
	cfg.HTTPPolicy = HTTPPrivate
	if err := validateConfig(cfg); err == nil {
		t.Fatal("http to a public hostname accepted under the private policy")
	}
	cfg.HTTPPolicy = HTTPAny
	if err := validateConfig(cfg); err != nil {
		t.Fatalf("http endpoint rejected under the any policy: %v", err)
	}
}

func TestManager_PersistsHTTPPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reporter.json")
	m := NewManager(path, Config{}, false, func(string, ...any) {})
	if err := m.Update(Config{Endpoint: "http://10.100.0.2:8080/api/v1/report", Key: "diyo_x", Interval: time.Second, HTTPPolicy: HTTPPrivate}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	reloaded := NewManager(path, Config{}, false, func(string, ...any) {})
	if st := reloaded.Status(); !st.Enabled || st.HTTPPolicy != HTTPPrivate {
		t.Fatalf("reloaded status = %+v, want enabled with the private policy", st)
	}
}

func TestManager_RejectsInvalidConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reporter.json")
	m := NewManager(path, Config{}, false, func(string, ...any) {})
	if err := m.Update(Config{Endpoint: "ftp://orchestrator.example/report", Key: "diyo_x", Interval: time.Second}); err == nil {
		t.Fatal("expected an error for a non-http endpoint")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("invalid update wrote reporter.json: %v", err)
	}
	if err := m.Update(Config{Endpoint: "https://orchestrator.example/api/v1/report", Interval: time.Second}); err == nil || !strings.Contains(err.Error(), "key is required") {
		t.Errorf("blank-key error = %v, want key required", err)
	}
}

func TestManager_StartRestartsReporter(t *testing.T) {
	var requests atomic.Int32
	requested := make(chan struct{}, 2)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		select {
		case requested <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	path := filepath.Join(t.TempDir(), "reporter.json")
	m := NewManager(path, Config{}, false, func(string, ...any) {})
	cfg := Config{
		Endpoint: srv.URL + "/api/v1/report",
		Key:      "diyo_test_secret",
		Interval: 10 * time.Millisecond,
		CAFile:   writeTestCA(t, srv),
		Timeout:  2 * time.Second,
		sleep:    func(context.Context, time.Duration) bool { return false },
	}
	if err := m.Update(cfg); err != nil {
		t.Fatalf("Update: %v", err)
	}
	m.Start(context.Background(), func() Report {
		return Report{Schema: Schema, Kind: Kind, Instance: Instance{ID: "test", Health: "ok"}}
	})
	waitFor := func() {
		t.Helper()
		select {
		case <-requested:
		case <-time.After(2 * time.Second):
			t.Fatal("reporter did not post")
		}
	}
	waitFor()
	if err := m.Update(cfg); err != nil {
		t.Fatalf("second Update: %v", err)
	}
	waitFor()
	if got := requests.Load(); got < 2 {
		t.Errorf("requests = %d, want at least 2", got)
	}
	if err := m.Disable(); err != nil {
		t.Fatalf("Disable: %v", err)
	}
}

func TestManager_RejectsLoosePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reporter.json")
	if err := os.WriteFile(path, []byte(`{"endpoint":"https://orchestrator.example/api/v1/report","key":"secret"}`), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	m := NewManager(path, Config{}, false, func(string, ...any) {})
	st := m.Status()
	if st.Enabled || !strings.Contains(st.Error, "readable by group or others") {
		t.Fatalf("status = %+v, want the reporter disabled with a permissions error", st)
	}
}

func TestManager_RestartDoesNotOverlapLoops(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	path := filepath.Join(t.TempDir(), "reporter.json")
	m := NewManager(path, Config{}, false, func(string, ...any) {})
	cfg := Config{
		Endpoint: srv.URL + "/api/v1/report",
		Key:      "diyo_test_secret",
		Interval: 10 * time.Millisecond,
		CAFile:   writeTestCA(t, srv),
		Timeout:  2 * time.Second,
		sleep:    func(context.Context, time.Duration) bool { return false },
	}
	if err := m.Update(cfg); err != nil {
		t.Fatalf("Update: %v", err)
	}

	var active, maxActive, calls atomic.Int32
	firstEntered := make(chan struct{})
	release := make(chan struct{})
	secondRan := make(chan struct{})
	m.Start(context.Background(), func() Report {
		n := active.Add(1)
		defer active.Add(-1)
		for {
			old := maxActive.Load()
			if n <= old || maxActive.CompareAndSwap(old, n) {
				break
			}
		}
		switch calls.Add(1) {
		case 1:
			close(firstEntered)
			<-release
		case 2:
			close(secondRan)
		}
		return Report{Schema: Schema, Kind: Kind, Instance: Instance{ID: "test", Health: "ok"}}
	})

	<-firstEntered
	// Restart while the first loop is still inside its snapshot.
	if err := m.Update(cfg); err != nil {
		t.Fatalf("second Update: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	select {
	case <-secondRan:
	case <-time.After(2 * time.Second):
		t.Fatal("the restarted reporter never ran")
	}
	if got := maxActive.Load(); got != 1 {
		t.Fatalf("%d snapshots ran at once, want 1", got)
	}
	if err := m.Disable(); err != nil {
		t.Fatalf("Disable: %v", err)
	}
}

// Two restarts while the first loop is still busy: the middle loop is
// cancelled before it ever runs, and the third must still wait for the first.
func TestManager_DoubleRestartDoesNotOverlapLoops(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	path := filepath.Join(t.TempDir(), "reporter.json")
	m := NewManager(path, Config{}, false, func(string, ...any) {})
	cfg := Config{
		Endpoint: srv.URL + "/api/v1/report",
		Key:      "diyo_test_secret",
		Interval: 10 * time.Millisecond,
		CAFile:   writeTestCA(t, srv),
		Timeout:  2 * time.Second,
		sleep:    func(context.Context, time.Duration) bool { return false },
	}
	if err := m.Update(cfg); err != nil {
		t.Fatalf("Update: %v", err)
	}

	var active, maxActive, calls atomic.Int32
	firstEntered := make(chan struct{})
	release := make(chan struct{})
	laterRan := make(chan struct{})
	m.Start(context.Background(), func() Report {
		n := active.Add(1)
		defer active.Add(-1)
		for {
			old := maxActive.Load()
			if n <= old || maxActive.CompareAndSwap(old, n) {
				break
			}
		}
		switch calls.Add(1) {
		case 1:
			close(firstEntered)
			<-release
		case 2:
			close(laterRan)
		}
		return Report{Schema: Schema, Kind: Kind, Instance: Instance{ID: "test", Health: "ok"}}
	})

	<-firstEntered
	for i := 0; i < 2; i++ {
		if err := m.Update(cfg); err != nil {
			t.Fatalf("restart %d: %v", i+1, err)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if got := maxActive.Load(); got != 1 {
		t.Fatalf("%d snapshots ran at once before the first loop finished, want 1", got)
	}
	close(release)
	select {
	case <-laterRan:
	case <-time.After(2 * time.Second):
		t.Fatal("the restarted reporter never ran")
	}
	if got := maxActive.Load(); got != 1 {
		t.Fatalf("%d snapshots ran at once, want 1", got)
	}
	if err := m.Disable(); err != nil {
		t.Fatalf("Disable: %v", err)
	}
}

func TestManager_ReportNowWakesTheLoop(t *testing.T) {
	requested := make(chan struct{}, 4)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case requested <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	path := filepath.Join(t.TempDir(), "reporter.json")
	m := NewManager(path, Config{}, false, func(string, ...any) {})
	if err := m.Update(Config{
		Endpoint: srv.URL + "/api/v1/report",
		Key:      "diyo_test_secret",
		// Only a ReportNow wake can produce the second post in time.
		Interval: time.Hour,
		CAFile:   writeTestCA(t, srv),
		Timeout:  2 * time.Second,
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	m.Start(context.Background(), func() Report {
		return Report{Schema: Schema, Kind: Kind, Instance: Instance{ID: "test", Health: "ok"}}
	})
	waitFor := func(label string) {
		t.Helper()
		select {
		case <-requested:
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: the report never arrived", label)
		}
	}
	waitFor("first post")

	m.ReportNow()
	waitFor("post after ReportNow")

	// A second request while the loop is mid-report must not block the caller.
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.ReportNow()
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ReportNow blocked")
	}
	// Disable does not wait for the loop, so take this post now; arriving
	// late it would be counted against the restarted loop.
	waitFor("post after the second ReportNow")

	if err := m.Disable(); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	// A request while no loop runs is dropped, not queued for the next one.
	m.ReportNow()
	if err := m.Update(Config{
		Endpoint: srv.URL + "/api/v1/report",
		Key:      "diyo_test_secret",
		Interval: time.Hour,
		CAFile:   writeTestCA(t, srv),
		Timeout:  2 * time.Second,
	}); err != nil {
		t.Fatalf("re-enable Update: %v", err)
	}
	// The stale wake is drained on restart: the next post is the immediate
	// one every Run makes, not an extra retry.
	select {
	case <-requested:
	case <-time.After(2 * time.Second):
		t.Fatal("the restarted loop never posted")
	}
	select {
	case <-requested:
		t.Fatal("a stale wake fired a second post after the restart")
	case <-time.After(300 * time.Millisecond):
	}
}
