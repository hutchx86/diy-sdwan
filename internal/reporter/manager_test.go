package reporter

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

func TestValidateConfigAllowsHTTP(t *testing.T) {
	if err := validateConfig(Config{
		Endpoint: "http://orchestrator.example/api/v1/report",
		Key:      "diyo_x",
		Interval: time.Second,
	}); err != nil {
		t.Fatalf("http endpoint should be accepted: %v", err)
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
