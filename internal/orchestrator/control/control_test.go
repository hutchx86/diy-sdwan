package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/orchestrator"
)

type fakeExecutor struct {
	calls int32
	err   error
}

func (f *fakeExecutor) ExecuteControl(ctx context.Context, action string, params map[string]any) (any, error) {
	atomic.AddInt32(&f.calls, 1)
	if f.err != nil {
		return nil, f.err
	}
	return map[string]any{"action": action, "site_id": params["site_id"]}, nil
}

func TestRunExecutesAndPostsResult(t *testing.T) {
	var polls int32
	results := make(chan map[string]any, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/commands":
			if atomic.AddInt32(&polls, 1) == 1 {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"command": map[string]any{
						"id": "cmd-1", "action": "site.sync",
						"params": map[string]any{"site_id": "site-a"},
					},
				})
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/commands/cmd-1/result":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			results <- body
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	exec := &fakeExecutor{}
	c, err := New(Config{
		Endpoint: srv.URL, Key: "diyo_test_key", Interval: 5 * time.Millisecond,
		Timeout: time.Second, httpClient: srv.Client(),
	}, exec, t.Logf)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	go func() {
		defer close(done)
		c.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	select {
	case body := <-results:
		if body["status"] != "succeeded" {
			t.Fatalf("status = %v, want succeeded", body["status"])
		}
		result, ok := body["result"].(map[string]any)
		if !ok {
			t.Fatalf("result = %#v, want an object", body["result"])
		}
		if result["site_id"] != "site-a" || result["action"] != "site.sync" {
			t.Fatalf("result = %#v", result)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the result")
	}
	if got := atomic.LoadInt32(&exec.calls); got != 1 {
		t.Fatalf("executor calls = %d, want 1", got)
	}
}

func TestRedeliveredCommandIsNotExecutedTwice(t *testing.T) {
	var polls, posts int32
	results := make(chan map[string]any, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/commands":
			if atomic.AddInt32(&polls, 1) <= 2 {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"command": map[string]any{
						"id": "cmd-1", "action": "site.sync",
						"params": map[string]any{"site_id": "site-a"},
					},
				})
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/commands/cmd-1/result":
			atomic.AddInt32(&posts, 1)
			results <- map[string]any{}
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	exec := &fakeExecutor{}
	c, err := New(Config{
		Endpoint: srv.URL, Key: "diyo_test_key", Interval: 5 * time.Millisecond,
		Timeout: time.Second, httpClient: srv.Client(),
	}, exec, t.Logf)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	go func() {
		defer close(done)
		c.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	for i := 0; i < 2; i++ {
		select {
		case <-results:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for the result")
		}
	}
	if got := atomic.LoadInt32(&exec.calls); got != 1 {
		t.Fatalf("executor calls = %d, want 1", got)
	}
	if got := atomic.LoadInt32(&posts); got != 2 {
		t.Fatalf("result posts = %d, want 2", got)
	}
}

func TestHistorySurvivesRestart(t *testing.T) {
	path := t.TempDir() + "/control-history.json"
	cfg := Config{Endpoint: "https://orch.example", Key: "diyo_test_key", HistoryPath: path}
	c, err := New(cfg, &fakeExecutor{}, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.saveStatus("cmd-1", "succeeded"); err != nil {
		t.Fatal(err)
	}
	again, err := New(cfg, &fakeExecutor{}, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	if again.history["cmd-1"] != "succeeded" {
		t.Fatalf("history = %#v", again.history)
	}
}

// History is what stops a redelivered command from running twice, so when it
// is full the oldest entry has to go, also after a restart.
func TestHistoryDropsOldestFirst(t *testing.T) {
	path := t.TempDir() + "/control-history.json"
	cfg := Config{Endpoint: "https://orch.example", Key: "diyo_test_key", HistoryPath: path}
	open := func() *Client {
		t.Helper()
		c, err := New(cfg, &fakeExecutor{}, t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	save := func(c *Client, n int) {
		t.Helper()
		if err := c.saveStatus(fmt.Sprintf("cmd-%d", n), "succeeded"); err != nil {
			t.Fatal(err)
		}
	}
	check := func(c *Client, first, last int) {
		t.Helper()
		if len(c.history) != last-first+1 {
			t.Fatalf("history holds %d entries, want %d", len(c.history), last-first+1)
		}
		for n := first; n <= last; n++ {
			if _, ok := c.history[fmt.Sprintf("cmd-%d", n)]; !ok {
				t.Fatalf("cmd-%d was dropped; want cmd-%d to cmd-%d kept", n, first, last)
			}
		}
	}

	c := open()
	for n := 1; n <= 205; n++ {
		save(c, n)
	}
	check(c, 6, 205)

	again := open()
	save(again, 206)
	check(again, 7, 206)
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC)
	if got := parseRetryAfter("7", now); got != 7*time.Second {
		t.Fatalf("seconds = %s", got)
	}
	if got := parseRetryAfter("86400", now); got != 15*time.Minute {
		t.Fatalf("capped seconds = %s", got)
	}
	if got := parseRetryAfter(now.Add(time.Minute).Format(http.TimeFormat), now); got != time.Minute {
		t.Fatalf("date = %s", got)
	}
}

func TestControlBase(t *testing.T) {
	cases := []struct {
		in      string
		policy  orchestrator.HTTPPolicy
		want    string
		wantErr bool
	}{
		{"https://orch.example/api/v1/report", orchestrator.HTTPNever, "https://orch.example", false},
		{"https://orch.example/prefix/api/v1/report", orchestrator.HTTPNever, "https://orch.example/prefix", false},
		{"http://orch.example/api/v1/report", orchestrator.HTTPNever, "", true},
		{"http://orch.example/api/v1/report", orchestrator.HTTPPrivate, "", true},
		{"http://10.100.0.2:8080/api/v1/report", orchestrator.HTTPPrivate, "http://10.100.0.2:8080", false},
		{"http://orch.example/api/v1/report", orchestrator.HTTPAny, "http://orch.example", false},
		{"https://orch.example/api/v1/report?x=1", orchestrator.HTTPNever, "https://orch.example", false},
		{"https://orch.example/other", orchestrator.HTTPNever, "", true},
		{"", orchestrator.HTTPNever, "", true},
	}
	for _, tc := range cases {
		got, err := controlBase(tc.in, tc.policy)
		if tc.wantErr {
			if err == nil {
				t.Errorf("controlBase(%q) = %q, want an error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("controlBase(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("controlBase(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestPollParsesIntegrationBoundary(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(`{"error":{"code":"integration_not_loaded","message":"not loaded"}}`))
	}))
	defer srv.Close()

	c, err := New(Config{
		Endpoint: srv.URL, Key: "diyo_test", Interval: time.Millisecond,
		Timeout: time.Second, httpClient: srv.Client(),
	}, &fakeExecutor{}, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.next(context.Background())
	var pe *pollError
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v, want a pollError", err)
	}
	if pe.code != "integration_not_loaded" || pe.retryAfter != 2*time.Second {
		t.Fatalf("pollError = %+v", pe)
	}
}

func TestUnknownIntegrationPollBacksOffOneMinute(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"error":{"code":"unknown_integration","message":"not installed"}}`))
	}))
	defer srv.Close()

	c, err := New(Config{
		Endpoint: srv.URL, Key: "diyo_test", Interval: 5 * time.Millisecond,
		Timeout: time.Second, httpClient: srv.Client(),
	}, &fakeExecutor{}, t.Logf)
	if err != nil {
		t.Fatal(err)
	}

	waited := make(chan time.Duration, 1)
	c.sleep = func(_ context.Context, d time.Duration) bool {
		select {
		case waited <- d:
		default:
		}
		return false
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx)
	}()
	select {
	case d := <-waited:
		if d != unknownIntegrationBackoff {
			t.Fatalf("wait = %s, want %s", d, unknownIntegrationBackoff)
		}
		if unknownIntegrationBackoff != 60*time.Second {
			t.Fatalf("unknownIntegrationBackoff = %s, want 60s", unknownIntegrationBackoff)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the loop never waited")
	}
	cancel()
	<-done
}
