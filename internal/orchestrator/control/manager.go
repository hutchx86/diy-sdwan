package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/hutchx86/diy-sdwan/internal/orchestrator"
)

// LoopStatus is the control loop's state for the settings page.
type LoopStatus struct {
	// Running is true while a loop polls the orchestrator.
	Running bool
	// Endpoint is the orchestrator base URL the running loop polls.
	Endpoint string
	// Error is why the loop is off despite a configured key, or "".
	Error string
	// LastError is the latest runtime poll/execute failure, cleared on a
	// successful poll.
	LastError string
}

// Manager owns the control loop. It derives the loop's configuration from
// the reporter's status and the stored key, and re-derives it whenever
// Reconfigure is called, so a change on the settings page applies without a
// restart. A configuration error turns the loop off and is reported; it
// never stops the daemon, so route sync and the web UI keep running and the
// operator can fix the problem there.
type Manager struct {
	keyPath string
	exec    Executor
	logf    func(format string, args ...any)

	mu      sync.Mutex
	parent  context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	running Config
	active  bool
	err     string
	lastErr string

	// newClient builds the loop; tests substitute one.
	newClient func(Config, Executor, func(string, ...any)) (runner, error)
}

type runner interface {
	Run(ctx context.Context)
}

// NewManager returns a manager for the key stored at keyPath (control.json).
// DIYSDWAN_ORCHESTRATOR_CONTROL_KEY overrides the file, as in ConfigFromEnvOrFile.
func NewManager(keyPath string, exec Executor, logf func(format string, args ...any)) *Manager {
	if logf == nil {
		logf = log.Printf
	}
	m := &Manager{
		keyPath: keyPath,
		exec:    exec,
		logf:    logf,
	}
	m.newClient = func(cfg Config, exec Executor, logf func(string, ...any)) (runner, error) {
		cfg.HistoryPath = filepath.Join(filepath.Dir(keyPath), "control-history.json")
		cfg.status = m.noteStatus
		return New(cfg, exec, logf)
	}
	return m
}

func (m *Manager) noteStatus(message string) {
	m.mu.Lock()
	m.lastErr = message
	m.mu.Unlock()
}

// Start attaches the daemon context and applies the configuration derived
// from st. The returned error is also kept for Status; it is informational.
func (m *Manager) Start(ctx context.Context, st orchestrator.Status) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.parent = ctx
	return m.reconfigureLocked(st)
}

// Reconfigure re-derives the loop from st and the stored key. An unchanged
// configuration leaves the running loop alone; a changed one replaces it;
// no key or an invalid configuration stops it. Before Start it only records
// the outcome.
func (m *Manager) Reconfigure(st orchestrator.Status) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reconfigureLocked(st)
}

// Status reports whether the loop runs and, if not, why.
func (m *Manager) Status() LoopStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := LoopStatus{Running: m.active, Error: m.err, LastError: m.lastErr}
	if m.active {
		out.Endpoint = m.running.Endpoint
	}
	return out
}

func (m *Manager) reconfigureLocked(st orchestrator.Status) error {
	cfg, set, err := ConfigFromEnvOrFile(st.Endpoint, st.CAFile, st.HTTPPolicy, m.keyPath)
	if err != nil {
		if m.active || m.err != err.Error() {
			m.logf("control: %v; control loop off until fixed", err)
		}
		m.stopLocked()
		m.err = err.Error()
		return err
	}
	m.err = ""
	if !set {
		if m.active {
			m.logf("control: no control key; control loop stopped")
		}
		m.stopLocked()
		return nil
	}
	if m.active && sameConfig(m.running, cfg) {
		return nil
	}
	if m.parent == nil {
		return nil
	}
	client, err := m.newClient(cfg, m.exec, m.logf)
	if err != nil {
		m.logf("control: %v; control loop off until fixed", err)
		m.stopLocked()
		m.err = err.Error()
		return err
	}
	m.stopLocked()

	ctx, cancel := context.WithCancel(m.parent)
	prev := m.done
	done := make(chan struct{})
	m.cancel = cancel
	m.done = done
	m.running = cfg
	m.active = true
	m.logf("control: loop polling %s every %s", cfg.Endpoint, cfg.Interval)
	go func() {
		defer close(done)
		// Always wait for the previous loop, even if this one is cancelled
		// meanwhile: closing done early would let a later loop start while
		// the previous one still runs.
		if prev != nil {
			<-prev
		}
		if ctx.Err() != nil {
			return
		}
		client.Run(ctx)
	}()
	return nil
}

// stopLocked cancels the running loop. It does not wait: the next loop
// waits for this one's done channel instead, so the settings page never
// blocks on an in-flight command.
func (m *Manager) stopLocked() {
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	m.active = false
	m.running = Config{}
}

func sameConfig(a, b Config) bool {
	return a.Endpoint == b.Endpoint && a.Key == b.Key &&
		a.CAFile == b.CAFile && a.caDigest == b.caDigest &&
		a.Interval == b.Interval && a.Timeout == b.Timeout
}

// caVersion hashes the CA bundle contents so replacing it at the same path
// rebuilds the control client. An unreadable path still compares by path.
func caVersion(path string) string {
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return path
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// CheckKey reports whether key would give a working control configuration
// against the reporter status st. The settings page calls it before saving,
// so a key that cannot be used is refused instead of stored.
func CheckKey(st orchestrator.Status, key string) error {
	_, _, err := configForKey(st.Endpoint, st.CAFile, st.HTTPPolicy, strings.TrimSpace(key))
	return err
}
