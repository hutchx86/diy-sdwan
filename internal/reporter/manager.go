package reporter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ErrManagedByEnv is returned when the web UI tries to change a reporter
// whose endpoint and key come from DIY_ORCHESTRATOR_*. The environment is
// authoritative for automated provisioning; the UI is read-only then.
var ErrManagedByEnv = errors.New("reporter is managed by the DIY_ORCHESTRATOR_* environment variables")

// Sources reported by Status.
const (
	SourceEnvironment = "environment"
	SourceUI          = "ui"
	SourceDisabled    = "disabled"
)

// Status is what the settings page needs. It deliberately has no key field:
// the UI only learns whether one is set.
type Status struct {
	Enabled  bool
	Source   string
	Endpoint string
	Interval time.Duration
	CAFile   string
	KeySet   bool
	ReadOnly bool
	Error    string
}

// fileConfig is the on-disk shape of reporter.json. It is written 0600 next
// to the inventory and is never part of the inventory or its export bundle.
type fileConfig struct {
	Endpoint        string `json:"endpoint"`
	Key             string `json:"key"`
	IntervalSeconds int    `json:"intervalSeconds,omitempty"`
	CAFile          string `json:"caFile,omitempty"`
}

// Manager owns the reporter's configuration and the goroutine that posts.
// The environment wins when it is set; otherwise the web UI can persist a
// configuration to reporter.json and restart the reporter without a daemon
// restart.
type Manager struct {
	path   string
	envCfg Config
	envSet bool
	logf   func(format string, args ...any)

	mu       sync.Mutex
	cfg      Config
	enabled  bool
	source   string
	loadErr  string
	parent   context.Context
	snapshot func() Report
	cancel   context.CancelFunc
}

// NewManager loads the environment configuration or reporter.json. A corrupt
// or invalid file disables the reporter and is reported to the UI; it does
// not keep the web UI from starting, so the operator can fix it there.
func NewManager(path string, envCfg Config, envSet bool, logf func(format string, args ...any)) *Manager {
	if logf == nil {
		logf = log.Printf
	}
	m := &Manager{
		path:   path,
		envCfg: envCfg,
		envSet: envSet,
		logf:   logf,
		source: SourceDisabled,
	}
	if envSet {
		m.cfg = envCfg
		m.enabled = true
		m.source = SourceEnvironment
		return m
	}

	cfg, err := loadFile(path)
	if err != nil {
		m.loadErr = err.Error()
		m.logf("reporter: %v; disabled until fixed in the web UI", err)
		return m
	}
	if cfg == nil {
		m.logf("reporter: disabled (configure it in the web UI or with DIY_ORCHESTRATOR_*)")
		return m
	}
	m.cfg = *cfg
	m.enabled = true
	m.source = SourceUI
	return m
}

// Start attaches the daemon context and the snapshot function, then starts
// the reporter if a configuration is already active. It is safe to call
// Update before Start.
func (m *Manager) Start(ctx context.Context, snapshot func() Report) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.parent = ctx
	m.snapshot = snapshot
	m.restartLocked()
}

// Status returns the current state for the settings page.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	interval := m.cfg.Interval
	if interval <= 0 {
		interval = defaultInterval
	}
	return Status{
		Enabled:  m.enabled,
		Source:   m.source,
		Endpoint: m.cfg.Endpoint,
		Interval: interval,
		CAFile:   m.cfg.CAFile,
		KeySet:   m.cfg.Key != "",
		ReadOnly: m.envSet,
		Error:    m.loadErr,
	}
}

// Update validates and persists cfg, then restarts the reporter if it is
// already running. A blank Key keeps the key already on file, which lets the
// settings form avoid ever echoing the secret.
func (m *Manager) Update(cfg Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.envSet {
		return ErrManagedByEnv
	}

	cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
	cfg.Key = strings.TrimSpace(cfg.Key)
	cfg.CAFile = strings.TrimSpace(cfg.CAFile)
	if cfg.Interval <= 0 {
		cfg.Interval = defaultInterval
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.Key == "" && m.cfg.Key != "" {
		cfg.Key = m.cfg.Key
	}
	if err := validateConfig(cfg); err != nil {
		return err
	}
	if err := writeFile(m.path, cfg); err != nil {
		return err
	}

	m.cfg = cfg
	m.enabled = true
	m.source = SourceUI
	m.loadErr = ""
	m.restartLocked()
	return nil
}

// Disable stops the reporter and removes reporter.json, which also removes
// the stored key.
func (m *Manager) Disable() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.envSet {
		return ErrManagedByEnv
	}
	if err := os.Remove(m.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing %s: %w", m.path, err)
	}
	m.enabled = false
	m.source = SourceDisabled
	m.cfg = Config{}
	m.loadErr = ""
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	return nil
}

func (m *Manager) restartLocked() {
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	if !m.enabled || m.parent == nil || m.snapshot == nil {
		return
	}
	ctx, cancel := context.WithCancel(m.parent)
	m.cancel = cancel
	cfg := m.cfg
	if cfg.OutagePath == "" && m.path != "" {
		cfg.OutagePath = filepath.Join(filepath.Dir(m.path), "reporter-outage.json")
	}
	if cfg.logf == nil {
		cfg.logf = m.logf
	}
	go Run(ctx, cfg, m.snapshot)
}

func loadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must not be readable by group or others (mode %04o)", path, info.Mode().Perm())
	}
	var fc fileConfig
	if err := json.Unmarshal(data, &fc); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	cfg := Config{
		Endpoint: strings.TrimSpace(fc.Endpoint),
		Key:      strings.TrimSpace(fc.Key),
		Interval: time.Duration(fc.IntervalSeconds) * time.Second,
		CAFile:   strings.TrimSpace(fc.CAFile),
		Timeout:  defaultTimeout,
	}
	if cfg.Endpoint == "" && cfg.Key == "" {
		return nil, nil // an empty file means disabled, not corrupt
	}
	if cfg.Interval <= 0 {
		cfg.Interval = defaultInterval
	}
	if err := validateConfig(cfg); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", path, err)
	}
	return &cfg, nil
}

func writeFile(path string, cfg Config) error {
	data, err := json.MarshalIndent(fileConfig{
		Endpoint:        cfg.Endpoint,
		Key:             cfg.Key,
		IntervalSeconds: int(cfg.Interval / time.Second),
		CAFile:          cfg.CAFile,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding %s: %w", path, err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".reporter-*.json.tmp")
	if err != nil {
		return fmt.Errorf("creating temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", tmpPath, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("syncing %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing %s: %w", tmpPath, err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return fmt.Errorf("setting permissions on %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("renaming into place at %s: %w", path, err)
	}
	return nil
}
