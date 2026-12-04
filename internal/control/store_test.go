package control

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKeyFileRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.json")
	if key, err := LoadKeyFile(path); err != nil || key != "" {
		t.Fatalf("missing file = %q, %v", key, err)
	}
	if err := SaveKeyFile(path, "diyo_test_key"); err != nil {
		t.Fatalf("SaveKeyFile: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", info.Mode().Perm())
	}
	if key, err := LoadKeyFile(path); err != nil || key != "diyo_test_key" {
		t.Fatalf("LoadKeyFile = %q, %v", key, err)
	}
	if err := ClearKeyFile(path); err != nil {
		t.Fatalf("ClearKeyFile: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("key file survived clear: %v", err)
	}
	if err := SaveKeyFile(path, "not-a-key"); err == nil {
		t.Fatal("a non-control key should be rejected")
	}
}

func TestConfigFromEnvOrFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.json")
	if err := SaveKeyFile(path, "diyo_file_key"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DIY_ORCHESTRATOR_CONTROL_KEY", "")
	cfg, on, err := ConfigFromEnvOrFile("http://orch.example/api/v1/report", "", path)
	if err != nil || !on {
		t.Fatalf("file config: on=%v err=%v", on, err)
	}
	if cfg.Endpoint != "http://orch.example" || cfg.Key != "diyo_file_key" {
		t.Fatalf("config = %+v", cfg)
	}

	t.Setenv("DIY_ORCHESTRATOR_CONTROL_KEY", "diyo_env_key")
	cfg, on, err = ConfigFromEnvOrFile("https://orch.example/api/v1/report", "", path)
	if err != nil || !on {
		t.Fatalf("env config: on=%v err=%v", on, err)
	}
	if cfg.Key != "diyo_env_key" {
		t.Fatalf("env should win, got %q", cfg.Key)
	}
}
