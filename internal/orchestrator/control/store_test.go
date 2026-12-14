package control

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hutchx86/diy-sdwan/internal/orchestrator"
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
	t.Setenv("DIYSDWAN_ORCHESTRATOR_CONTROL_KEY", "")
	cfg, on, err := ConfigFromEnvOrFile("http://127.0.0.1:8080/api/v1/report", "", orchestrator.HTTPPrivate, path)
	if err != nil || !on {
		t.Fatalf("file config: on=%v err=%v", on, err)
	}
	if cfg.Endpoint != "http://127.0.0.1:8080" || cfg.Key != "diyo_file_key" {
		t.Fatalf("config = %+v", cfg)
	}

	t.Setenv("DIYSDWAN_ORCHESTRATOR_CONTROL_KEY", "diyo_env_key")
	cfg, on, err = ConfigFromEnvOrFile("https://orch.example/api/v1/report", "", orchestrator.HTTPNever, path)
	if err != nil || !on {
		t.Fatalf("env config: on=%v err=%v", on, err)
	}
	if cfg.Key != "diyo_env_key" {
		t.Fatalf("env should win, got %q", cfg.Key)
	}

	if _, _, err := ConfigFromEnvOrFile("http://orch.example/api/v1/report", "", orchestrator.HTTPNever, path); err == nil {
		t.Fatal("control accepted a plain-http endpoint without an http policy")
	}
}

func TestLoadKeyFileRejectsLoosePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.json")
	if err := SaveKeyFile(path, "diyo_test_key"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyFile(path); err == nil {
		t.Fatal("a group/world-readable control.json was accepted")
	}
}

// The shipped example must parse, carry no key, and so leave control off if
// copied into place unchanged.
func TestExampleKeyFileIsEmpty(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "control.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "control.json")
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := LoadKeyFile(path)
	if err != nil || key != "" {
		t.Fatalf("LoadKeyFile(example) = %q, %v; want an empty key", key, err)
	}
}
