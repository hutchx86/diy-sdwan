package core

import (
	"os"
	"testing"
)

func TestEnvPrefersTheNewPrefix(t *testing.T) {
	t.Setenv(Prefix+"ENDPOINT", "https://new.example/api/v1/report")
	t.Setenv(LegacyPrefix+"ENDPOINT", "https://old.example/api/v1/report")

	if got := Env("ENDPOINT"); got != "https://new.example/api/v1/report" {
		t.Fatalf("Env = %q", got)
	}
}

func TestEnvFallsBackToTheLegacyPrefix(t *testing.T) {
	old, ok := os.LookupEnv(Prefix + "KEY")
	os.Unsetenv(Prefix + "KEY")
	t.Cleanup(func() {
		if ok {
			os.Setenv(Prefix+"KEY", old)
		}
	})
	t.Setenv(LegacyPrefix+"KEY", "diyo_legacy")

	if got := Env("KEY"); got != "diyo_legacy" {
		t.Fatalf("Env = %q", got)
	}
}

func TestLookupEnvReportsUnset(t *testing.T) {
	if value, ok := LookupEnv("MISSING"); ok || value != "" {
		t.Fatalf("LookupEnv = %q, %v", value, ok)
	}
}
