// Package core holds process-wide configuration shared by the daemon packages.
package core

import (
	"log"
	"os"
	"sync"
)

// Prefix is the supported environment prefix for this project.
const Prefix = "DIYSDWAN_ORCHESTRATOR_"

// LegacyPrefix is the pre-alignment prefix. It still works for existing
// deployments but is reported once.
const LegacyPrefix = "DIY_ORCHESTRATOR_"

var legacyOnce sync.Once

func lookup(name string) (string, bool) {
	if value, ok := os.LookupEnv(Prefix + name); ok {
		return value, true
	}
	value, ok := os.LookupEnv(LegacyPrefix + name)
	if ok {
		legacyOnce.Do(func() {
			log.Printf("DIY_ORCHESTRATOR_* is deprecated; use DIYSDWAN_ORCHESTRATOR_*")
		})
	}
	return value, ok
}

// Env returns the value of a prefixed environment variable, falling back to
// the legacy prefix. It returns an empty string when neither is set.
func Env(name string) string {
	value, _ := lookup(name)
	return value
}

// LookupEnv is Env with the usual two-value lookup semantics.
func LookupEnv(name string) (string, bool) {
	return lookup(name)
}
