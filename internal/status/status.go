// Package status tracks each site's last route-sync result in memory, so the
// web UI can show whether the daemon's last attempt at a site succeeded.
package status

import (
	"errors"
	"sync"
	"time"

	"github.com/hutchx86/diy-sdwan/internal/metrics"
	"github.com/hutchx86/diy-sdwan/internal/site"
)

// SiteStatus is the last known sync outcome for one site.
type SiteStatus struct {
	LastSyncTime time.Time
	OK           bool
	Err          string // empty when OK
	// Paused is true when Err is a *site.ConflictError, a distinct case
	// from a transient/network failure: the site's managed routes and
	// firewall policies have been deliberately disabled (not deleted)
	// because one of its LAN subnets overlaps another site's, and won't
	// resume until that's fixed. Worth flagging separately in the UI so
	// it doesn't read as "console unreachable, try again later."
	Paused bool
}

// Tracker is a concurrency-safe map of site ID to its last SiteStatus.
// Written by the serve loop, read by the web UI, the reason this exists
// as its own small package rather than a field on routesync or site.
type Tracker struct {
	mu    sync.RWMutex
	sites map[string]SiteStatus
}

func NewTracker() *Tracker {
	return &Tracker{sites: make(map[string]SiteStatus)}
}

// Record stores the outcome of a sync attempt for siteID. Pass the error
// returned by routesync.Reconcile (nil on success).
func (t *Tracker) Record(siteID string, err error) {
	s := SiteStatus{LastSyncTime: time.Now(), OK: err == nil}
	result := "ok"
	if err != nil {
		s.Err = err.Error()
		var conflictErr *site.ConflictError
		s.Paused = errors.As(err, &conflictErr)
		if s.Paused {
			result = "paused"
		} else {
			result = "error"
		}
	}
	metrics.RecordSync(siteID, result)

	t.mu.Lock()
	defer t.mu.Unlock()
	t.sites[siteID] = s
}

// Get returns the last recorded status for siteID, and whether one exists
// at all (false before the first sync attempt).
func (t *Tracker) Get(siteID string) (SiteStatus, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	s, ok := t.sites[siteID]
	return s, ok
}

// All returns a snapshot copy of every recorded status, safe to range over
// without holding the Tracker's lock.
func (t *Tracker) All() map[string]SiteStatus {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make(map[string]SiteStatus, len(t.sites))
	for k, v := range t.sites {
		out[k] = v
	}
	return out
}
