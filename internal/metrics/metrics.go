// Package metrics exposes the daemon's sync activity in Prometheus text
// format, so operators can scrape it into an existing monitoring stack.
// Counters live on the default Prometheus registry, so the endpoint also
// carries the standard go_*/process_* runtime metrics for free.
package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	syncTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "sdwand_site_sync_total",
		Help: "Total route/firewall sync attempts per site, by outcome (ok, error, paused).",
	}, []string{"site", "result"})

	lastSyncTime = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "sdwand_site_last_sync_timestamp_seconds",
		Help: "Unix timestamp of the most recent sync attempt per site.",
	}, []string{"site"})

	up = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "sdwand_up",
		Help: "1 whenever the daemon is up and serving the metrics endpoint.",
	})
)

func init() {
	up.Set(1)
	prometheus.MustRegister(syncTotal, lastSyncTime, up)
}

// RecordSync updates the per-site sync metrics. result should be "ok",
// "error", or "paused" (a subnet conflict, see internal/site.ConflictError)
// classified by the caller (internal/status.Tracker), which already has
// that distinction.
func RecordSync(siteID, result string) {
	syncTotal.WithLabelValues(siteID, result).Inc()
	lastSyncTime.WithLabelValues(siteID).SetToCurrentTime()
}

// Handler serves the Prometheus exposition. Callers must place it behind
// authentication: the metrics include site IDs.
func Handler() http.Handler {
	return promhttp.Handler()
}
