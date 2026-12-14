package orchestrator

import (
	"context"
	"sort"
	"sync"
	"time"
)

// sampleRing holds readings collected independently of the report POST. The
// report loop reads it before each attempt and drops only what was delivered.
type sampleRing struct {
	mu      sync.Mutex
	limit   int
	samples []Sample
}

func newSampleRing(limit int) *sampleRing {
	if limit <= 0 {
		limit = maxSamples
	}
	return &sampleRing{limit: limit}
}

func (r *sampleRing) add(sample Sample) {
	if len(sample.Metrics) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.samples = append(r.samples, sample)
	if len(r.samples) > r.limit {
		r.samples = r.samples[len(r.samples)-r.limit:]
	}
}

func (r *sampleRing) snapshotBefore(at string) []Sample {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Sample, 0, len(r.samples))
	for _, sample := range r.samples {
		if sample.CollectedAt < at {
			out = append(out, sample)
		}
	}
	return out
}

func (r *sampleRing) dropThrough(at string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	kept := r.samples[:0]
	for _, sample := range r.samples {
		if sample.CollectedAt > at {
			kept = append(kept, sample)
		}
	}
	r.samples = kept
}

func (r *sampleRing) start(ctx context.Context, interval time.Duration, collect func() Sample) func() {
	if interval <= 0 {
		return func() {}
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				r.add(collect())
			}
		}
	}()
	return wg.Wait
}

func (r *sampleRing) clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.samples = nil
}

// prune drops samples outside the orchestrator's accepted window. The server
// rejects a report containing a sample older than seven days or more than
// five minutes ahead of the report time.
func (r *sampleRing) prune(at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.samples = filterSamples(r.samples, at)
}

// mergeSamples combines the report loop's local samples with the independent
// ring, removes duplicates by timestamp and excludes the current report time.
func mergeSamples(local, extra []Sample, before string) []Sample {
	// local includes the current report sample as its last element. Keep the
	// earlier attempts exactly as they were, then add independent readings that
	// are not already present and are older than the current report.
	base := local
	if len(base) > 0 {
		base = base[:len(base)-1]
	}
	seen := make(map[string]bool, len(base))
	out := make([]Sample, 0, len(base)+len(extra))
	for _, sample := range base {
		if len(sample.Metrics) > 0 {
			out = append(out, sample)
			seen[sample.CollectedAt] = true
		}
	}
	for _, sample := range extra {
		if sample.CollectedAt >= before || len(sample.Metrics) == 0 || seen[sample.CollectedAt] {
			continue
		}
		out = append(out, sample)
		seen[sample.CollectedAt] = true
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CollectedAt < out[j].CollectedAt })
	if len(out) > maxSamples {
		out = out[len(out)-maxSamples:]
	}
	return out
}

const (
	maxSampleAge   = 7 * 24 * time.Hour
	maxSampleAhead = 5 * time.Minute
)

// filterSamples keeps only readings the orchestrator will accept for a report
// collected at at. A sample with an unparseable timestamp is dropped.
func filterSamples(samples []Sample, at time.Time) []Sample {
	out := samples[:0]
	for _, sample := range samples {
		t, err := time.Parse(time.RFC3339Nano, sample.CollectedAt)
		if err != nil || len(sample.Metrics) == 0 {
			continue
		}
		if t.Before(at.Add(-maxSampleAge)) || t.After(at.Add(maxSampleAhead)) {
			continue
		}
		out = append(out, sample)
	}
	return out
}
