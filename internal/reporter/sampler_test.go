package reporter

import (
	"testing"
)

func TestSampleRingFillsAndDropsThrough(t *testing.T) {
	ring := newSampleRing(3)
	ring.add(Sample{CollectedAt: "2026-01-01T00:00:01Z", Metrics: map[string]float64{"cpu": 1}})
	ring.add(Sample{CollectedAt: "2026-01-01T00:00:02Z", Metrics: map[string]float64{"cpu": 2}})
	ring.add(Sample{CollectedAt: "2026-01-01T00:00:03Z", Metrics: map[string]float64{"cpu": 3}})
	ring.add(Sample{CollectedAt: "2026-01-01T00:00:04Z", Metrics: map[string]float64{"cpu": 4}})
	got := ring.snapshotBefore("2026-01-01T00:00:05Z")
	if len(got) != 3 || got[0].CollectedAt != "2026-01-01T00:00:02Z" {
		t.Fatalf("ring snapshot = %+v", got)
	}
	ring.dropThrough("2026-01-01T00:00:03Z")
	got = ring.snapshotBefore("2026-01-01T00:00:05Z")
	if len(got) != 1 || got[0].CollectedAt != "2026-01-01T00:00:04Z" {
		t.Fatalf("ring after drop = %+v", got)
	}
}

func TestMergeSamplesKeepsLocalAttemptsAndAddsSampler(t *testing.T) {
	local := []Sample{
		{CollectedAt: "2026-01-01T00:00:01Z", Metrics: map[string]float64{"cpu": 1}},
		{CollectedAt: "2026-01-01T00:00:02Z", Metrics: map[string]float64{"cpu": 2}},
		{CollectedAt: "2026-01-01T00:00:03Z", Metrics: map[string]float64{"cpu": 3}},
	}
	extra := []Sample{
		{CollectedAt: "2026-01-01T00:00:02Z", Metrics: map[string]float64{"cpu": 22}},
		{CollectedAt: "2026-01-01T00:00:04Z", Metrics: map[string]float64{"cpu": 4}},
	}
	got := mergeSamples(local, extra, "2026-01-01T00:00:05Z")
	if len(got) != 3 {
		t.Fatalf("merged samples = %+v", got)
	}
	if got[1].Metrics["cpu"] != 2 {
		t.Fatalf("local sample was replaced by sampler: %+v", got)
	}
}
