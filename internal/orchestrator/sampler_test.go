package orchestrator

import (
	"encoding/json"
	"testing"
	"time"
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

func TestFilterSamplesDropsStaleFutureAndInvalid(t *testing.T) {
	at := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	got := filterSamples([]Sample{
		{CollectedAt: at.Add(-8 * 24 * time.Hour).Format(time.RFC3339), Metrics: map[string]float64{"old": 1}},
		{CollectedAt: at.Add(time.Hour).Format(time.RFC3339), Metrics: map[string]float64{"future": 1}},
		{CollectedAt: "not-a-time", Metrics: map[string]float64{"bad": 1}},
		{CollectedAt: at.Add(-time.Hour).Format(time.RFC3339), Metrics: map[string]float64{"ok": 1}},
	}, at)
	if len(got) != 1 || got[0].Metrics["ok"] != 1 {
		t.Fatalf("filterSamples = %+v, want only the valid sample", got)
	}
}

func TestTrimReportSamplesKeepsNewestAndFits(t *testing.T) {
	report := &Report{}
	for i := 0; i < 20; i++ {
		report.Samples = append(report.Samples, Sample{
			CollectedAt: time.Unix(int64(i), 0).UTC().Format(time.RFC3339),
			Metrics:     map[string]float64{"cpu": float64(i), "padding": 1234567890},
		})
	}
	max := 700
	if kept := trimReportSamples(report, max); kept == 0 || kept >= 20 {
		t.Fatalf("kept = %d, want a partial newest set", kept)
	}
	body, err := json.Marshal(report)
	if err != nil || len(body) > max {
		t.Fatalf("trimmed body = %d bytes, err=%v, want <= %d", len(body), err, max)
	}
	if len(report.Samples) > 0 && report.Samples[len(report.Samples)-1].Metrics["cpu"] != 19 {
		t.Fatalf("newest sample was dropped: %+v", report.Samples)
	}
}
