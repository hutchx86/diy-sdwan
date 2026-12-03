package status

import (
	"errors"
	"sync"
	"testing"
)

func TestRecordAndGet(t *testing.T) {
	tr := NewTracker()
	if _, ok := tr.Get("site-a"); ok {
		t.Fatal("expected no status before any Record call")
	}

	tr.Record("site-a", nil)
	s, ok := tr.Get("site-a")
	if !ok || !s.OK || s.Err != "" {
		t.Fatalf("got %+v, ok=%v; want OK with no error", s, ok)
	}

	tr.Record("site-a", errors.New("boom"))
	s, ok = tr.Get("site-a")
	if !ok || s.OK || s.Err != "boom" {
		t.Fatalf("got %+v, ok=%v; want a failed status with err %q", s, ok, "boom")
	}
}

func TestAll_ReturnsIndependentSnapshot(t *testing.T) {
	tr := NewTracker()
	tr.Record("site-a", nil)

	snapshot := tr.All()
	tr.Record("site-b", nil) // after taking the snapshot

	if _, ok := snapshot["site-b"]; ok {
		t.Fatal("All()'s snapshot should not see writes made after it was taken")
	}
	if len(snapshot) != 1 {
		t.Fatalf("expected snapshot with 1 entry, got %d", len(snapshot))
	}
}

func TestConcurrentAccess(t *testing.T) {
	tr := NewTracker()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); tr.Record("site-a", nil) }()
		go func() { defer wg.Done(); tr.All() }()
	}
	wg.Wait() // the race detector (go test -race) is what actually matters here
}
