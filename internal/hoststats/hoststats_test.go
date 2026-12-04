package hoststats

import "testing"

func TestParseCPUAndPercent(t *testing.T) {
	first, err := parseCPU("cpu  100 0 50 850 0 0 0 0 0 0\ncpu0 1 2 3\n")
	if err != nil {
		t.Fatal(err)
	}
	if first.total != 1000 || first.busy != 150 {
		t.Fatalf("first = %+v", first)
	}
	if got := sinceBootPercent(first); got != 15 {
		t.Fatalf("since boot = %v, want 15", got)
	}
	second, err := parseCPU("cpu  200 0 100 1700 0 0 0 0 0 0")
	if err != nil {
		t.Fatal(err)
	}
	if got := cpuPercent(first, second); got != 15 {
		t.Fatalf("delta = %v, want 15", got)
	}
	if got := cpuPercent(second, first); got != 0 {
		t.Fatalf("reverse delta = %v, want 0", got)
	}
}

func TestParseMeminfo(t *testing.T) {
	used, total, err := parseMeminfo("MemTotal: 1000 kB\nMemAvailable: 400 kB\n")
	if err != nil {
		t.Fatal(err)
	}
	if total != 1000*1024 || used != 600*1024 {
		t.Fatalf("used/total = %d/%d", used, total)
	}
	if _, _, err := parseMeminfo("MemFree: 10 kB\n"); err == nil {
		t.Fatal("missing MemTotal should fail")
	}
}

func TestSample(t *testing.T) {
	c := NewCollector()
	s := c.Sample()
	if s.CPUPercent == nil {
		t.Fatal("CPU sample missing")
	}
	if s.MemTotalBytes == 0 || s.StorageTotalBytes == 0 {
		t.Fatalf("memory/storage missing: %+v", s)
	}
	if s.MemUsedBytes > s.MemTotalBytes || s.StorageUsedBytes > s.StorageTotalBytes {
		t.Fatalf("used exceeds total: %+v", s)
	}
}
