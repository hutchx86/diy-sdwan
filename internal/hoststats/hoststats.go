// Package hoststats samples the host resources the orchestrator shows on a
// deployment page. It uses /proc and statfs, no external dependency.
package hoststats

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Snapshot is one sample. CPU and temperature are optional: CPU needs two
// samples (the first uses the since-boot average), and a VM may have no
// thermal zone.
type Snapshot struct {
	CPUPercent        *float64
	MemUsedBytes      uint64
	MemTotalBytes     uint64
	StorageUsedBytes  uint64
	StorageTotalBytes uint64
	TempCelsius       *float64
}

type cpuTimes struct {
	busy  uint64
	total uint64
}

// Collector keeps the previous CPU counters between reports.
type Collector struct {
	root     string
	prev     cpuTimes
	havePrev bool
}

// NewCollector samples the root filesystem for storage usage.
func NewCollector() *Collector {
	return &Collector{root: "/"}
}

// Sample reads the current values. Unavailable sources leave their fields at
// zero (or nil for the optional ones).
func (c *Collector) Sample() Snapshot {
	var s Snapshot
	if cur, err := readCPU(); err == nil {
		var pct float64
		if c.havePrev {
			pct = cpuPercent(c.prev, cur)
		} else {
			pct = sinceBootPercent(cur)
		}
		s.CPUPercent = &pct
		c.prev = cur
		c.havePrev = true
	}
	if used, total, err := readMem(); err == nil {
		s.MemUsedBytes, s.MemTotalBytes = used, total
	}
	if used, total, err := diskUsage(c.root); err == nil {
		s.StorageUsedBytes, s.StorageTotalBytes = used, total
	}
	if t, ok := readTemp(); ok {
		s.TempCelsius = &t
	}
	return s
}

func readCPU() (cpuTimes, error) {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuTimes{}, err
	}
	return parseCPU(string(raw))
}

func parseCPU(data string) (cpuTimes, error) {
	for _, line := range strings.Split(data, "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)[1:]
		values := make([]uint64, 0, len(fields))
		for _, f := range fields {
			n, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				return cpuTimes{}, err
			}
			values = append(values, n)
		}
		var total uint64
		for _, n := range values {
			total += n
		}
		idle := uint64(0)
		if len(values) > 3 {
			idle = values[3]
		}
		if len(values) > 4 {
			idle += values[4]
		}
		return cpuTimes{busy: total - idle, total: total}, nil
	}
	return cpuTimes{}, os.ErrNotExist
}

func sinceBootPercent(t cpuTimes) float64 {
	if t.total == 0 {
		return 0
	}
	return float64(t.busy) * 100 / float64(t.total)
}

func cpuPercent(prev, cur cpuTimes) float64 {
	if cur.total <= prev.total {
		return 0
	}
	busy := cur.busy
	if busy < prev.busy {
		busy = 0
	} else {
		busy -= prev.busy
	}
	return float64(busy) * 100 / float64(cur.total-prev.total)
}

func readMem() (used, total uint64, err error) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, err
	}
	return parseMeminfo(string(raw))
}

func parseMeminfo(data string) (used, total uint64, err error) {
	values := make(map[string]uint64)
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		n, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		values[strings.TrimSuffix(fields[0], ":")] = n * 1024
	}
	total = values["MemTotal"]
	if total == 0 {
		return 0, 0, os.ErrNotExist
	}
	available := values["MemAvailable"]
	if available == 0 {
		available = values["MemFree"] + values["Buffers"] + values["Cached"]
	}
	if available > total {
		available = total
	}
	return total - available, total, nil
}

func diskUsage(path string) (used, total uint64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	bsize := uint64(st.Bsize)
	total = st.Blocks * bsize
	free := st.Bfree * bsize
	if free > total {
		free = total
	}
	return total - free, total, nil
}

func readTemp() (float64, bool) {
	paths, _ := filepath.Glob("/sys/class/thermal/thermal_zone*/temp")
	best := 0.0
	found := false
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		n, err := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64)
		if err != nil {
			continue
		}
		c := n / 1000
		if !found || c > best {
			best = c
			found = true
		}
	}
	return best, found
}
