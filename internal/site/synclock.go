package site

import "sync"

var syncLocks sync.Map // key -> *sync.Mutex

// LockSync serializes work on one kind of resource on s's console and returns
// the function that releases it. The serve loop, web UI and control loop can
// all sync the same site at once, and two reconciles that both see an entry
// missing both create it. It only covers this process, not a CLI sync run
// alongside the daemon.
func (s Site) LockSync(resource string) (unlock func()) {
	key := resource + "\x00" + s.ConsoleAddr + "\x00" + s.UniFiSiteID
	v, _ := syncLocks.LoadOrStore(key, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}
