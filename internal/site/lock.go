package site

import (
	"fmt"
	"os"
	"syscall"
)

// Update runs mutate against the inventory at path under an exclusive
// cross-process lock and saves the result. An error from mutate aborts
// without saving.
//
// This is the read-modify-write primitive for every mutating caller. Save is
// crash-atomic, but a plain Load-then-Save is not concurrency-safe: the web
// UI, serve's loop and a CLI invocation can overlap, and two racing updates
// silently lose one change. The advisory flock(2) on "<path>.lock" serializes
// them; the lock file stays in place on purpose.
func Update(path string, mutate func(*Inventory) error) (*Inventory, error) {
	unlock, err := lockInventory(path)
	if err != nil {
		return nil, err
	}
	defer unlock()

	inv, err := Load(path)
	if err != nil {
		return nil, err
	}
	if err := mutate(inv); err != nil {
		return inv, err
	}
	if err := inv.Validate(); err != nil {
		return inv, fmt.Errorf("site: refusing to save an invalid inventory: %w", err)
	}
	if err := inv.Save(path); err != nil {
		return inv, err
	}
	return inv, nil
}

// lockInventory takes an exclusive advisory lock guarding path's inventory
// and returns the function that releases it. See Update for why this
// exists.
func lockInventory(path string) (func(), error) {
	lockPath := path + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("site: opening lock file %s: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, fmt.Errorf("site: locking %s: %w", lockPath, err)
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:errcheck // best-effort release; Close below also drops it
		f.Close()
	}, nil
}
