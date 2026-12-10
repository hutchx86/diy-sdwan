package main

import (
	"context"
	"fmt"

	"github.com/hutchx86/diy-sdwan/internal/hubwg"
	"github.com/hutchx86/diy-sdwan/internal/site"
)

// hubWGConfig is the -manage-hub-wg/-wg-config-dir flags bundled
// together. Off by default, unlike -check-hub-endpoint/-wg-live-stats
// (read-only or a single HTTP call), this brings a real network
// interface down and up and edits sysctl state, so it's opt-in rather
// than on-by-default.
type hubWGConfig struct {
	Enabled   bool
	Enforce   bool
	Iface     string
	ConfigDir string
}

// cmdHubApply is "hub-apply": generate the hub's WireGuard server config
// from the current inventory and apply it to this box's local
// interface, once, then exit. The manual/one-shot equivalent of what
// `serve -manage-hub-wg` does automatically on every sync cycle, and of
// what the web UI now also does on every site add/edit/delete (see
// internal/hubwg.GenerateAndApply), useful for standing the interface
// up the first time, or forcing a re-apply without waiting for either.
func cmdHubApply(invPath string, iface, configDir string) error {
	inv, err := site.Load(invPath)
	if err != nil {
		return err
	}
	hub := inv.Hub()
	if hub == nil {
		return fmt.Errorf("no hub site in %s", invPath)
	}
	applier := hubwg.Applier{Iface: iface, ConfigDir: configDir, Run: hubwg.ExecRunner()}
	_, _, err = hubwg.GenerateAndApply(context.Background(), applier, hubwg.ExecRunner(), hubwg.DefaultForwardingDropIn, inv, *hub, [32]byte{})
	if err != nil {
		return err
	}
	fmt.Printf("applied WireGuard config for hub %q to interface %q\n", hub.ID, iface)
	return nil
}
