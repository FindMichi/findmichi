// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/findmichi/findmichi/client/internal/netcfg"
)

// teardown is what the uninstallers run: stop the tray, remove the service, restore
// routes, DNS and firewall rules (lifting the kill switch) and optionally delete the
// device key and configuration.
func teardown(args []string) error {
	purge := len(args) == 1 && args[0] == "--purge"
	if len(args) > 1 || (len(args) == 1 && !purge) {
		return errors.New("usage: findmichi teardown [--purge]")
	}
	killTray()
	if err := serviceCmd([]string{"uninstall"}); err != nil {
		fmt.Fprintln(os.Stderr, "service:", err) // not installed is fine
	}
	var first error
	if err := netcfg.NewManager(stateDir()).Restore(false); err != nil && !errors.Is(err, os.ErrNotExist) {
		first = err
	}
	if purge {
		p := cfgPath()
		_ = os.Remove(p)
		_ = os.Remove(p + ".tmp")
		if d := dataDir(); d != "" {
			_ = os.RemoveAll(d)
		}
		_ = os.RemoveAll(stateDir())
	}
	if first == nil {
		fmt.Println("service removed, network settings restored")
	}
	return first
}
