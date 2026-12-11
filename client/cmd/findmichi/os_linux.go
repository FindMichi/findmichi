// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/findmichi/findmichi/client/internal/netcfg"
)

const defaultIfName = "fm0"

const checkPerms = true

var errNoService = errors.New("on Linux use the systemd unit in packaging/findmichi.service")

func defaultConfig() string { return "/etc/findmichi/config.json" }
func defaultState() string  { return "/run/findmichi" }
func defaultSocket() string { return "/run/findmichi/findmichi.sock" }

// controlGroup may use the control socket (tray, status) in addition to root.
const controlGroup = "findmichi"

func markControl(_, _ string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, netcfg.Mark) // #nosec G115 -- fd from the runtime
	}); err != nil {
		return err
	}
	return serr
}

func serviceCmd([]string) error {
	return errNoService
}

func dataDir() string { return "" }
func killTray()       {}
