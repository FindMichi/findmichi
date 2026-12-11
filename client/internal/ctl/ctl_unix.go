// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package ctl

import (
	"net"
	"runtime"
	"time"
)

var defaultPath = func() string {
	if runtime.GOOS == "darwin" {
		return "/var/run/findmichi/findmichi.sock"
	}
	return "/run/findmichi/findmichi.sock"
}()

func dial(p string) (net.Conn, error) { return net.DialTimeout("unix", p, 3*time.Second) }
