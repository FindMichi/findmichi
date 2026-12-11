// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

func runAsService() bool { return false }

func secureDir(string) error { return nil }

// listenControl creates the control socket: owner root, group controlGroup, mode 0660.
// Members of the group (the tray user) may query and toggle; only root may stop the
// service (checked with the peer credentials).
func listenControl() (net.Listener, error) {
	p := sockPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return nil, err
	}
	if c, err := net.DialTimeout("unix", p, time.Second); err == nil {
		_ = c.Close()
		return nil, errors.New("another findmichi tunnel is already running")
	}
	_ = os.Remove(p)
	old := syscall.Umask(0o177)
	ln, err := net.Listen("unix", p)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	if g, err := user.LookupGroup(controlGroup); err == nil {
		gid, err := strconv.Atoi(g.Gid)
		if err == nil && os.Getenv("FINDMICHI_SOCKET") == "" {
			// The default runtime directory is ours: let the group traverse it.
			_ = os.Chown(filepath.Dir(p), 0, gid)
		}
		if err == nil && os.Chown(p, 0, gid) == nil {
			_ = os.Chmod(p, 0o660) // #nosec G302 -- group access is the intended tray permission
		}
	}
	return ln, nil
}

func removeControl() { _ = os.Remove(sockPath()) }

func allowDown(c net.Conn) bool {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	uid, err := peerUID(uc)
	return err == nil && uid == 0
}

func control(cmd string) ([]byte, error) {
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := d.DialContext(context.Background(), "unix", sockPath())
	if err != nil {
		return nil, errors.New("tunnel is not running")
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(cmd + "\n")); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(c, 1<<20))
}
