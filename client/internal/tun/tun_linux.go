// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Package tun opens a Linux TUN device and configures it with iproute2.
package tun

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"

	"golang.org/x/sys/unix"
)

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9]{0,14}$`)

// Open creates (or attaches to) the TUN interface name, without packet info headers.
func Open(name string) (*os.File, error) {
	if !nameRe.MatchString(name) {
		return nil, fmt.Errorf("invalid interface name %q", name)
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF: %w", err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "/dev/net/tun"), nil
}

// Device is an open tunnel interface.
type Device struct {
	*os.File
	name string
}

// Name returns the interface name.
func (d *Device) Name() string { return d.name }

// LUID is only meaningful on Windows.
func (d *Device) LUID() uint64 { return 0 }

// OpenDevice opens the interface (the name is used as given on Linux).
func OpenDevice(name string) (*Device, error) {
	f, err := Open(name)
	if err != nil {
		return nil, err
	}
	return &Device{File: f, name: name}, nil
}

func ip(args ...string) error {
	out, err := exec.Command("ip", args...).CombinedOutput() // #nosec G204 -- fixed binary; args are validated netip/interface values
	if err != nil {
		return fmt.Errorf("ip %v: %v: %s", args, err, out)
	}
	return nil
}

// Configure sets the MTU, brings the link up and assigns the addresses (replacing old ones).
func Configure(d *Device, mtu int, v4, v6 netip.Prefix) error { return configure(d.name, mtu, v4, v6) }

func configure(name string, mtu int, v4, v6 netip.Prefix) error {
	if !nameRe.MatchString(name) || mtu < 576 || mtu > 9000 {
		return fmt.Errorf("invalid interface settings")
	}
	if err := ip("addr", "flush", "dev", name); err != nil {
		return err
	}
	if err := ip("link", "set", "dev", name, "mtu", fmt.Sprint(mtu), "up"); err != nil {
		return err
	}
	if v4.IsValid() && v4.Addr().Is4() {
		if err := ip("addr", "add", v4.String(), "dev", name); err != nil {
			return err
		}
	}
	if v6.IsValid() && v6.Addr().Is6() {
		if err := ip("-6", "addr", "add", v6.String(), "dev", name, "nodad"); err != nil {
			return err
		}
	}
	return nil
}
