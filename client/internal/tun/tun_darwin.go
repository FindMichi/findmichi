// SPDX-License-Identifier: Apache-2.0

//go:build darwin

package tun

import (
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
)

func platformName(string) string { return "utun" }

var nameRe = regexp.MustCompile(`^utun[0-9]{1,4}$`)

// LUID is only meaningful on Windows.
func (t *Device) LUID() uint64 { return 0 }

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput() // #nosec G204 -- fixed binaries; validated interface name and netip values
	if err != nil {
		return fmt.Errorf("%s %v: %v: %s", name, args, err, out)
	}
	return nil
}

// Configure sets the MTU and the addresses and routes the virtual prefixes to utun.
func Configure(d *Device, mtu int, v4, v6 netip.Prefix) error {
	if !nameRe.MatchString(d.name) || mtu < 576 || mtu > 9000 {
		return fmt.Errorf("invalid interface settings")
	}
	if err := run("ifconfig", d.name, "mtu", fmt.Sprint(mtu)); err != nil {
		return err
	}
	if v4.IsValid() && v4.Addr().Is4() {
		if err := run("ifconfig", d.name, "inet", v4.Addr().String(), v4.Addr().String(), "netmask", "255.255.255.255", "up"); err != nil {
			return err
		}
		_ = run("route", "-q", "-n", "delete", "-inet", v4.Masked().String(), "-interface", d.name)
		if err := run("route", "-q", "-n", "add", "-inet", v4.Masked().String(), "-interface", d.name); err != nil {
			return err
		}
	}
	if v6.IsValid() && v6.Addr().Is6() {
		if err := run("ifconfig", d.name, "inet6", v6.Addr().String(), "prefixlen", fmt.Sprint(v6.Bits()), "alias"); err != nil {
			return err
		}
	}
	return nil
}
