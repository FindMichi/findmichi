// SPDX-License-Identifier: Apache-2.0

//go:build windows

package tun

import (
	"net/netip"

	"golang.org/x/sys/windows"
	wgtun "golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func platformName(name string) string { return name }

// LUID identifies the Wintun adapter.
func (t *Device) LUID() uint64 {
	if n, ok := t.dev.(*wgtun.NativeTun); ok {
		return n.LUID()
	}
	return 0
}

// Configure assigns the addresses (the on-link routes follow) and the MTU.
func Configure(d *Device, mtu int, v4, v6 netip.Prefix) error {
	luid := winipcfg.LUID(d.LUID())
	var addrs []netip.Prefix
	if v4.IsValid() {
		addrs = append(addrs, v4)
	}
	if v6.IsValid() {
		addrs = append(addrs, v6)
	}
	if err := luid.SetIPAddresses(addrs); err != nil {
		return err
	}
	for _, fam := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		if row, err := luid.IPInterface(fam); err == nil {
			row.NLMTU = uint32(mtu) // #nosec G115 -- validated MTU
			row.UseAutomaticMetric = false
			row.Metric = 5
			_ = row.Set()
		}
	}
	return nil
}
