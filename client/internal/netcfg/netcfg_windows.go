// SPDX-License-Identifier: Apache-2.0

//go:build windows

// Windows: split default routes (0/1, 128/1) on the Wintun adapter plus host routes for
// the server via the original default route; DNS set on the adapter; WFP filters (a
// dynamic session, removed by Windows when the service process ends) restrict DNS to the
// tunnel resolvers and, as the kill switch, block everything outside the tunnel except
// loopback, DHCP, NDP and the service process itself.
package netcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/firewall"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// HostRoute is a /32 or /128 route added on a physical interface.
type HostRoute struct {
	LUID    uint64     `json:"luid"`
	Dst     netip.Addr `json:"dst"`
	NextHop netip.Addr `json:"next_hop"`
}

// State records changes outside the Wintun adapter (those vanish with the adapter).
type State struct {
	HostRoutes []HostRoute `json:"host_routes,omitempty"`
}

// Manager applies plans.
type Manager struct {
	Dir  string
	st   State
	luid uint64
	fw   bool
	exit bool
}

// NewManager returns a manager storing its state in dir.
func NewManager(dir string) *Manager { return &Manager{Dir: dir} }

func (m *Manager) statePath() string { return filepath.Join(m.Dir, "netstate.json") }

func (m *Manager) save() error {
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(m.st)
	return os.WriteFile(m.statePath(), b, 0o600)
}

// Pending reports whether a state file from an earlier run exists.
func (m *Manager) Pending() bool { _, err := os.Stat(m.statePath()); return err == nil }

func split(v6 bool) []netip.Prefix {
	r := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
	if v6 {
		r = append(r, netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1"))
	}
	return r
}

// bestDefault returns the lowest-metric default route that is not on the tunnel.
func bestDefault(fam winipcfg.AddressFamily, tun uint64) (uint64, netip.Addr, bool) {
	rows, err := winipcfg.GetIPForwardTable2(fam)
	if err != nil {
		return 0, netip.Addr{}, false
	}
	var best *winipcfg.MibIPforwardRow2
	for i := range rows {
		r := &rows[i]
		if r.DestinationPrefix.PrefixLength != 0 || uint64(r.InterfaceLUID) == tun {
			continue
		}
		if best == nil || r.Metric < best.Metric {
			best = r
		}
	}
	if best == nil {
		return 0, netip.Addr{}, false
	}
	return uint64(best.InterfaceLUID), best.NextHop.Addr(), true
}

// Apply moves the system to plan p (idempotent).
func (m *Manager) Apply(p Plan) error {
	if err := p.Validate(); err != nil {
		return err
	}
	m.luid = p.LUID
	tun := winipcfg.LUID(p.LUID)
	// Filters first, so there is no unprotected moment.
	if m.fw {
		firewall.DisableFirewall()
		m.fw = false
	}
	if p.KillSwitch || p.Exit {
		var dns []netip.Addr
		if p.Exit {
			dns = p.DNS
		}
		if err := firewall.EnableFirewall(p.LUID, !p.KillSwitch, dns); err != nil {
			return err
		}
		m.fw = true
	}
	if p.Exit {
		for _, e := range p.Endpoints {
			if e.IsLoopback() {
				continue
			}
			fam := winipcfg.AddressFamily(windows.AF_INET)
			if e.Is6() {
				fam = windows.AF_INET6
			}
			l, nh, ok := bestDefault(fam, p.LUID)
			if !ok || m.hasHost(e) {
				continue
			}
			if winipcfg.LUID(l).AddRoute(netip.PrefixFrom(e, e.BitLen()), nh, 0) == nil {
				m.st.HostRoutes = append(m.st.HostRoutes, HostRoute{LUID: l, Dst: e, NextHop: nh})
			}
		}
		_ = m.save()
		for _, r := range split(p.V6) {
			if err := tun.AddRoute(r, onLink(r), 0); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
				return fmt.Errorf("route %s: %w", r, err)
			}
		}
		var v4, v6 []netip.Addr
		for _, d := range p.DNS {
			if d.Is4() {
				v4 = append(v4, d)
			} else {
				v6 = append(v6, d)
			}
		}
		if err := tun.SetDNS(windows.AF_INET, v4, nil); err != nil {
			return err
		}
		_ = tun.SetDNS(windows.AF_INET6, v6, nil)
		m.exit = true
	} else if m.exit {
		for _, r := range split(true) {
			_ = tun.DeleteRoute(r, onLink(r))
		}
		_ = tun.FlushDNS(windows.AF_INET)
		_ = tun.FlushDNS(windows.AF_INET6)
		m.clearHosts()
		m.exit = false
	}
	return nil
}

func (m *Manager) hasHost(a netip.Addr) bool {
	for _, h := range m.st.HostRoutes {
		if h.Dst == a {
			return true
		}
	}
	return false
}

func (m *Manager) clearHosts() {
	for _, h := range m.st.HostRoutes {
		_ = winipcfg.LUID(h.LUID).DeleteRoute(netip.PrefixFrom(h.Dst, h.Dst.BitLen()), h.NextHop)
	}
	m.st.HostRoutes = nil
	_ = os.Remove(m.statePath())
}

// Restore undoes everything. The WFP session is dynamic: Windows also removes the
// filters if the process dies, so there is no persistent kill switch after a crash.
func (m *Manager) Restore(_ bool) error {
	if b, err := os.ReadFile(m.statePath()); err == nil {
		var st State
		if json.Unmarshal(b, &st) == nil {
			m.st = st
		}
	}
	if m.fw {
		firewall.DisableFirewall()
		m.fw = false
	}
	if m.luid != 0 {
		tun := winipcfg.LUID(m.luid)
		for _, r := range split(true) {
			_ = tun.DeleteRoute(r, onLink(r))
		}
		_ = tun.FlushDNS(windows.AF_INET)
		_ = tun.FlushDNS(windows.AF_INET6)
	}
	m.clearHosts()
	m.exit = false
	return nil
}

// onLink is the unspecified next hop of the prefix's family (an on-link route).
func onLink(p netip.Prefix) netip.Addr {
	if p.Addr().Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}
