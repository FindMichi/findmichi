// SPDX-License-Identifier: Apache-2.0

// Package netcfg applies full-tunnel routing, DNS leak protection, IPv6 leak protection
// and the kill switch, and restores the previous state afterwards (also after a crash,
// from a state file). Linux uses policy routing and nftables, macOS routes, networksetup
// and pf, Windows routes, interface DNS and WFP filters.
package netcfg

import (
	"errors"
	"net/netip"
	"regexp"
)

// Mark is the firewall mark of the client's own transport sockets ("FM").
const Mark = 0x464d

// Table is the routing table used for full-tunnel routing.
const Table = 17997

// Plan is the desired network state.
type Plan struct {
	If         string       // tunnel interface
	Addr4      netip.Addr   // tunnel IPv4 address (anti-spoofing rule)
	Exit       bool         // full tunnel active (server permits and user wants it)
	V6         bool         // the tunnel carries IPv6 (else IPv6 is blocked while Exit)
	DNS        []netip.Addr // tunnel resolvers
	KillSwitch bool         // block traffic outside the tunnel
	AllowLAN   bool         // keep the local network reachable
	// Endpoints are the server addresses; they stay outside the tunnel (macOS/Windows).
	Endpoints []netip.Addr
	// LUID identifies the Wintun adapter (Windows only).
	LUID uint64
}

var ifRe = regexp.MustCompile(`^[a-z][a-z0-9]{0,14}$`)

// Validate rejects values that must never reach a command line.
func (p Plan) Validate() error {
	if !ifRe.MatchString(p.If) {
		return errors.New("netcfg: invalid interface name")
	}
	for _, d := range p.DNS {
		if !d.IsValid() || d.Zone() != "" {
			return errors.New("netcfg: invalid DNS address")
		}
	}
	for _, d := range p.Endpoints {
		if !d.IsValid() || d.Zone() != "" {
			return errors.New("netcfg: invalid endpoint address")
		}
	}
	return nil
}
