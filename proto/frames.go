// SPDX-License-Identifier: Apache-2.0
package proto

import (
	"encoding/json"
	"errors"
	"net/netip"
)

// Inner frame kinds (inside encrypted transport packets).
const (
	FrameIP        = 1
	FrameConfig    = 2
	FrameKeepalive = 3
)

// MTU of the virtual interface (leaves room for UDP/WS, IP and protocol overhead).
const MTU = 1280

// Peer is a device visible to the client according to the ACL.
type Peer struct {
	Name string     `json:"name"`
	IPv4 netip.Addr `json:"ipv4"`
	IPv6 netip.Addr `json:"ipv6"`
}

// Config is pushed by the server after every handshake and on ACL changes.
type Config struct {
	Name  string       `json:"name"`
	IPv4  netip.Prefix `json:"ipv4"`
	IPv6  netip.Prefix `json:"ipv6"`
	MTU   int          `json:"mtu"`
	Peers []Peer       `json:"peers"`
	// Exit is true when the admin allows this device to use the internet exit.
	Exit bool `json:"exit,omitempty"`
	// DNS lists the tunnel resolvers (the gateway addresses) when Exit is true.
	DNS []netip.Addr `json:"dns,omitempty"`
}

// EncodeConfig returns a config frame.
func EncodeConfig(c Config) ([]byte, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return append([]byte{FrameConfig}, b...), nil
}

// DecodeConfig parses a config frame body with size limits.
func DecodeConfig(b []byte) (*Config, error) {
	if len(b) > 1<<20 {
		return nil, errors.New("proto: config too large")
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if !c.IPv4.IsValid() || !c.IPv4.Addr().Is4() || len(c.Peers) > 100000 || len(c.DNS) > 4 {
		return nil, errors.New("proto: invalid config")
	}
	return &c, nil
}

// IPAddrs extracts source and destination of a raw IPv4/IPv6 packet.
func IPAddrs(p []byte) (src, dst netip.Addr, ok bool) {
	if len(p) < 1 {
		return
	}
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 || int(p[0]&0x0f)*4 < 20 {
			return
		}
		src, _ = netip.AddrFromSlice(p[12:16])
		dst, _ = netip.AddrFromSlice(p[16:20])
		return src, dst, true
	case 6:
		if len(p) < 40 {
			return
		}
		src, _ = netip.AddrFromSlice(p[8:24])
		dst, _ = netip.AddrFromSlice(p[24:40])
		return src, dst, true
	}
	return
}
