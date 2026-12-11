// SPDX-License-Identifier: AGPL-3.0-only
package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ClientIP returns the real client address. X-Forwarded-For is honoured only when the
// direct peer is a trusted proxy; the right-most untrusted hop is used.
func ClientIP(r *http.Request, trusted []*net.IPNet) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil || !inNets(ip, trusted) {
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		h := net.ParseIP(strings.TrimSpace(hops[i]))
		if h == nil {
			break
		}
		if !inNets(h, trusted) {
			return h.String()
		}
	}
	return host
}

func inNets(ip net.IP, nets []*net.IPNet) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// privateRanges are never reachable through the exit (anti-SSRF), unless allow-listed.
// IPv4-mapped IPv6 (::ffff:0:0/96) is deliberately absent: Go's IPNet.Contains maps that
// prefix onto a zero IPv4 mask, which would match every address. Mapped addresses are
// normalised to IPv4 by inNets and checked against the IPv4 ranges instead.
var privateRanges, _ = ParseCIDRs("0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12," +
	"192.0.0.0/24,192.0.2.0/24,192.88.99.0/24,192.168.0.0/16,198.18.0.0/15,198.51.100.0/24,203.0.113.0/24,224.0.0.0/4,240.0.0.0/4," +
	"::/128,::1/128,64:ff9b::/96,64:ff9b:1::/48,100::/64,2001:db8::/32,2002::/16,fc00::/7,fe80::/10,ff00::/8")

// Egress decides which destinations the exit may reach.
type Egress struct {
	Block       []*net.IPNet
	Allow       []*net.IPNet
	BlockPorts  map[int]bool
	Resolver    *net.Resolver
	DialTimeout time.Duration
}

// ErrBlocked is returned for forbidden destinations.
var ErrBlocked = errors.New("destination not allowed")

// NewEgress builds the policy: private ranges, the host's own interface networks
// (Docker networks), the instance's own public addresses and admin extras.
func NewEgress(c *Config, ownHosts ...string) *Egress {
	e := &Egress{BlockPorts: c.BlockPorts, Allow: c.ExitAllow, Resolver: net.DefaultResolver, DialTimeout: 10 * time.Second}
	if c.BlockPrivate {
		e.Block = append(e.Block, privateRanges...)
	}
	e.Block = append(e.Block, c.BlockExtra...)
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				e.Block = append(e.Block, &net.IPNet{IP: n.IP.Mask(n.Mask), Mask: n.Mask})
			}
		}
	}
	for _, h := range ownHosts {
		if h == "" {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		ips, _ := net.DefaultResolver.LookupIPAddr(ctx, h)
		cancel()
		for _, ip := range ips {
			e.Block = append(e.Block, &net.IPNet{IP: ip.IP, Mask: net.CIDRMask(len(ip.IP)*8, len(ip.IP)*8)})
		}
	}
	return e
}

// Allowed reports whether ip may be reached.
func (e *Egress) Allowed(ip net.IP) bool {
	if inNets(ip, e.Allow) {
		return true
	}
	return !inNets(ip, e.Block)
}

// Dial resolves host, rejects the destination if ANY resolved address is blocked
// (defeats DNS rebinding / mixed answers) and dials a checked address directly.
func (e *Egress) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, ps, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, ErrBlocked
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port < 1 || port > 65535 || e.BlockPorts[port] {
		return nil, ErrBlocked
	}
	var ips []net.IP
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		ips = []net.IP{ip}
	} else {
		if len(host) > 253 || strings.HasSuffix(strings.ToLower(host), ".invalid") {
			return nil, ErrBlocked
		}
		ia, err := e.Resolver.LookupIPAddr(ctx, host)
		if err != nil || len(ia) == 0 {
			return nil, errors.New("resolve failed")
		}
		for _, a := range ia {
			ips = append(ips, a.IP)
		}
	}
	for _, ip := range ips {
		if !e.Allowed(ip) {
			return nil, ErrBlocked
		}
	}
	d := net.Dialer{Timeout: e.DialTimeout}
	var last error
	for _, ip := range ips {
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), ps))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}
