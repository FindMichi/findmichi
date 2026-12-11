// SPDX-License-Identifier: AGPL-3.0-only
package exit

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Resolver forwards client DNS queries to the server's own resolver and removes answers
// that point into blocked ranges (DNS rebinding; it also hides internal container names).
type Resolver struct {
	Upstream string // host:port
	Allowed  func(netip.Addr) bool
}

// SystemUpstream returns the first nameserver of resolv.conf (e.g. Docker's 127.0.0.11).
func SystemUpstream(path string) string {
	f, err := os.Open(path) // #nosec G304 -- fixed system path
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 2 && fs[0] == "nameserver" {
			if a, err := netip.ParseAddr(fs[1]); err == nil {
				return net.JoinHostPort(a.String(), "53")
			}
		}
	}
	return ""
}

var errBadQuery = errors.New("dns: bad query")

// Answer forwards one query and returns the filtered response.
func (r *Resolver) Answer(ctx context.Context, q []byte) ([]byte, error) {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil || h.Response || len(q) > 4096 {
		return nil, errBadQuery
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 {
		return nil, errBadQuery
	}
	if r.Upstream == "" {
		return servfail(h, qs[0])
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := d.DialContext(ctx, "udp", r.Upstream)
	if err != nil {
		return servfail(h, qs[0])
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if _, err := c.Write(q); err != nil {
		return servfail(h, qs[0])
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return servfail(h, qs[0])
		}
		var rp dnsmessage.Parser
		rh, err := rp.Start(buf[:n])
		if err != nil || !rh.Response || rh.ID != h.ID {
			continue // not our answer
		}
		return r.filter(buf[:n])
	}
}

func servfail(h dnsmessage.Header, q dnsmessage.Question) ([]byte, error) {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: h.RecursionDesired,
		RecursionAvailable: true, RCode: dnsmessage.RCodeServerFailure}, Questions: []dnsmessage.Question{q}}
	return m.Pack()
}

// filter drops A/AAAA records whose address is blocked by the exit policy.
func (r *Resolver) filter(b []byte) ([]byte, error) {
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		return nil, err
	}
	keep := func(rs []dnsmessage.Resource) []dnsmessage.Resource {
		out := rs[:0]
		for _, rr := range rs {
			switch v := rr.Body.(type) {
			case *dnsmessage.AResource:
				if !r.Allowed(netip.AddrFrom4(v.A)) {
					continue
				}
			case *dnsmessage.AAAAResource:
				if !r.Allowed(netip.AddrFrom16(v.AAAA).Unmap()) {
					continue
				}
			}
			out = append(out, rr)
		}
		return out
	}
	m.Answers, m.Additionals = keep(m.Answers), keep(m.Additionals)
	return m.Pack()
}
