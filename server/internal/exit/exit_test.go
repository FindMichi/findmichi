// SPDX-License-Identifier: AGPL-3.0-only
package exit

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func newTest(t *testing.T, allowed func(netip.Addr, uint16) bool) *Exit {
	t.Helper()
	x, err := New(Options{Gateway4: netip.MustParseAddr("10.88.0.1"), Gateway6: netip.MustParseAddr("fd00:1::1"),
		Allowed: allowed, Virtual: []netip.Prefix{netip.MustParsePrefix("10.88.0.0/16"), netip.MustParsePrefix("fd00:1::/64")},
		Deliver: func(netip.Addr, []byte) {}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(x.Close)
	return x
}

func TestPermittedFixedRules(t *testing.T) {
	x := newTest(t, func(netip.Addr, uint16) bool { return true }) // even a permissive policy...
	for _, d := range []string{"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "224.0.0.1", "10.88.0.5", "fd00:1::9", "0.0.0.0", "::ffff:127.0.0.1"} {
		if x.permitted(netip.MustParseAddr(d), 80) {
			t.Errorf("%s must never be reachable through the exit", d)
		}
	}
	if !x.permitted(netip.MustParseAddr("93.184.216.34"), 443) {
		t.Error("public address refused")
	}
	if x.permitted(netip.MustParseAddr("93.184.216.34"), 0) {
		t.Error("port 0 accepted")
	}
}

func TestPolicyConsulted(t *testing.T) {
	x := newTest(t, func(a netip.Addr, p uint16) bool { return p != 25 && a != netip.MustParseAddr("172.17.0.2") })
	if x.permitted(netip.MustParseAddr("93.184.216.34"), 25) || x.permitted(netip.MustParseAddr("::ffff:172.17.0.2"), 80) {
		t.Error("policy not applied (ports or mapped addresses)")
	}
}

func TestFlowLimits(t *testing.T) {
	x := newTest(t, func(netip.Addr, uint16) bool { return true })
	x.o.MaxFlowsPerSrc = 2
	src := netip.MustParseAddr("10.88.0.2")
	a, b := x.acquire(src), x.acquire(src)
	if a == nil || b == nil || x.acquire(src) != nil {
		t.Fatal("per-source limit not enforced")
	}
	x.release(src, a)
	if x.acquire(src) == nil {
		t.Fatal("released slot not reusable")
	}
	x.DropSource(src)
	if x.Flows() != 0 {
		t.Fatal("DropSource left flows")
	}
}

func TestInjectRejectsGarbage(t *testing.T) {
	x := newTest(t, func(netip.Addr, uint16) bool { return true })
	for _, p := range [][]byte{nil, {0x45}, make([]byte, 19), append([]byte{0x60}, make([]byte, 10)...), make([]byte, 70000)} {
		x.Inject(p) // must not panic
	}
}

func TestDNSFilter(t *testing.T) {
	up, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		buf := make([]byte, 1500)
		n, addr, err := up.ReadFrom(buf)
		if err != nil {
			return
		}
		var m dnsmessage.Message
		_ = m.Unpack(buf[:n])
		m.Header.Response = true
		q := m.Questions[0]
		h := dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}
		m.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.AResource{A: [4]byte{172, 17, 0, 2}}}, {Header: h, Body: &dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}}}}
		out, _ := m.Pack()
		_, _ = up.WriteTo(out, addr)
	}()
	r := &Resolver{Upstream: up.LocalAddr().String(), Allowed: func(a netip.Addr) bool { return !a.IsPrivate() }}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("x.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	qb, _ := q.Pack()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ab, err := r.Answer(ctx, qb)
	if err != nil {
		t.Fatal(err)
	}
	var a dnsmessage.Message
	if err := a.Unpack(ab); err != nil || len(a.Answers) != 1 || a.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{93, 184, 216, 34} {
		t.Fatalf("private answer not removed: %+v", a.Answers)
	}
	if _, err := r.Answer(ctx, []byte{1, 2, 3}); err == nil {
		t.Fatal("garbage query accepted")
	}
}

func TestSpliceHalfCloseEnds(t *testing.T) {
	a1, a2 := net.Pipe()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, _ = c.Write([]byte("hi"))
			_ = c.Close()
		}
	}()
	b, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	fin := make(chan struct{})
	go func() { splice(a1, b, 5*time.Second); close(fin) }()
	buf := make([]byte, 2)
	_, _ = a2.Read(buf)
	_ = a2.Close()
	select {
	case <-fin:
	case <-time.After(3 * time.Second):
		t.Fatal("splice did not finish after both sides closed")
	}
}
