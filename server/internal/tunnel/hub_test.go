// SPDX-License-Identifier: AGPL-3.0-only
package tunnel

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/findmichi/findmichi/proto"
)

type tc struct {
	t    *testing.T
	kp   proto.Keypair
	sess *proto.Session
	mu   sync.Mutex
	in   [][]byte
	addr string
}

func (c *tc) send(b []byte) error { c.mu.Lock(); c.in = append(c.in, b); c.mu.Unlock(); return nil }

func (c *tc) take() [][]byte { c.mu.Lock(); defer c.mu.Unlock(); x := c.in; c.in = nil; return x }

func (c *tc) connect(h *Hub, server []byte) bool {
	ini, msg, _ := proto.NewInitiation(c.kp, server, 5, nil, time.Now())
	h.Handle(msg, c.addr, c.send)
	for _, b := range c.take() {
		if rp, err := proto.ParseResp(b); err == nil {
			s, err := ini.Finish(rp, c.kp.Public)
			if err == nil {
				c.sess = s
				return true
			}
		}
	}
	return false
}

// frames opens everything received and returns the plaintext frames.
func (c *tc) frames() [][]byte {
	var out [][]byte
	for _, b := range c.take() {
		if d, err := proto.ParseData(b); err == nil {
			if f, err := c.sess.Open(d, time.Now()); err == nil {
				out = append(out, f)
			}
		}
	}
	return out
}

func (c *tc) sendFrame(h *Hub, f []byte) {
	b, _ := c.sess.Seal(f, time.Now())
	h.Handle(b, c.addr, c.send)
}

func icmp(src, dst string) []byte {
	p := make([]byte, 28)
	p[0], p[9] = 0x45, 1
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	p[2], p[3] = 0, 28
	return p
}

func setup(t *testing.T) (*Hub, proto.Keypair, []*tc, *int) {
	s, _ := proto.GenerateKeypair()
	h := New(s, netip.MustParsePrefix("10.88.0.0/16"), netip.MustParsePrefix("fd00:1::/64"), nil)
	fails := 0
	h.Fail = func(string) { fails++ }
	var cs []*tc
	var devs []*Device
	groups := []map[int64]bool{{1: true}, {1: true}, {2: true}}
	for i := 0; i < 3; i++ {
		kp, _ := proto.GenerateKeypair()
		c := &tc{t: t, kp: kp, addr: "192.0.2." + string(rune('1'+i)) + ":1000"}
		d := &Device{ID: int64(i + 1), Name: "d" + string(rune('a'+i)), IPv4: netip.AddrFrom4([4]byte{10, 88, 0, byte(2 + i)}), Groups: groups[i]}
		copy(d.Pub[:], kp.Public)
		devs = append(devs, d)
		cs = append(cs, c)
	}
	h.Load(devs)
	return h, s, cs, &fails
}

func TestRelayAndACL(t *testing.T) {
	h, s, cs, _ := setup(t)
	for _, c := range cs {
		if !c.connect(h, s.Public) {
			t.Fatal("handshake failed")
		}
		c.sendFrame(h, []byte{proto.FrameKeepalive})
	}
	// config: a sees b only, c sees nobody
	for i, c := range cs {
		fr := c.frames()
		if len(fr) != 1 {
			t.Fatalf("client %d: want config, got %d frames", i, len(fr))
		}
		cfg, err := proto.DecodeConfig(fr[0][1:])
		if err != nil {
			t.Fatal(err)
		}
		want := map[int]int{0: 1, 1: 1, 2: 0}[i]
		if len(cfg.Peers) != want {
			t.Fatalf("client %d sees %d peers", i, len(cfg.Peers))
		}
		if i == 0 && cfg.Peers[0].IPv4 != netip.MustParseAddr("10.88.0.3") {
			t.Fatal("wrong peer")
		}
	}
	// idle keepalive is answered
	cs[0].sendFrame(h, []byte{proto.FrameKeepalive})
	if fr := cs[0].frames(); len(fr) != 1 || fr[0][0] != proto.FrameKeepalive {
		t.Fatal("keepalive not answered")
	}
	// a -> b delivered
	cs[0].sendFrame(h, append([]byte{proto.FrameIP}, icmp("10.88.0.2", "10.88.0.3")...))
	if fr := cs[1].frames(); len(fr) != 1 || fr[0][0] != proto.FrameIP {
		t.Fatal("relay a->b failed")
	}
	// a -> c (different group) dropped, and c -> a dropped
	cs[0].sendFrame(h, append([]byte{proto.FrameIP}, icmp("10.88.0.2", "10.88.0.4")...))
	cs[2].sendFrame(h, append([]byte{proto.FrameIP}, icmp("10.88.0.4", "10.88.0.2")...))
	if len(cs[2].frames()) != 0 || len(cs[0].frames()) != 0 {
		t.Fatal("ACL not enforced")
	}
	// spoofed source dropped
	cs[0].sendFrame(h, append([]byte{proto.FrameIP}, icmp("10.88.0.9", "10.88.0.3")...))
	if len(cs[1].frames()) != 0 {
		t.Fatal("spoofed source relayed")
	}
}

func TestUnknownKeyAndReplay(t *testing.T) {
	h, s, cs, fails := setup(t)
	kp, _ := proto.GenerateKeypair()
	x := &tc{t: t, kp: kp, addr: "198.51.100.7:1"}
	if x.connect(h, s.Public) || *fails != 1 {
		t.Fatal("unknown key accepted or not counted")
	}
	// replayed initiation is ignored
	_, msg, _ := proto.NewInitiation(cs[0].kp, s.Public, 1, nil, time.Now())
	h.Handle(msg, cs[0].addr, cs[0].send)
	if len(cs[0].take()) != 1 {
		t.Fatal("first initiation not answered")
	}
	h.Handle(msg, cs[0].addr, cs[0].send)
	if len(cs[0].take()) != 0 {
		t.Fatal("replayed initiation answered")
	}
	// banned IP gets nothing
	h.Banned = func(string) bool { return true }
	if cs[1].connect(h, s.Public) {
		t.Fatal("banned ip accepted")
	}
}

func TestRevokeDropsSession(t *testing.T) {
	h, s, cs, _ := setup(t)
	cs[0].connect(h, s.Public)
	cs[1].connect(h, s.Public)
	h.Load(nil)
	cs[0].sendFrame(h, append([]byte{proto.FrameIP}, icmp("10.88.0.2", "10.88.0.3")...))
	if len(cs[1].frames()) != 0 || len(h.Online()) != 0 {
		t.Fatal("revoked device still relays")
	}
}

func TestExitRouting(t *testing.T) {
	h := New(proto.Keypair{}, netip.MustParsePrefix("10.88.0.0/16"), netip.MustParsePrefix("fd00:1::/64"), nil)
	g4, g6 := h.Gateways()
	if g4 != netip.MustParseAddr("10.88.0.1") || g6 != netip.MustParseAddr("fd00:1::1") {
		t.Fatalf("gateways %s %s", g4, g6)
	}
	if h.virtualNonGateway(g4) || h.virtualNonGateway(g6) || h.virtualNonGateway(netip.MustParseAddr("1.1.1.1")) {
		t.Error("gateway/public must go to the exit")
	}
	if !h.virtualNonGateway(netip.MustParseAddr("10.88.3.3")) || !h.virtualNonGateway(netip.MustParseAddr("fd00:1::5")) {
		t.Error("absent virtual addresses must never reach the exit")
	}
}
