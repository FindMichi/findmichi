// SPDX-License-Identifier: AGPL-3.0-only

// Package tunnel is the server side of the native client protocol: handshakes, sessions,
// ACL-filtered peer lists and relaying of IP packets between enrolled devices.
package tunnel

import (
	"crypto/rand"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/findmichi/findmichi/proto"
)

// Device is an enrolled native device.
type Device struct {
	ID     int64
	Name   string
	Pub    [32]byte
	IPv4   netip.Addr
	IPv6   netip.Addr
	Groups map[int64]bool
	// Exit is the admin permission for the internet exit.
	Exit bool
}

// Visible reports whether two devices may see each other: they must share an ACL group.
func Visible(a, b *Device) bool {
	if a == nil || b == nil || a.ID == b.ID {
		return false
	}
	for g := range a.Groups {
		if b.Groups[g] {
			return true
		}
	}
	return false
}

// Exiter is the internet exit (see package exit).
type Exiter interface {
	Inject(pkt []byte)
	DropSource(src netip.Addr)
}

// Gateways are the server's own addresses inside the virtual network (first host).
func (h *Hub) Gateways() (netip.Addr, netip.Addr) {
	g4 := h.prefix4.Masked().Addr().Next()
	var g6 netip.Addr
	if h.prefix6.IsValid() {
		g6 = h.prefix6.Masked().Addr().Next()
	}
	return g4, g6
}

// Sender writes one packet back to where a peer was last authenticated from.
type Sender func([]byte) error

type peer struct {
	dev     *Device
	cur     *proto.Session
	prev    *proto.Session
	send    Sender
	addr    string
	cfgSent bool
}

// Hub holds all live state. Methods are safe for concurrent use.
type Hub struct {
	resp    *proto.Responder
	log     *slog.Logger
	prefix4 netip.Prefix
	prefix6 netip.Prefix
	// Banned and Fail connect the handshake path to the panel's ban ladder (by client IP).
	Banned func(ip string) bool
	Fail   func(ip string)
	Now    func() time.Time
	// Exit receives packets for destinations outside the virtual network (nil: no exit).
	Exit Exiter

	mu     sync.Mutex
	byPub  map[[32]byte]*Device
	byIP   map[netip.Addr]*Device
	peers  map[int64]*peer
	byIdx  map[uint32]*peer
	lastTS map[int64][]byte
}

// New creates a hub for the server static key.
func New(static proto.Keypair, p4, p6 netip.Prefix, log *slog.Logger) *Hub {
	return &Hub{resp: proto.NewResponder(static), log: log, prefix4: p4, prefix6: p6, Now: time.Now,
		Banned: func(string) bool { return false }, Fail: func(string) {},
		byPub: map[[32]byte]*Device{}, byIP: map[netip.Addr]*Device{}, peers: map[int64]*peer{}, byIdx: map[uint32]*peer{}, lastTS: map[int64][]byte{}}
}

// Load replaces the device set (after enrolment, revocation or ACL changes), drops
// sessions of removed devices and pushes fresh peer lists to connected clients.
func (h *Hub) Load(devs []*Device) {
	h.mu.Lock()
	var lost []netip.Addr
	for _, old := range h.byPub {
		keep := false
		for _, d := range devs {
			if d.ID == old.ID && d.Exit {
				keep = true
			}
		}
		if old.Exit && !keep {
			lost = append(lost, old.IPv4, old.IPv6)
		}
	}
	h.byPub, h.byIP = map[[32]byte]*Device{}, map[netip.Addr]*Device{}
	for _, d := range devs {
		h.byPub[d.Pub] = d
		h.byIP[d.IPv4] = d
		if d.IPv6.IsValid() {
			h.byIP[d.IPv6] = d
		}
	}
	for id, p := range h.peers {
		nd := h.findByID(id)
		if nd == nil {
			h.dropPeer(id)
			continue
		}
		p.dev = nd
		p.cfgSent = false
	}
	ps := make([]*peer, 0, len(h.peers))
	for _, p := range h.peers {
		ps = append(ps, p)
	}
	h.mu.Unlock()
	if h.Exit != nil {
		for _, a := range lost {
			if a.IsValid() {
				h.Exit.DropSource(a)
			}
		}
	}
	for _, p := range ps {
		h.pushConfig(p)
	}
}

func (h *Hub) findByID(id int64) *Device {
	for _, d := range h.byPub {
		if d.ID == id {
			return d
		}
	}
	return nil
}

func (h *Hub) dropPeer(id int64) {
	p := h.peers[id]
	if p == nil {
		return
	}
	for idx, q := range h.byIdx {
		if q == p {
			delete(h.byIdx, idx)
		}
	}
	delete(h.peers, id)
}

func ipOf(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func (h *Hub) newIdx() uint32 {
	var b [4]byte
	for {
		_, _ = rand.Read(b[:])
		i := binary.LittleEndian.Uint32(b[:])
		if _, used := h.byIdx[i]; i != 0 && !used {
			return i
		}
	}
}

// Handle processes one datagram from addr; replies go through send.
func (h *Hub) Handle(pkt []byte, addr string, send Sender) {
	switch proto.Type(pkt) {
	case proto.TypeInit:
		h.handleInit(pkt, addr, send)
	case proto.TypeData:
		h.handleData(pkt, addr, send)
	}
}

func (h *Hub) handleInit(pkt []byte, addr string, send Sender) {
	in, err := proto.ParseInit(pkt)
	if err != nil {
		return
	}
	ip := ipOf(addr)
	if h.Banned(ip) {
		return
	}
	reply, err := h.resp.CheckMACs(in.Raw, in.Sender, addr)
	if err == proto.ErrNeedCookie {
		_ = send(reply)
		return
	}
	if err != nil {
		return // bad mac1: silently drop, no DH performed
	}
	h.mu.Lock()
	idx := h.newIdx()
	h.mu.Unlock()
	acc, err := h.resp.Respond(in, idx)
	if err != nil {
		h.Fail(ip)
		return
	}
	var pub [32]byte
	copy(pub[:], acc.PeerStatic)
	h.mu.Lock()
	dev := h.byPub[pub]
	if dev == nil {
		h.mu.Unlock()
		h.Fail(ip) // valid handshake from a key that is not enrolled
		return
	}
	if !proto.TimestampAfter(acc.Timestamp, h.lastTS[dev.ID]) {
		h.mu.Unlock()
		return // replayed initiation
	}
	h.lastTS[dev.ID] = acc.Timestamp
	p := h.peers[dev.ID]
	if p == nil {
		p = &peer{dev: dev}
		h.peers[dev.ID] = p
	}
	if p.prev != nil {
		delete(h.byIdx, p.prev.Local)
	}
	p.prev, p.cur = p.cur, acc.Session
	p.send, p.addr, p.cfgSent = send, addr, false
	h.byIdx[idx] = p
	h.mu.Unlock()
	_ = send(acc.Reply)
}

func (h *Hub) handleData(pkt []byte, addr string, send Sender) {
	d, err := proto.ParseData(pkt)
	if err != nil {
		return
	}
	now := h.Now()
	h.mu.Lock()
	p := h.byIdx[d.Receiver]
	var s *proto.Session
	if p != nil {
		if p.cur != nil && p.cur.Local == d.Receiver {
			s = p.cur
		} else if p.prev != nil && p.prev.Local == d.Receiver {
			s = p.prev
		}
	}
	h.mu.Unlock()
	if s == nil {
		return
	}
	frame, err := s.Open(d, now)
	if err != nil || len(frame) == 0 {
		return
	}
	h.mu.Lock()
	p.send, p.addr = send, addr // roaming: authenticated packet updates the endpoint
	needCfg := !p.cfgSent && s == p.cur
	h.mu.Unlock()
	switch {
	case needCfg:
		h.pushConfig(p)
	case frame[0] == proto.FrameKeepalive:
		// answer so the client can detect a dead path even when idle
		if out, err := s.Seal([]byte{proto.FrameKeepalive}, now); err == nil {
			_ = send(out)
		}
	}
	if frame[0] == proto.FrameIP {
		h.relay(p, frame[1:], now)
	}
}

func (h *Hub) relay(from *peer, ipkt []byte, now time.Time) {
	src, dst, ok := proto.IPAddrs(ipkt)
	if !ok {
		return
	}
	h.mu.Lock()
	sd := from.dev
	if src != sd.IPv4 && src != sd.IPv6 { // anti-spoofing
		h.mu.Unlock()
		return
	}
	dd := h.byIP[dst]
	if dd == nil {
		// Not a device: internet exit (or the gateway's DNS/ping), only with admin permission.
		exit := h.Exit != nil && sd.Exit && !h.virtualNonGateway(dst)
		h.mu.Unlock()
		if exit {
			h.Exit.Inject(ipkt)
		}
		return
	}
	if !Visible(sd, dd) { // ACL: deny by default
		h.mu.Unlock()
		return
	}
	to := h.peers[dd.ID]
	var s *proto.Session
	var snd Sender
	if to != nil {
		s, snd = to.cur, to.send
	}
	h.mu.Unlock()
	if s == nil || snd == nil {
		return
	}
	out, err := s.Seal(append([]byte{proto.FrameIP}, ipkt...), now)
	if err == nil {
		_ = snd(out)
	}
}

// virtualNonGateway reports whether dst is inside the virtual network but is not the
// gateway: such packets are for absent devices and are dropped, never sent to the exit.
func (h *Hub) virtualNonGateway(dst netip.Addr) bool {
	g4, g6 := h.Gateways()
	if dst == g4 || (g6.IsValid() && dst == g6) {
		return false
	}
	return h.prefix4.Contains(dst) || (h.prefix6.IsValid() && h.prefix6.Contains(dst))
}

// Deliver sends a packet from the exit to the device that owns dst.
func (h *Hub) Deliver(dst netip.Addr, ipkt []byte) {
	h.mu.Lock()
	d := h.byIP[dst]
	var s *proto.Session
	var snd Sender
	if d != nil && d.Exit {
		if p := h.peers[d.ID]; p != nil {
			s, snd = p.cur, p.send
		}
	}
	h.mu.Unlock()
	if s == nil || snd == nil {
		return
	}
	out, err := s.Seal(append([]byte{proto.FrameIP}, ipkt...), h.Now())
	if err == nil {
		_ = snd(out)
	}
}

func (h *Hub) pushConfig(p *peer) {
	h.mu.Lock()
	d := p.dev
	cfg := proto.Config{Name: d.Name, IPv4: netip.PrefixFrom(d.IPv4, h.prefix4.Bits()), MTU: proto.MTU}
	if d.IPv6.IsValid() {
		cfg.IPv6 = netip.PrefixFrom(d.IPv6, h.prefix6.Bits())
	}
	if h.Exit != nil && d.Exit {
		g4, g6 := h.Gateways()
		cfg.Exit, cfg.DNS = true, []netip.Addr{g4}
		if g6.IsValid() && d.IPv6.IsValid() {
			cfg.DNS = append(cfg.DNS, g6)
		}
	}
	for _, o := range h.byPub {
		if Visible(d, o) {
			cfg.Peers = append(cfg.Peers, proto.Peer{Name: o.Name, IPv4: o.IPv4, IPv6: o.IPv6})
		}
	}
	s, snd := p.cur, p.send
	p.cfgSent = true
	h.mu.Unlock()
	if s == nil || snd == nil {
		return
	}
	frame, err := proto.EncodeConfig(cfg)
	if err != nil {
		return
	}
	if out, err := s.Seal(frame, h.Now()); err == nil {
		_ = snd(out)
	}
}

// Sweep drops expired sessions; call periodically.
func (h *Hub) Sweep() {
	now := h.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, p := range h.peers {
		if p.prev != nil && p.prev.Expired(now) {
			delete(h.byIdx, p.prev.Local)
			p.prev = nil
		}
		if p.cur != nil && p.cur.Expired(now) {
			delete(h.byIdx, p.cur.Local)
			p.cur = nil
		}
		if p.cur == nil && p.prev == nil {
			delete(h.peers, id)
		}
	}
}

// Online returns the IDs of devices with a live session.
func (h *Hub) Online() map[int64]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[int64]string{}
	for id, p := range h.peers {
		if p.cur != nil {
			out[id] = p.addr
		}
	}
	return out
}
