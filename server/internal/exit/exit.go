// SPDX-License-Identifier: AGPL-3.0-only

// Package exit is the internet exit for native clients. Packets from the tunnel are
// terminated in a userspace TCP/IP stack (gVisor netstack); every TCP connection and UDP
// flow is re-originated by the server process with an ordinary socket after the same
// destination policy the browser proxy uses. This is source NAT without kernel
// forwarding: the container needs no NET_ADMIN capability and no /dev/net/tun, and a
// client can never reach anything the policy forbids (private ranges, Docker networks,
// cloud metadata, loopback, the server's own addresses).
package exit

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Options configure the exit.
type Options struct {
	// Gateway4/Gateway6 are the server's addresses inside the virtual network; they
	// answer ping and serve DNS on port 53.
	Gateway4, Gateway6 netip.Addr
	// Allowed reports whether a destination may be reached (policy shared with the proxy).
	Allowed func(ip netip.Addr, port uint16) bool
	// Virtual lists the virtual prefixes; they are never reachable through the exit.
	Virtual []netip.Prefix
	// DNS answers one DNS message (UDP or TCP payload) for a client.
	DNS func(ctx context.Context, q []byte) ([]byte, error)
	// Deliver hands a packet from the internet back to the device owning dst.
	Deliver func(dst netip.Addr, pkt []byte)
	// Dial opens the outgoing connection (defaults to net.Dialer).
	Dial             func(ctx context.Context, network, addr string) (net.Conn, error)
	MTU              int
	MaxFlows         int // whole server
	MaxFlowsPerSrc   int // per client address
	TCPIdle, UDPIdle time.Duration
	Log              *slog.Logger
}

// Exit is a running exit stack.
type Exit struct {
	o      Options
	s      *stack.Stack
	ep     *channel.Endpoint
	ctx    context.Context
	cancel context.CancelFunc

	mu    sync.Mutex
	flows map[netip.Addr]map[*flow]struct{}
	total int
}

type flow struct{ closers []io.Closer }

func (f *flow) close() {
	for _, c := range f.closers {
		_ = c.Close()
	}
}

const nicID = 1

// New starts the exit.
func New(o Options) (*Exit, error) {
	if o.Allowed == nil || o.Deliver == nil {
		return nil, errors.New("exit: Allowed and Deliver are required")
	}
	if o.MTU == 0 {
		o.MTU = 1280
	}
	if o.MaxFlows == 0 {
		o.MaxFlows = 2048
	}
	if o.MaxFlowsPerSrc == 0 {
		o.MaxFlowsPerSrc = 512
	}
	if o.TCPIdle == 0 {
		o.TCPIdle = 30 * time.Minute
	}
	if o.UDPIdle == 0 {
		o.UDPIdle = 2 * time.Minute
	}
	if o.Dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		o.Dial = d.DialContext
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
	})
	ep := channel.New(1024, uint32(o.MTU), "") // #nosec G115 -- MTU is a small constant
	if err := s.CreateNIC(nicID, ep); err != nil {
		return nil, errors.New("exit: create nic: " + err.String())
	}
	_ = s.SetPromiscuousMode(nicID, true)
	_ = s.SetSpoofing(nicID, true)
	for _, g := range []netip.Addr{o.Gateway4, o.Gateway6} {
		if !g.IsValid() {
			continue
		}
		pn := ipv4.ProtocolNumber
		if g.Is6() {
			pn = ipv6.ProtocolNumber
		}
		_ = s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{Protocol: pn, AddressWithPrefix: netip.PrefixFrom(g, g.BitLen())}, stack.AddressProperties{})
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}, {Destination: header.IPv6EmptySubnet, NIC: nicID}})
	// Modest buffers: the instance may run with 256 MiB of memory.
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: 64 << 10, Max: 512 << 10}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: 64 << 10, Max: 512 << 10}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcv)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &snd)
	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	ctx, cancel := context.WithCancel(context.Background())
	x := &Exit{o: o, s: s, ep: ep, ctx: ctx, cancel: cancel, flows: map[netip.Addr]map[*flow]struct{}{}}
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 256, x.onTCP).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, x.onUDP).HandlePacket)
	go x.outLoop()
	return x, nil
}

// Close stops the exit and all flows.
func (x *Exit) Close() {
	x.cancel()
	x.mu.Lock()
	for _, m := range x.flows {
		for f := range m {
			f.close()
		}
	}
	x.flows = map[netip.Addr]map[*flow]struct{}{}
	x.mu.Unlock()
	x.ep.Close()
	x.s.Close()
}

// Flows returns the number of open flows.
func (x *Exit) Flows() int { x.mu.Lock(); defer x.mu.Unlock(); return x.total }

// DropSource closes every flow of a client address (exit permission revoked).
func (x *Exit) DropSource(src netip.Addr) {
	x.mu.Lock()
	m := x.flows[src]
	delete(x.flows, src)
	x.total -= len(m)
	x.mu.Unlock()
	for f := range m {
		f.close()
	}
}

func (x *Exit) acquire(src netip.Addr) *flow {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.total >= x.o.MaxFlows || len(x.flows[src]) >= x.o.MaxFlowsPerSrc {
		return nil
	}
	f := &flow{}
	if x.flows[src] == nil {
		x.flows[src] = map[*flow]struct{}{}
	}
	x.flows[src][f] = struct{}{}
	x.total++
	return f
}

func (x *Exit) release(src netip.Addr, f *flow) {
	x.mu.Lock()
	if m := x.flows[src]; m != nil {
		if _, ok := m[f]; ok {
			delete(m, f)
			x.total--
			if len(m) == 0 {
				delete(x.flows, src)
			}
		}
	}
	x.mu.Unlock()
	f.close()
}

func (x *Exit) isGateway(a netip.Addr) bool {
	return a.IsValid() && (a == x.o.Gateway4 || a == x.o.Gateway6)
}

// permitted applies the destination policy plus the fixed rules of the exit.
func (x *Exit) permitted(dst netip.Addr, port uint16) bool {
	dst = dst.Unmap()
	if !dst.IsValid() || dst.IsLoopback() || dst.IsLinkLocalUnicast() || dst.IsMulticast() || dst.IsUnspecified() || port == 0 {
		return false
	}
	for _, p := range x.o.Virtual {
		if p.Contains(dst) {
			return false
		}
	}
	return x.o.Allowed(dst, port)
}

// Inject feeds one IP packet from an exit-permitted client into the stack. The caller
// has already checked the source address (anti-spoofing) and the exit permission.
func (x *Exit) Inject(pkt []byte) {
	if len(pkt) < 20 || len(pkt) > x.o.MTU+64 {
		return
	}
	var pn tcpip.NetworkProtocolNumber
	var dst netip.Addr
	var l4 byte
	switch pkt[0] >> 4 {
	case 4:
		h := header.IPv4(pkt)
		if !h.IsValid(len(pkt)) {
			return
		}
		pn, dst, l4 = ipv4.ProtocolNumber, h.DestinationAddress(), h.Protocol()
	case 6:
		h := header.IPv6(pkt)
		if !h.IsValid(len(pkt)) {
			return
		}
		pn, dst, l4 = ipv6.ProtocolNumber, h.DestinationAddress(), h.NextHeader()
	default:
		return
	}
	// ICMP is answered only for the gateway addresses (ping the server); in promiscuous
	// mode the stack would otherwise answer echo requests for every address.
	if (l4 == uint8(header.ICMPv4ProtocolNumber) || l4 == uint8(header.ICMPv6ProtocolNumber)) && !x.isGateway(dst) {
		return
	}
	if l4 != uint8(header.TCPProtocolNumber) && l4 != uint8(header.UDPProtocolNumber) &&
		l4 != uint8(header.ICMPv4ProtocolNumber) && l4 != uint8(header.ICMPv6ProtocolNumber) {
		return
	}
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), pkt...))})
	x.ep.InjectInbound(pn, pb)
	pb.DecRef()
}

func (x *Exit) outLoop() {
	for {
		pb := x.ep.ReadContext(x.ctx)
		if pb == nil {
			return
		}
		v := pb.ToView()
		b := append([]byte(nil), v.AsSlice()...)
		v.Release()
		pb.DecRef()
		if len(b) < 20 {
			continue
		}
		var dst netip.Addr
		if b[0]>>4 == 4 {
			dst = header.IPv4(b).DestinationAddress()
		} else if len(b) >= 40 {
			dst = header.IPv6(b).DestinationAddress()
		}
		if dst.IsValid() {
			x.o.Deliver(dst, b)
		}
	}
}

// splice copies both directions until both are finished, an error occurs or no data
// moved for the idle period. A clean EOF is passed on as a half close.
func splice(a, b net.Conn, idle time.Duration) {
	var once sync.Once
	done := func() { once.Do(func() { _ = a.Close(); _ = b.Close() }) }
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 32<<10)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idle))
			n, err := src.Read(buf)
			if n > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					done()
					return
				}
			}
			if err != nil {
				if tc, ok := dst.(interface{ CloseWrite() error }); ok && errors.Is(err, io.EOF) {
					_ = tc.CloseWrite() // half close; the other direction may continue
					return
				}
				done()
				return
			}
		}
	}
	wg.Add(2)
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	done()
}

func (x *Exit) onTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	dst, src, port := id.Local.Addr(), id.Remote.Addr(), id.Local.Port()
	dns := x.isGateway(dst) && port == 53 && x.o.DNS != nil
	if !dns && !x.permitted(dst, port) {
		r.Complete(true)
		return
	}
	f := x.acquire(src)
	if f == nil {
		r.Complete(true)
		return
	}
	go func() {
		var out net.Conn
		if !dns {
			ctx, cancel := context.WithTimeout(x.ctx, 10*time.Second)
			c, err := x.o.Dial(ctx, "tcp", net.JoinHostPort(dst.Unmap().String(), strconv.Itoa(int(port))))
			cancel()
			if err != nil {
				r.Complete(true)
				x.release(src, f)
				return
			}
			out = c
		}
		var wq waiter.Queue
		ep, terr := r.CreateEndpoint(&wq)
		if terr != nil {
			r.Complete(true)
			if out != nil {
				_ = out.Close()
			}
			x.release(src, f)
			return
		}
		r.Complete(false)
		in := gonet.NewTCPConn(&wq, ep)
		x.mu.Lock()
		f.closers = append(f.closers, in)
		if out != nil {
			f.closers = append(f.closers, out)
		}
		x.mu.Unlock()
		defer x.release(src, f)
		if dns {
			x.serveDNSTCP(in)
			return
		}
		splice(in, out, x.o.TCPIdle)
	}()
}

// serveDNSTCP answers length-prefixed DNS messages (RFC 7766) on one connection.
func (x *Exit) serveDNSTCP(c net.Conn) {
	defer c.Close()
	for i := 0; i < 100; i++ {
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		n := int(l[0])<<8 | int(l[1])
		if n < 12 {
			return
		}
		q := make([]byte, n)
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(x.ctx, 5*time.Second)
		a, err := x.o.DNS(ctx, q)
		cancel()
		if err != nil || len(a) > 65535 {
			return
		}
		var l2 [2]byte
		binary.BigEndian.PutUint16(l2[:], uint16(len(a))) // #nosec G115 -- len(a) <= 65535 checked above
		if _, err := c.Write(append(l2[:], a...)); err != nil {
			return
		}
	}
}

func (x *Exit) onUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dst, src, port := id.Local.Addr(), id.Remote.Addr(), id.Local.Port()
	dns := x.isGateway(dst) && port == 53 && x.o.DNS != nil
	if !dns && !x.permitted(dst, port) {
		return true // handled: dropped silently
	}
	f := x.acquire(src)
	if f == nil {
		return true
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		x.release(src, f)
		return true
	}
	in := gonet.NewUDPConn(&wq, ep)
	x.mu.Lock()
	f.closers = append(f.closers, in)
	x.mu.Unlock()
	if dns {
		go func() {
			defer x.release(src, f)
			buf := make([]byte, 4096)
			for {
				_ = in.SetReadDeadline(time.Now().Add(30 * time.Second))
				n, err := in.Read(buf)
				if err != nil {
					return
				}
				ctx, cancel := context.WithTimeout(x.ctx, 5*time.Second)
				a, err := x.o.DNS(ctx, append([]byte(nil), buf[:n]...))
				cancel()
				if err == nil {
					_, _ = in.Write(a)
				}
			}
		}()
		return true
	}
	go func() {
		defer x.release(src, f)
		ctx, cancel := context.WithTimeout(x.ctx, 10*time.Second)
		out, err := x.o.Dial(ctx, "udp", net.JoinHostPort(dst.Unmap().String(), strconv.Itoa(int(port))))
		cancel()
		if err != nil {
			return
		}
		x.mu.Lock()
		f.closers = append(f.closers, out)
		x.mu.Unlock()
		splice(in, out, x.o.UDPIdle)
	}()
	return true
}
