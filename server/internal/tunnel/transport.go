// SPDX-License-Identifier: AGPL-3.0-only
package tunnel

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/coder/websocket"

	"github.com/findmichi/findmichi/proto"
)

// ServeUDP reads datagrams until the connection is closed.
func (h *Hub) ServeUDP(c *net.UDPConn) error {
	buf := make([]byte, proto.MaxPacket)
	for {
		n, addr, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return err
		}
		pkt := append([]byte(nil), buf[:n]...)
		ap := addr
		h.Handle(pkt, ap.String(), func(b []byte) error { _, err := c.WriteToUDPAddrPort(b, ap); return err })
	}
}

// WSHandler is the TLS/WebSocket fallback: each binary message carries one datagram.
// clientIP returns the real client address (trusted proxy aware).
func (h *Hub) WSHandler(clientIP func(*http.Request) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The panel server's read/write timeouts must not cut long-lived tunnels.
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Time{})
		_ = rc.SetWriteDeadline(time.Time{})
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{})
		if err != nil {
			return
		}
		defer c.CloseNow()
		c.SetReadLimit(proto.MaxPacket)
		addr := net.JoinHostPort(clientIP(r), "ws")
		ctx := r.Context()
		send := func(b []byte) error {
			wctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return c.Write(wctx, websocket.MessageBinary, b)
		}
		for {
			rctx, cancel := context.WithTimeout(ctx, 2*proto.KeepaliveTimeout+10*time.Second)
			typ, b, err := c.Read(rctx)
			cancel()
			if err != nil {
				return
			}
			if typ == websocket.MessageBinary {
				h.Handle(b, addr, send)
			}
		}
	})
}
