// SPDX-License-Identifier: Apache-2.0
package engine

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/coder/websocket"

	"github.com/findmichi/findmichi/proto"
)

// Transport carries whole protocol packets.
type Transport interface {
	Send([]byte) error
	Recv() ([]byte, error)
	Close() error
	Name() string
}

type udpT struct{ c *net.UDPConn }

// DialUDP connects to the server's UDP endpoint.
func DialUDP(addr string) (Transport, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		return nil, err
	}
	return &udpT{c}, nil
}

func (u *udpT) Send(b []byte) error { _, err := u.c.Write(b); return err }
func (u *udpT) Recv() ([]byte, error) {
	buf := make([]byte, proto.MaxPacket)
	n, err := u.c.Read(buf)
	return buf[:n], err
}
func (u *udpT) Close() error { return u.c.Close() }
func (u *udpT) Name() string { return "udp" }

type wsT struct {
	c   *websocket.Conn
	ctx context.Context
	cl  context.CancelFunc
}

// DialWS connects to the TLS WebSocket fallback (normally wss://host/api/v1/tunnel on 443).
func DialWS(url string) (Transport, error) {
	ctx, cancel := context.WithCancel(context.Background())
	dctx, dcancel := context.WithTimeout(ctx, 15*time.Second)
	defer dcancel()
	hc := &http.Client{Timeout: 15 * time.Second}
	c, resp, err := websocket.Dial(dctx, url, &websocket.DialOptions{HTTPClient: hc})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		cancel()
		return nil, err
	}
	c.SetReadLimit(proto.MaxPacket)
	return &wsT{c: c, ctx: ctx, cl: cancel}, nil
}

func (w *wsT) Send(b []byte) error {
	ctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
	defer cancel()
	return w.c.Write(ctx, websocket.MessageBinary, b)
}
func (w *wsT) Recv() ([]byte, error) {
	for {
		t, b, err := w.c.Read(w.ctx)
		if err != nil {
			return nil, err
		}
		if t == websocket.MessageBinary {
			return b, nil
		}
	}
}
func (w *wsT) Close() error { w.cl(); return w.c.Close(websocket.StatusNormalClosure, "") }
func (w *wsT) Name() string { return "websocket" }

var errClosed = errors.New("transport closed")
