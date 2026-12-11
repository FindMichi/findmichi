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

// DialFunc opens a connection; the client passes one that marks its sockets so they
// bypass the tunnel routes and the kill switch.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func defaultDial(d DialFunc) DialFunc {
	if d != nil {
		return d
	}
	nd := &net.Dialer{Timeout: 15 * time.Second}
	return nd.DialContext
}

// DialUDP connects to the server's UDP endpoint.
func DialUDP(addr string, dial DialFunc) (Transport, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := defaultDial(dial)(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	uc, ok := c.(*net.UDPConn)
	if !ok {
		_ = c.Close()
		return nil, errors.New("not a udp connection")
	}
	return &udpT{uc}, nil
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
func DialWS(url string, dial DialFunc) (Transport, error) {
	ctx, cancel := context.WithCancel(context.Background())
	dctx, dcancel := context.WithTimeout(ctx, 15*time.Second)
	defer dcancel()
	hc := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DialContext: defaultDial(dial), Proxy: nil,
		ForceAttemptHTTP2: false, TLSHandshakeTimeout: 15 * time.Second}}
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
