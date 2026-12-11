// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/findmichi/findmichi/client/internal/netcfg"
)

// markedDialer dials the server with sockets carrying netcfg.Mark, so tunnel traffic
// itself never enters the tunnel routes and passes the kill switch. Server names are
// resolved before the tunnel changes DNS and the addresses are cached.
type markedDialer struct {
	mu    sync.Mutex
	cache map[string][]string
}

func (m *markedDialer) resolve(ctx context.Context, host string) ([]string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []string{host}, nil
	}
	m.mu.Lock()
	ips := m.cache[host]
	m.mu.Unlock()
	if len(ips) > 0 {
		return ips, nil
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(rctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, errors.New("cannot resolve " + host)
	}
	m.mu.Lock()
	m.cache[host] = addrs
	m.mu.Unlock()
	return addrs, nil
}

// Warm resolves host now (before DNS is redirected into the tunnel).
func (m *markedDialer) Warm(host string) error {
	_, err := m.resolve(context.Background(), host)
	return err
}

func (m *markedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := m.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 15 * time.Second, Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, netcfg.Mark) // #nosec G115 -- fd from the runtime
		}); err != nil {
			return err
		}
		return serr
	}}
	var last error
	for _, ip := range ips {
		c, err := d.DialContext(ctx, network, net.JoinHostPort(ip, port))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}
