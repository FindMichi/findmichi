// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// markedDialer dials the server. On Linux its sockets carry netcfg.Mark, so tunnel
// traffic itself never enters the tunnel routes and passes the kill switch; macOS and
// Windows use host routes and firewall exceptions for the cached server addresses. Server names are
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
	d := net.Dialer{Timeout: 15 * time.Second, Control: markControl}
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
