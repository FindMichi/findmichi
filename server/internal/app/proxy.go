// SPDX-License-Identifier: AGPL-3.0-only
package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/findmichi/findmichi/server/internal/auth"
)

// CheckHost is answered by the proxy itself so the extension can verify the tunnel
// without contacting any third-party service. The .invalid TLD never resolves.
const CheckHost = "check.findmichi.invalid"

type device struct {
	id         int64
	name       string
	username   string
	secretHash string
	exit       atomic.Bool
	up, down   atomic.Int64
	lastSeen   atomic.Int64
	mu         sync.Mutex
	conns      map[io.Closer]struct{}
}

// Registry is the in-memory view of active devices used by the proxy hot path.
type Registry struct {
	mu   sync.RWMutex
	byU  map[string]*device
	byID map[int64]*device
}

func newRegistry() *Registry { return &Registry{byU: map[string]*device{}, byID: map[int64]*device{}} }

func (r *Registry) put(id int64, name, user, hash string, exit bool) {
	d := &device{id: id, name: name, username: user, secretHash: hash, conns: map[io.Closer]struct{}{}}
	d.exit.Store(exit)
	r.mu.Lock()
	r.byU[user], r.byID[id] = d, d
	r.mu.Unlock()
}

func (r *Registry) setExit(id int64, v bool) {
	r.mu.RLock()
	d := r.byID[id]
	r.mu.RUnlock()
	if d != nil {
		d.exit.Store(v)
	}
}

// revoke removes a device and closes its live connections.
func (r *Registry) revoke(id int64) {
	r.mu.Lock()
	d := r.byID[id]
	if d != nil {
		delete(r.byID, id)
		delete(r.byU, d.username)
	}
	r.mu.Unlock()
	if d != nil {
		d.mu.Lock()
		for c := range d.conns {
			_ = c.Close()
		}
		d.mu.Unlock()
	}
}

// check validates device credentials in constant time (secrets are 256-bit random,
// stored as SHA-256).
func (r *Registry) check(user, pass string) *device {
	r.mu.RLock()
	d := r.byU[user]
	r.mu.RUnlock()
	h := auth.HashToken(pass)
	if d == nil {
		auth.Equal(h, "0000000000000000000000000000000000000000000000000000000000000000")
		return nil
	}
	if !auth.Equal(h, d.secretHash) {
		return nil
	}
	return d
}

func (r *Registry) all() []*device {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*device, 0, len(r.byID))
	for _, d := range r.byID {
		out = append(out, d)
	}
	return out
}

func basicCreds(h string) (string, string, bool) {
	const p = "Basic "
	if len(h) < len(p) || !strings.EqualFold(h[:len(p)], p) {
		return "", "", false
	}
	b, err := base64.StdEncoding.DecodeString(h[len(p):])
	if err != nil {
		return "", "", false
	}
	u, pw, ok := strings.Cut(string(b), ":")
	return u, pw, ok
}

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// ProxyHandler serves CONNECT (HTTP/1.1 and HTTP/2) and absolute-form http:// requests.
func (a *App) ProxyHandler() http.Handler {
	tr := &http.Transport{DialContext: a.egress.Dial, Proxy: nil, MaxIdleConns: 64, IdleConnTimeout: 60 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second, ForceAttemptHTTP2: false}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Without PROXY protocol every connection appears to come from the reverse proxy,
		// so per-IP limits would throttle all users together: only apply them with real IPs.
		ip := ClientIP(r, a.cfg.Trusted)
		perIP := a.cfg.ProxyProtocol || !InNets(net.ParseIP(ip), a.cfg.Trusted)
		if perIP && !a.proxyLim.allow(ip) {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		u, p, ok := basicCreds(r.Header.Get("Proxy-Authorization"))
		d := (*device)(nil)
		if ok {
			d = a.reg.check(u, p)
		}
		if d == nil {
			if ok && perIP {
				a.proxyLim.penalize(ip)
			}
			w.Header().Set("Proxy-Authenticate", `Basic realm="FindMichi"`)
			http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
			return
		}
		d.lastSeen.Store(time.Now().Unix())
		if r.Method != http.MethodConnect && r.ProtoMajor == 2 && !r.URL.IsAbs() {
			// HTTP/2 proxies receive plain-http requests as :scheme/:authority/:path, so the
			// absolute URL has to be rebuilt (https always arrives as CONNECT).
			u := *r.URL
			u.Scheme, u.Host = "http", r.Host
			r.URL = &u
		}
		if r.Method != http.MethodConnect && r.URL.Hostname() == CheckHost {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "device": d.name, "exit": d.exit.Load(), "server": a.cfg.PublicURL.Host})
			return
		}
		if !d.exit.Load() {
			http.Error(w, "internet exit is not allowed for this device", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodConnect {
			a.connect(w, r, d)
			return
		}
		if !r.URL.IsAbs() || r.URL.Scheme != "http" {
			http.Error(w, "bad proxy request", http.StatusBadRequest)
			return
		}
		out := r.Clone(r.Context())
		out.RequestURI = ""
		for _, h := range hopHeaders {
			out.Header.Del(h)
		}
		resp, err := tr.RoundTrip(out)
		if err != nil {
			code := http.StatusBadGateway
			if err == ErrBlocked || strings.Contains(err.Error(), ErrBlocked.Error()) {
				code = http.StatusForbidden
			}
			http.Error(w, http.StatusText(code), code)
			return
		}
		defer resp.Body.Close()
		for _, h := range hopHeaders {
			resp.Header.Del(h)
		}
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		n, _ := io.Copy(w, resp.Body)
		d.down.Add(n)
	})
}

type countWriter struct {
	w http.ResponseWriter
	f http.Flusher
}

func (c countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.f.Flush()
	return n, err
}

func (a *App) connect(w http.ResponseWriter, r *http.Request, d *device) {
	host := r.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		http.Error(w, "bad target", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	up, err := a.egress.Dial(ctx, "tcp", host)
	cancel()
	if err != nil {
		code := http.StatusBadGateway
		if err == ErrBlocked {
			code = http.StatusForbidden
		}
		http.Error(w, http.StatusText(code), code)
		return
	}
	d.mu.Lock()
	d.conns[up] = struct{}{}
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		delete(d.conns, up)
		d.mu.Unlock()
		_ = up.Close()
	}()
	if r.ProtoMajor == 1 {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "unsupported", http.StatusInternalServerError)
			return
		}
		cl, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer cl.Close()
		_, _ = cl.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		var down io.Reader = buf.Reader
		splice(d, io.MultiReader(down, cl), cl, up, func() { _ = cl.Close() })
		return
	}
	// HTTP/2 CONNECT: the request body is the upstream stream, the response the downstream.
	fl, ok := w.(http.Flusher)
	if !ok {
		return
	}
	w.WriteHeader(http.StatusOK)
	fl.Flush()
	splice(d, r.Body, countWriter{w, fl}, up, func() { _ = r.Body.Close() })
}

func splice(d *device, fromClient io.Reader, toClient io.Writer, up net.Conn, closeClient func()) {
	done := make(chan struct{}, 2)
	go func() {
		n, _ := io.Copy(up, fromClient)
		d.up.Add(n)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		n, _ := io.Copy(toClient, up)
		d.down.Add(n)
		done <- struct{}{}
	}()
	<-done
	// one direction finished: give the other a short grace period, then tear down both sides
	_ = up.SetDeadline(time.Now().Add(5 * time.Second))
	t := time.AfterFunc(5*time.Second, closeClient)
	defer t.Stop()
	select {
	case <-done:
	case <-time.After(6 * time.Second):
	}
	_ = up.Close()
	closeClient()
}

// flushStats persists traffic counters and last-seen (connection metadata only).
func (a *App) flushStats() {
	for _, d := range a.reg.all() {
		up, down, ls := d.up.Swap(0), d.down.Swap(0), d.lastSeen.Load()
		if up == 0 && down == 0 && ls == 0 {
			continue
		}
		if _, err := a.db.Exec(`UPDATE devices SET bytes_up=bytes_up+?, bytes_down=bytes_down+?, last_seen=MAX(last_seen,?) WHERE id=?`, up, down, ls, d.id); err != nil {
			d.up.Add(up)
			d.down.Add(down)
		}
	}
}

// ---------- simple per-key rate limiter ----------

type limiter struct {
	mu    sync.Mutex
	rate  float64 // tokens per second
	burst float64
	m     map[string]*bucket
}
type bucket struct {
	tok  float64
	last time.Time
}

func newLimiter(perMin, burst int) *limiter {
	return &limiter{rate: float64(perMin) / 60, burst: float64(burst), m: map[string]*bucket{}}
}

func (l *limiter) take(k string, n float64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b := l.m[k]
	if b == nil {
		if len(l.m) > 100000 {
			l.m = map[string]*bucket{}
		}
		b = &bucket{tok: l.burst, last: now}
		l.m[k] = b
	}
	b.tok = min(l.burst, b.tok+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tok < n {
		return false
	}
	b.tok -= n
	return true
}

func (l *limiter) allow(k string) bool { return l.take(k, 1) }
func (l *limiter) penalize(k string)   { l.take(k, 20) }
