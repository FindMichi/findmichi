// SPDX-License-Identifier: Apache-2.0

// Package engine runs one client tunnel: handshake, rekeying, keepalives and the
// TUN <-> server packet loop.
package engine

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/findmichi/findmichi/proto"
)

// Settings describe how to reach the server.
type Settings struct {
	Key       proto.Keypair
	ServerPub []byte
	UDP       string // optional host:port
	WSURL     string
	Mode      string // auto | udp | ws
	Dial      DialFunc
}

// Status is reported over the control socket.
type Status struct {
	State     string       `json:"state"`
	Transport string       `json:"transport"`
	Since     time.Time    `json:"since"`
	LastRx    time.Time    `json:"last_rx"`
	Config    proto.Config `json:"config"`
	RxBytes   uint64       `json:"rx_bytes"`
	TxBytes   uint64       `json:"tx_bytes"`
	Error     string       `json:"error,omitempty"`
}

// Engine is a running client.
type Engine struct {
	s   Settings
	log *slog.Logger
	tun io.ReadWriter
	// OnConfig is called when the server pushes a (new) config.
	OnConfig func(proto.Config)

	mu     sync.Mutex
	tr     Transport
	cur    *proto.Session
	prev   *proto.Session
	ini    *proto.Initiator
	iniAt  time.Time
	cookie []byte
	st     Status
	lastTx time.Time
	done   chan struct{}
	estab  chan struct{}
}

// New creates an engine; Run starts it.
func New(s Settings, tun io.ReadWriter, log *slog.Logger) *Engine {
	return &Engine{s: s, tun: tun, log: log, done: make(chan struct{}), st: Status{State: "connecting"}}
}

// Status returns a snapshot.
func (e *Engine) Status() Status { e.mu.Lock(); defer e.mu.Unlock(); return e.st }

// Stop ends Run.
func (e *Engine) Stop() {
	select {
	case <-e.done:
	default:
		close(e.done)
	}
	e.mu.Lock()
	if e.tr != nil {
		_ = e.tr.Close()
	}
	e.mu.Unlock()
}

func randIdx() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.LittleEndian.Uint32(b[:]) | 1
}

func (e *Engine) dial(prefer string) (Transport, error) {
	if prefer == "udp" && e.s.UDP != "" {
		return DialUDP(e.s.UDP, e.s.Dial)
	}
	if e.s.WSURL == "" {
		return nil, errors.New("no websocket url configured")
	}
	return DialWS(e.s.WSURL, e.s.Dial)
}

// Run connects and keeps the tunnel up until Stop.
func (e *Engine) Run() {
	go e.tunLoop()
	prefer := "udp"
	if e.s.Mode == "ws" || e.s.UDP == "" {
		prefer = "ws"
	}
	backoff := time.Second
	for {
		select {
		case <-e.done:
			return
		default:
		}
		tr, err := e.dial(prefer)
		if err == nil {
			err = e.session(tr)
		}
		e.mu.Lock()
		e.cur, e.prev, e.tr = nil, nil, nil
		e.st.State = "reconnecting"
		if err != nil {
			e.st.Error = err.Error()
		}
		e.mu.Unlock()
		if err != nil && e.log != nil {
			e.log.Warn("tunnel", "transport", prefer, "err", err)
		}
		if e.s.Mode == "auto" || e.s.Mode == "" {
			if errors.Is(err, errNoHandshake) && prefer == "udp" {
				prefer = "ws" // UDP blocked: fall back to TLS/WebSocket on 443
				continue
			}
		}
		select {
		case <-e.done:
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

var errNoHandshake = errors.New("no handshake response")

// session runs one transport until it fails.
func (e *Engine) session(tr Transport) error {
	defer tr.Close()
	e.mu.Lock()
	e.tr, e.estab = tr, make(chan struct{})
	estab := e.estab
	e.mu.Unlock()
	rxErr := make(chan error, 1)
	go func() {
		for {
			b, err := tr.Recv()
			if err != nil {
				rxErr <- err
				return
			}
			e.handle(b)
		}
	}()
	if err := e.initiate(); err != nil {
		return err
	}
	// wait for the first handshake (retry a few times; UDP may drop)
	ok := false
	for i := 0; i < 3 && !ok; i++ {
		select {
		case <-estab:
			ok = true
		case err := <-rxErr:
			return err
		case <-e.done:
			return nil
		case <-time.After(proto.RekeyTimeout):
			_ = e.initiate()
		}
	}
	if !ok {
		return errNoHandshake
	}
	e.mu.Lock()
	e.st.State, e.st.Transport, e.st.Since, e.st.Error = "connected", tr.Name(), time.Now(), ""
	e.mu.Unlock()
	if e.log != nil {
		e.log.Info("tunnel up", "transport", tr.Name())
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case err := <-rxErr:
			return err
		case <-e.done:
			return nil
		case now := <-tick.C:
			e.mu.Lock()
			cur, lastRx, lastTx, ini, iniAt := e.cur, e.st.LastRx, e.lastTx, e.ini, e.iniAt
			e.mu.Unlock()
			if now.Sub(lastRx) > 2*proto.KeepaliveTimeout+5*time.Second {
				return errors.New("server stopped answering")
			}
			if cur == nil || cur.NeedsRekey(now) {
				if ini == nil || now.Sub(iniAt) > proto.RekeyTimeout {
					_ = e.initiate()
				}
			}
			if now.Sub(lastTx) >= proto.KeepaliveTimeout {
				e.sendFrame([]byte{proto.FrameKeepalive})
			}
		}
	}
}

func (e *Engine) initiate() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	ini, msg, err := proto.NewInitiation(e.s.Key, e.s.ServerPub, randIdx(), e.cookie, time.Now())
	if err != nil {
		return err
	}
	e.ini, e.iniAt = ini, time.Now()
	if e.tr == nil {
		return errClosed
	}
	return e.tr.Send(msg)
}

func (e *Engine) handle(b []byte) {
	now := time.Now()
	switch proto.Type(b) {
	case proto.TypeResp:
		r, err := proto.ParseResp(b)
		if err != nil {
			return
		}
		e.mu.Lock()
		ini := e.ini
		e.mu.Unlock()
		if ini == nil {
			return
		}
		s, err := ini.Finish(r, e.s.Key.Public)
		if err != nil {
			return
		}
		e.mu.Lock()
		e.prev, e.cur, e.ini, e.cookie = e.cur, s, nil, nil
		e.st.LastRx = now
		estab := e.estab
		e.mu.Unlock()
		select {
		case <-estab:
		default:
			close(estab)
		}
		e.sendFrame([]byte{proto.FrameKeepalive}) // confirms the session; the server answers with the config
	case proto.TypeCookie:
		c, err := proto.ParseCookie(b)
		if err != nil {
			return
		}
		e.mu.Lock()
		ini := e.ini
		e.mu.Unlock()
		if ini == nil {
			return
		}
		if ck, err := ini.OpenCookie(c); err == nil {
			e.mu.Lock()
			e.cookie = ck
			e.mu.Unlock()
		}
	case proto.TypeData:
		d, err := proto.ParseData(b)
		if err != nil {
			return
		}
		e.mu.Lock()
		var s *proto.Session
		if e.cur != nil && e.cur.Local == d.Receiver {
			s = e.cur
		} else if e.prev != nil && e.prev.Local == d.Receiver {
			s = e.prev
		}
		e.mu.Unlock()
		if s == nil {
			return
		}
		f, err := s.Open(d, now)
		if err != nil || len(f) == 0 {
			return
		}
		e.mu.Lock()
		e.st.LastRx = now
		e.st.RxBytes += uint64(len(b))
		e.mu.Unlock()
		switch f[0] {
		case proto.FrameIP:
			if _, _, ok := proto.IPAddrs(f[1:]); ok {
				_, _ = e.tun.Write(f[1:])
			}
		case proto.FrameConfig:
			if cfg, err := proto.DecodeConfig(f[1:]); err == nil {
				e.mu.Lock()
				e.st.Config = *cfg
				e.mu.Unlock()
				if e.OnConfig != nil {
					e.OnConfig(*cfg)
				}
			}
		}
	}
}

func (e *Engine) sendFrame(f []byte) {
	e.mu.Lock()
	s, tr := e.cur, e.tr
	e.mu.Unlock()
	if s == nil || tr == nil {
		return
	}
	b, err := s.Seal(f, time.Now())
	if err != nil {
		return
	}
	if tr.Send(b) == nil {
		e.mu.Lock()
		e.lastTx = time.Now()
		e.st.TxBytes += uint64(len(b))
		e.mu.Unlock()
	}
}

func (e *Engine) tunLoop() {
	buf := make([]byte, proto.MTU+80)
	for {
		n, err := e.tun.Read(buf)
		if err != nil {
			select {
			case <-e.done:
				return
			default:
			}
			if errors.Is(err, io.EOF) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		select {
		case <-e.done:
			// Stopped (paused): the next engine on the same device takes over;
			// this packet is dropped and the sender retransmits.
			return
		default:
		}
		if _, _, ok := proto.IPAddrs(buf[:n]); ok { // the server enforces source and ACL
			e.sendFrame(append([]byte{proto.FrameIP}, buf[:n]...))
		}
	}
}
