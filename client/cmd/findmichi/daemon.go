// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/findmichi/findmichi/client/internal/engine"
	"github.com/findmichi/findmichi/client/internal/netcfg"
	"github.com/findmichi/findmichi/client/internal/tun"
	"github.com/findmichi/findmichi/proto"
)

// daemon owns the tunnel interface and the engine; the engine can be paused
// (disconnect) and resumed (connect) without stopping the service.
type daemon struct {
	mu      sync.Mutex
	e       *engine.Engine
	paused  bool
	quit    bool
	resume  chan struct{}
	stopAll chan struct{}
}

func (d *daemon) engine() *engine.Engine { d.mu.Lock(); defer d.mu.Unlock(); return d.e }

func (d *daemon) disconnect() {
	d.mu.Lock()
	d.paused = true
	e := d.e
	d.mu.Unlock()
	if e != nil {
		e.Stop()
	}
}

func (d *daemon) connect() {
	d.mu.Lock()
	was := d.paused
	d.paused = false
	d.mu.Unlock()
	if was {
		select {
		case d.resume <- struct{}{}:
		default:
		}
	}
}

func (d *daemon) shutdown() {
	d.mu.Lock()
	d.quit = true
	e := d.e
	d.mu.Unlock()
	select {
	case <-d.stopAll:
	default:
		close(d.stopAll)
	}
	if e != nil {
		e.Stop()
	}
}

// up runs the tunnel until down (or stop is closed, used by the Windows service).
func up(stop <-chan struct{}) error {
	c, err := loadConfig()
	if errors.Is(err, errNotPaired) {
		c, err = waitPaired(stop)
	}
	if errors.Is(err, errStopped) {
		return nil
	}
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	priv, err := base64.StdEncoding.DecodeString(c.PrivateKey)
	if err != nil || len(priv) != 32 {
		return errors.New("config: bad private key")
	}
	kp, err := proto.KeypairFromPrivate(priv)
	if err != nil {
		return err
	}
	spub, err := base64.StdEncoding.DecodeString(c.ServerKey)
	if err != nil || len(spub) != 32 {
		return errors.New("config: bad server key")
	}
	ifname := c.Interface
	if ifname == "" || (ifname == "fm0" && defaultIfName != "fm0") {
		ifname = defaultIfName // configs paired before M4 carry the Linux name
	}
	// Resolve the server before anything is redirected into the tunnel.
	md := &markedDialer{cache: map[string][]string{}}
	var hosts []string
	for _, raw := range []string{c.WSURL, "udp://" + c.UDP} {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			hosts = append(hosts, u.Hostname())
			for i := 0; i < 30; i++ {
				if md.Warm(u.Hostname()) == nil {
					break
				}
				time.Sleep(time.Second)
			}
		}
	}
	ln, err := listenControl()
	if err != nil {
		return err
	}
	defer ln.Close()
	nm := netcfg.NewManager(stateDir())
	if nm.Pending() { // left over from a crash
		_ = nm.Restore(false)
	}
	dev, err := tun.OpenDevice(ifname)
	if err != nil {
		return err
	}
	defer dev.Close()
	nt := &netState{cfg: c, nm: nm, ifname: dev.Name(), luid: dev.LUID(), log: log, endpoints: md.endpoints(hosts)}
	defer nt.restore()
	d := &daemon{resume: make(chan struct{}, 1), stopAll: make(chan struct{})}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case <-sig:
		case <-stop:
		case <-d.stopAll:
			return
		}
		d.shutdown()
	}()
	go serveControl(ln, d, nt)
	var applied string
	for {
		e := engine.New(engine.Settings{Key: kp, ServerPub: spub, UDP: c.UDP, WSURL: c.WSURL, Mode: c.Transport, Dial: md.DialContext}, dev, log)
		e.OnConfig = func(cfg proto.Config) {
			key := cfg.IPv4.String() + cfg.IPv6.String()
			if key != applied {
				if err := tun.Configure(dev, cfg.MTU, cfg.IPv4, cfg.IPv6); err != nil {
					log.Error("configure interface", "err", err)
					return
				}
				applied = key
				log.Info("interface configured", "if", dev.Name(), "ipv4", cfg.IPv4.String(), "peers", len(cfg.Peers), "exit", cfg.Exit)
			}
			nt.setServer(cfg)
		}
		d.mu.Lock()
		if d.quit {
			d.mu.Unlock()
			break
		}
		d.e = e
		d.mu.Unlock()
		// Fail closed from the start: the kill switch is up before the first packet.
		nt.mu.Lock()
		nt.apply()
		nt.mu.Unlock()
		e.Run()
		d.mu.Lock()
		quit, paused := d.quit, d.paused
		d.mu.Unlock()
		if quit {
			break
		}
		if paused {
			nt.pause()
			select {
			case <-d.resume:
			case <-d.stopAll:
			}
		}
	}
	removeControl()
	return nil
}

var errStopped = errors.New("stopped before pairing")

// waitPaired keeps the service alive without a tunnel until the device is paired, either
// through the control channel (tray, `findmichi pair`) or because the config appeared.
func waitPaired(stop <-chan struct{}) (*Config, error) {
	ln, err := listenControl()
	if err != nil {
		return nil, err
	}
	done := make(chan struct{})
	var pmu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				cmd := readCommand(c)
				switch {
				case cmd == "status":
					_ = json.NewEncoder(c).Encode(map[string]any{"state": "unpaired"})
				case strings.HasPrefix(cmd, "pair "):
					f := strings.Fields(cmd)
					if len(f) != 3 || !validPairArg(f[1]) || !validPairArg(f[2]) {
						_ = json.NewEncoder(c).Encode(map[string]string{"error": "usage: pair <server-url> <code>"})
						return
					}
					pmu.Lock()
					defer pmu.Unlock()
					cfg, err := doPair(f[1], f[2], "auto")
					if err != nil {
						_ = json.NewEncoder(c).Encode(map[string]string{"error": err.Error()})
						return
					}
					_ = json.NewEncoder(c).Encode(map[string]string{"name": cfg.Name, "ipv4": cfg.IPv4})
				case cmd == "down" && allowDown(c):
					_, _ = c.Write([]byte("{}\n"))
					select {
					case <-done:
					default:
						close(done)
					}
				default:
					_ = json.NewEncoder(c).Encode(map[string]string{"error": "not paired yet"})
				}
			}()
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			if c, err := loadConfig(); err == nil {
				_ = ln.Close()
				removeControl()
				time.Sleep(200 * time.Millisecond)
				return c, nil
			}
		case <-sig:
			_ = ln.Close()
			removeControl()
			return nil, errStopped
		case <-stop:
			_ = ln.Close()
			removeControl()
			return nil, errStopped
		case <-done:
			_ = ln.Close()
			removeControl()
			return nil, errStopped
		}
	}
}

// readCommand reads one short command line.
func readCommand(c net.Conn) string {
	line, _ := bufio.NewReaderSize(io.LimitReader(c, 600), 600).ReadString('\n')
	return strings.TrimSpace(line)
}

func serveControl(ln net.Listener, d *daemon, nt *netState) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			cmd := readCommand(c)
			switch cmd {
			case "status":
				st := engine.Status{State: "disconnected"}
				d.mu.Lock()
				paused := d.paused
				d.mu.Unlock()
				if e := d.engine(); e != nil && !paused {
					st = e.Status()
				}
				_ = json.NewEncoder(c).Encode(statusOut{Status: st, Net: nt.info()})
			case "connect":
				d.connect()
				_, _ = c.Write([]byte("{}\n"))
			case "disconnect":
				d.disconnect()
				_, _ = c.Write([]byte("{}\n"))
			case "exit on", "exit off", "killswitch on", "killswitch off", "lan on", "lan off":
				f := strings.Fields(cmd)
				if err := nt.set(f[0], f[1] == "on"); err != nil {
					_ = json.NewEncoder(c).Encode(map[string]string{"error": err.Error()})
					return
				}
				_ = json.NewEncoder(c).Encode(nt.info())
			case "down":
				if !allowDown(c) {
					_ = json.NewEncoder(c).Encode(map[string]string{"error": "only an administrator can stop the service"})
					return
				}
				_, _ = c.Write([]byte("{}\n"))
				d.shutdown()
			}
		}()
	}
}

func (m *markedDialer) endpoints(hosts []string) []netip.Addr {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, h := range hosts {
		ips := m.cache[h]
		if a, err := netip.ParseAddr(h); err == nil {
			ips = []string{a.String()}
		}
		for _, s := range ips {
			if a, err := netip.ParseAddr(s); err == nil && !seen[a.Unmap()] {
				seen[a.Unmap()] = true
				out = append(out, a.Unmap())
			}
		}
	}
	return out
}
