// SPDX-License-Identifier: Apache-2.0

// Command findmichi is the Linux client: findmichi pair | up | down | status | peers.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/findmichi/findmichi/client/internal/engine"
	"github.com/findmichi/findmichi/client/internal/netcfg"
	"github.com/findmichi/findmichi/client/internal/tun"
	"github.com/findmichi/findmichi/proto"
)

var version = "dev"

// Config is stored with mode 0600; it holds the device private key.
type Config struct {
	Server     string `json:"server"`
	ServerKey  string `json:"server_public_key"`
	WSURL      string `json:"ws_url"`
	UDP        string `json:"udp,omitempty"`
	PrivateKey string `json:"private_key"`
	Name       string `json:"name"`
	IPv4       string `json:"ipv4"`
	IPv6       string `json:"ipv6,omitempty"`
	Interface  string `json:"interface"`
	Transport  string `json:"transport"` // auto | udp | ws
	// Exit routes all traffic through the server when the admin allows it (default on).
	Exit *bool `json:"exit,omitempty"`
	// KillSwitch blocks traffic outside the tunnel while the exit is on (default on).
	KillSwitch *bool `json:"kill_switch,omitempty"`
	// AllowLAN keeps the local network reachable (default on).
	AllowLAN *bool `json:"allow_lan,omitempty"`
}

func boolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func stateDir() string {
	if p := os.Getenv("FINDMICHI_STATE_DIR"); p != "" {
		return p
	}
	return "/run/findmichi"
}

func saveConfig(c *Config) error {
	b, _ := json.MarshalIndent(c, "", "  ") // #nosec G117 -- the key is written only to the 0600 config file
	p := cfgPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func cfgPath() string {
	if p := os.Getenv("FINDMICHI_CONFIG"); p != "" {
		return p
	}
	return "/etc/findmichi/config.json"
}

func sockPath() string {
	if p := os.Getenv("FINDMICHI_SOCKET"); p != "" {
		return p
	}
	return "/run/findmichi/findmichi.sock"
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  findmichi pair <server-url> <pairing-code> [--transport auto|udp|ws]
  findmichi up            run the tunnel (foreground; used by the systemd unit)
  findmichi down          stop the running tunnel
  findmichi status        show connection state
  findmichi peers         list visible peers
  findmichi exit on|off   route all traffic through the server (if the admin allows it)
  findmichi killswitch on|off
                          block traffic outside the tunnel while the exit is on
  findmichi lan on|off    keep the local network reachable while the exit is on
  findmichi cleanup [--all]
                          restore routing and DNS after a crash (--all also lifts the kill switch)
  findmichi version`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "pair":
		err = pair(os.Args[2:])
	case "up":
		err = up()
	case "down":
		_, err = control("down")
		if err == nil {
			fmt.Println("stopped")
		}
	case "status":
		err = status(false)
	case "peers":
		err = status(true)
	case "exit", "killswitch", "lan":
		err = toggle(os.Args[1], os.Args[2:])
	case "cleanup":
		all := len(os.Args) > 2 && os.Args[2] == "--all"
		c, _ := loadConfig()
		keep := !all && c != nil && boolOr(c.KillSwitch, true) && boolOr(c.Exit, true)
		m := netcfg.NewManager(stateDir())
		if !m.Pending() && !all {
			fmt.Println("nothing to clean up")
			break
		}
		err = m.Restore(keep)
		if err == nil && keep {
			fmt.Println("routing and DNS restored; the kill switch stays on until the tunnel is back (findmichi cleanup --all lifts it)")
		} else if err == nil || errors.Is(err, os.ErrNotExist) {
			err = nil
			fmt.Println("network settings restored")
		}
	case "version":
		fmt.Println(version)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "findmichi:", err)
		os.Exit(1)
	}
}

func loadConfig() (*Config, error) {
	p := cfgPath()
	fi, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("not paired yet (%s missing): run findmichi pair", p)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must not be readable by others (chmod 600)", p)
	}
	b, err := os.ReadFile(p) // #nosec G304 -- operator-chosen path
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

func validServer(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" || u.Path != "" || u.User != nil {
		return nil, errors.New("server must be an https:// origin")
	}
	if u.Scheme == "http" && os.Getenv("FINDMICHI_ALLOW_HTTP") == "1" {
		return u, nil // development and test networks only
	}
	if u.Scheme != "https" {
		return nil, errors.New("server must use https://")
	}
	return u, nil
}

func pair(args []string) error {
	if len(args) < 2 {
		usage()
	}
	mode := "auto"
	if len(args) == 4 && args[2] == "--transport" {
		mode = args[3]
	}
	if mode != "auto" && mode != "udp" && mode != "ws" {
		return errors.New("transport must be auto, udp or ws")
	}
	u, err := validServer(args[0])
	if err != nil {
		return err
	}
	kp, err := proto.GenerateKeypair()
	if err != nil {
		return err
	}
	iid := make([]byte, 16)
	_, _ = rand.Read(iid)
	iid[6] = iid[6]&0x0f | 0x40
	iid[8] = iid[8]&0x3f | 0x80
	h := hex.EncodeToString(iid)
	body, _ := json.Marshal(map[string]string{"code": args[1], "kind": "native", "client": "findmichi-linux/" + version,
		"public_key": base64.StdEncoding.EncodeToString(kp.Public), "install_id": h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]})
	hc := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Post(u.String()+"/api/v1/pair", "application/json", bytes.NewReader(body)) // #nosec G704 -- the operator names their own server; scheme and origin validated
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var out struct {
		Error     string `json:"error"`
		Name      string `json:"device_name"`
		ServerKey string `json:"server_public_key"`
		WSURL     string `json:"ws_url"`
		UDP       string `json:"udp"`
		IPv4      string `json:"ipv4"`
		IPv6      string `json:"ipv6"`
	}
	_ = json.Unmarshal(rb, &out)
	if resp.StatusCode != 200 {
		if out.Error == "" {
			out.Error = resp.Status
		}
		return errors.New("pairing failed: " + out.Error)
	}
	if sk, err := base64.StdEncoding.DecodeString(out.ServerKey); err != nil || len(sk) != 32 {
		return errors.New("server returned an invalid key")
	}
	if _, err := netip.ParseAddr(out.IPv4); err != nil {
		return errors.New("server returned an invalid address")
	}
	wu, err := url.Parse(out.WSURL)
	if err != nil || wu.Host != u.Host || (wu.Scheme != "wss" && !(wu.Scheme == "ws" && u.Scheme == "http")) {
		return errors.New("server returned an unexpected tunnel url")
	}
	c := Config{Server: u.String(), ServerKey: out.ServerKey, WSURL: out.WSURL, UDP: out.UDP, PrivateKey: base64.StdEncoding.EncodeToString(kp.Private),
		Name: out.Name, IPv4: out.IPv4, IPv6: out.IPv6, Interface: "fm0", Transport: mode}
	if err := saveConfig(&c); err != nil {
		return err
	}
	fmt.Printf("paired as %q with address %s; start with: findmichi up (or systemctl enable --now findmichi)\n", out.Name, out.IPv4)
	return nil
}

func up() error {
	c, err := loadConfig()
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
	if ifname == "" {
		ifname = "fm0"
	}
	// Resolve the server before anything is redirected into the tunnel.
	md := &markedDialer{cache: map[string][]string{}}
	for _, raw := range []string{c.WSURL, "udp://" + c.UDP} {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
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
	dev, err := tun.Open(ifname)
	if err != nil {
		return err
	}
	defer dev.Close()
	e := engine.New(engine.Settings{Key: kp, ServerPub: spub, UDP: c.UDP, WSURL: c.WSURL, Mode: c.Transport, Dial: md.DialContext}, dev, log)
	nt := &netState{cfg: c, nm: nm, ifname: ifname, log: log}
	defer nt.restore()
	// Fail closed from the start: the kill switch is up before the first packet.
	nt.apply()
	var applied string
	e.OnConfig = func(cfg proto.Config) {
		key := cfg.IPv4.String() + cfg.IPv6.String()
		if key != applied {
			if err := tun.Configure(ifname, cfg.MTU, cfg.IPv4, cfg.IPv6); err != nil {
				log.Error("configure interface", "err", err)
				return
			}
			applied = key
			log.Info("interface configured", "if", ifname, "ipv4", cfg.IPv4.String(), "peers", len(cfg.Peers), "exit", cfg.Exit)
		}
		nt.setServer(cfg)
	}
	go serveControl(ln, e, nt)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sig; e.Stop() }()
	e.Run()
	_ = os.Remove(sockPath())
	return nil
}

func listenControl() (net.Listener, error) {
	p := sockPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return nil, err
	}
	if c, err := net.DialTimeout("unix", p, time.Second); err == nil {
		_ = c.Close()
		return nil, errors.New("another findmichi tunnel is already running")
	}
	_ = os.Remove(p)
	old := syscall.Umask(0o177) // socket is root-only (0600)
	ln, err := net.Listen("unix", p)
	syscall.Umask(old)
	return ln, err
}

func serveControl(ln net.Listener, e *engine.Engine, nt *netState) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			line := make([]byte, 32)
			n, _ := c.Read(line)
			cmd := strings.TrimSpace(string(line[:n]))
			switch cmd {
			case "status":
				_ = json.NewEncoder(c).Encode(statusOut{Status: e.Status(), Net: nt.info()})
			case "exit on", "exit off", "killswitch on", "killswitch off", "lan on", "lan off":
				f := strings.Fields(cmd)
				if err := nt.set(f[0], f[1] == "on"); err != nil {
					_ = json.NewEncoder(c).Encode(map[string]string{"error": err.Error()})
					return
				}
				_ = json.NewEncoder(c).Encode(nt.info())
			case "down":
				_, _ = c.Write([]byte("{}\n"))
				e.Stop()
			}
		}()
	}
}

func control(cmd string) ([]byte, error) {
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := d.DialContext(context.Background(), "unix", sockPath())
	if err != nil {
		return nil, errors.New("tunnel is not running")
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(cmd + "\n")); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(c, 1<<20))
}

func status(peers bool) error {
	b, err := control("status")
	if err != nil {
		return err
	}
	var so statusOut
	if err := json.Unmarshal(b, &so); err != nil {
		return err
	}
	s := so.Status
	if !peers {
		fmt.Printf("state:     %s\ntransport: %s\naddress:   %s %s\nname:      %s\npeers:     %d\nrx/tx:     %d / %d bytes\n",
			s.State, s.Transport, s.Config.IPv4, s.Config.IPv6, s.Config.Name, len(s.Config.Peers), s.RxBytes, s.TxBytes)
		fmt.Printf("exit:      %s\nkillswitch: %s\n", so.Net.Exit, so.Net.KillSwitch)
		if s.Error != "" {
			fmt.Println("last error:", s.Error)
		}
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tIPV4\tIPV6")
	for _, p := range s.Config.Peers {
		fmt.Fprintf(w, "%s\t%s\t%s\n", p.Name, p.IPv4, p.IPv6)
	}
	return w.Flush()
}
