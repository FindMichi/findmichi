// SPDX-License-Identifier: Apache-2.0

// Command findmichi is the Linux client: findmichi pair | up | down | status | peers.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/findmichi/findmichi/client/internal/netcfg"
	"github.com/findmichi/findmichi/proto"
)

var version = "dev"

var errNotPaired = errors.New("not paired yet")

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

func saveConfig(c *Config) error {
	b, _ := json.MarshalIndent(c, "", "  ") // #nosec G117 -- the key is written only to the 0600 config file
	p := cfgPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if err := secureDir(filepath.Dir(p)); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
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
  findmichi connect | disconnect
                          resume or pause the tunnel without stopping the service
  findmichi service install|uninstall
                          register the background service (Windows, macOS)
  findmichi teardown [--purge]
                          stop and remove the service, restore the network (--purge also deletes the device key)
  findmichi version`)
	os.Exit(2)
}

func main() {
	if runAsService() {
		return
	}
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "pair":
		err = pair(os.Args[2:])
	case "up":
		err = up(nil)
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
	case "connect", "disconnect":
		_, err = control(os.Args[1])
	case "service":
		err = serviceCmd(os.Args[2:])
	case "teardown":
		err = teardown(os.Args[2:])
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
		return nil, fmt.Errorf("%w (%s missing): run findmichi pair", errNotPaired, p)
	}
	if checkPerms && fi.Mode().Perm()&0o077 != 0 {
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
	if len(args) == 2 && validPairArg(args[0]) && validPairArg(args[1]) {
		// A running, still unpaired service pairs for us (same path as the tray).
		if b, err := control("pair " + args[0] + " " + args[1]); err == nil {
			var out struct {
				Error string `json:"error"`
				Name  string `json:"name"`
				IPv4  string `json:"ipv4"`
			}
			if json.Unmarshal(b, &out) == nil && out.Error == "" && out.Name != "" {
				fmt.Printf("paired as %q with address %s; the service connects now\n", out.Name, out.IPv4)
				return nil
			} else if out.Error != "" && out.Error != "not paired yet" {
				return errors.New(out.Error)
			}
		}
	}
	c, err := doPair(args[0], args[1], mode)
	if err != nil {
		return err
	}
	fmt.Printf("paired as %q with address %s; start with: findmichi up (or systemctl enable --now findmichi)\n", c.Name, c.IPv4)
	return nil
}

// validPairArg keeps the one-line control protocol unambiguous.
func validPairArg(s string) bool {
	if s == "" || len(s) > 200 {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

// doPair exchanges the pairing code for a device identity and stores the config.
func doPair(server, code, mode string) (*Config, error) {
	u, err := validServer(server)
	if err != nil {
		return nil, err
	}
	kp, err := proto.GenerateKeypair()
	if err != nil {
		return nil, err
	}
	iid := make([]byte, 16)
	_, _ = rand.Read(iid)
	iid[6] = iid[6]&0x0f | 0x40
	iid[8] = iid[8]&0x3f | 0x80
	h := hex.EncodeToString(iid)
	body, _ := json.Marshal(map[string]string{"code": code, "kind": "native", "client": "findmichi-" + runtime.GOOS + "/" + version,
		"public_key": base64.StdEncoding.EncodeToString(kp.Public), "install_id": h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]})
	hc := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Post(u.String()+"/api/v1/pair", "application/json", bytes.NewReader(body)) // #nosec G704 -- the operator names their own server; scheme and origin validated
	if err != nil {
		return nil, err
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
		return nil, errors.New("pairing failed: " + out.Error)
	}
	if sk, err := base64.StdEncoding.DecodeString(out.ServerKey); err != nil || len(sk) != 32 {
		return nil, errors.New("server returned an invalid key")
	}
	if _, err := netip.ParseAddr(out.IPv4); err != nil {
		return nil, errors.New("server returned an invalid address")
	}
	wu, err := url.Parse(out.WSURL)
	if err != nil || wu.Host != u.Host || (wu.Scheme != "wss" && !(wu.Scheme == "ws" && u.Scheme == "http")) {
		return nil, errors.New("server returned an unexpected tunnel url")
	}
	c := Config{Server: u.String(), ServerKey: out.ServerKey, WSURL: out.WSURL, UDP: out.UDP, PrivateKey: base64.StdEncoding.EncodeToString(kp.Private),
		Name: out.Name, IPv4: out.IPv4, IPv6: out.IPv6, Interface: defaultIfName, Transport: mode}
	if err := saveConfig(&c); err != nil {
		return nil, err
	}
	return &c, nil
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
