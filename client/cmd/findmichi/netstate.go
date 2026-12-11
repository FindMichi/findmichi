// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"

	"github.com/findmichi/findmichi/client/internal/engine"
	"github.com/findmichi/findmichi/client/internal/netcfg"
	"github.com/findmichi/findmichi/proto"
)

type netInfo struct {
	Exit       string `json:"exit"`
	KillSwitch string `json:"kill_switch"`
}

type statusOut struct {
	engine.Status
	Net netInfo `json:"net"`
}

// netState combines the user's switches with what the server permits.
type netState struct {
	mu     sync.Mutex
	cfg    *Config
	nm     *netcfg.Manager
	ifname string
	luid   uint64
	log    *slog.Logger
	// endpoints are the server addresses (kept outside the tunnel on macOS/Windows).
	endpoints []netip.Addr
	srv       *proto.Config
	err       string
}

func (n *netState) plan() netcfg.Plan {
	want := boolOr(n.cfg.Exit, true)
	ks := want && boolOr(n.cfg.KillSwitch, true)
	p := netcfg.Plan{If: n.ifname, KillSwitch: ks, AllowLAN: boolOr(n.cfg.AllowLAN, true), LUID: n.luid, Endpoints: n.endpoints}
	if n.srv != nil {
		p.Addr4 = n.srv.IPv4.Addr()
		if !n.srv.Exit {
			// The admin has not allowed the exit: nothing to protect, release the kill switch.
			p.KillSwitch = false
		} else if want {
			p.Exit, p.DNS, p.V6 = true, n.srv.DNS, n.srv.IPv6.IsValid()
		}
	}
	return p
}

func (n *netState) apply() {
	p := n.plan()
	if err := n.nm.Apply(p); err != nil {
		n.err = err.Error()
		n.log.Error("network settings", "err", err)
		return
	}
	n.err = ""
}

func (n *netState) setServer(c proto.Config) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.srv = &c
	n.apply()
}

func (n *netState) set(what string, on bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	v := on
	switch what {
	case "exit":
		n.cfg.Exit = &v
	case "killswitch":
		n.cfg.KillSwitch = &v
	case "lan":
		n.cfg.AllowLAN = &v
	default:
		return errors.New("unknown setting")
	}
	if err := saveConfig(n.cfg); err != nil {
		return err
	}
	n.apply()
	if n.err != "" {
		return errors.New(n.err)
	}
	return nil
}

func (n *netState) info() netInfo {
	n.mu.Lock()
	defer n.mu.Unlock()
	p := n.plan()
	in := netInfo{Exit: "off", KillSwitch: "off"}
	switch {
	case p.Exit:
		in.Exit = "on (all traffic through the server)"
	case boolOr(n.cfg.Exit, true) && n.srv != nil && !n.srv.Exit:
		in.Exit = "requested, not allowed by the server admin"
	case boolOr(n.cfg.Exit, true):
		in.Exit = "requested, waiting for the server"
	}
	if p.KillSwitch {
		in.KillSwitch = "on"
	}
	if n.err != "" {
		in.Exit += " (error: " + n.err + ")"
	}
	return in
}

// pause releases everything while the user has disconnected on purpose.
func (n *netState) pause() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.srv = nil
	if err := n.nm.Restore(false); err != nil && !strings.Contains(err.Error(), "no such file") {
		n.log.Warn("restore network settings", "err", err)
	}
}

func (n *netState) restore() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.nm.Restore(false); err != nil && !strings.Contains(err.Error(), "no such file") {
		n.log.Warn("restore network settings", "err", err)
	}
}

func toggle(what string, args []string) error {
	if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
		return fmt.Errorf("usage: findmichi %s on|off", what)
	}
	b, err := control(what + " " + args[0])
	if err != nil {
		// Not running: just persist the preference.
		c, lerr := loadConfig()
		if lerr != nil {
			return lerr
		}
		v := args[0] == "on"
		switch what {
		case "exit":
			c.Exit = &v
		case "killswitch":
			c.KillSwitch = &v
		case "lan":
			c.AllowLAN = &v
		}
		if err := saveConfig(c); err != nil {
			return err
		}
		fmt.Printf("%s %s (applies on the next findmichi up)\n", what, args[0])
		return nil
	}
	if strings.Contains(string(b), `"error"`) {
		return errors.New(strings.TrimSpace(string(b)))
	}
	fmt.Printf("%s %s\n", what, args[0])
	return nil
}
