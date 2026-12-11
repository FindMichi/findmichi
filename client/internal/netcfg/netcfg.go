// SPDX-License-Identifier: Apache-2.0

// Package netcfg applies full-tunnel routing, DNS leak protection, IPv6 leak protection
// and the kill switch on Linux, and restores the previous state afterwards (also after a
// crash, from a state file).
//
// Routing follows the policy-routing approach: the client's own tunnel sockets carry a
// firewall mark and keep using the main table (so the server endpoint never routes into
// the tunnel); everything else uses a separate table whose default route is the tunnel.
// "suppress_prefixlength 0" keeps more specific main-table routes (the local LAN).
package netcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// Mark is the firewall mark of the client's own transport sockets ("FM").
const Mark = 0x464d

// Table is the routing table used for full-tunnel routing.
const Table = 17997

const (
	prioSuppress = 17996
	prioTunnel   = 17997
	nftTable     = "findmichi"
)

// Plan is the desired network state.
type Plan struct {
	If         string       // tunnel interface
	Addr4      netip.Addr   // tunnel IPv4 address (anti-spoofing rule)
	Exit       bool         // full tunnel active (server permits and user wants it)
	V6         bool         // the tunnel carries IPv6 (else IPv6 is blocked while Exit)
	DNS        []netip.Addr // tunnel resolvers
	KillSwitch bool         // block traffic outside the tunnel
	AllowLAN   bool         // keep the local network reachable
}

var ifRe = regexp.MustCompile(`^[a-z][a-z0-9]{0,14}$`)

// Validate rejects values that must never reach a command line.
func (p Plan) Validate() error {
	if !ifRe.MatchString(p.If) {
		return errors.New("netcfg: invalid interface name")
	}
	for _, d := range p.DNS {
		if !d.IsValid() || d.Zone() != "" {
			return errors.New("netcfg: invalid DNS address")
		}
	}
	return nil
}

// Ruleset renders the nftables table for p (nil when nothing needs filtering).
func Ruleset(p Plan) string {
	if !p.Exit && !p.KillSwitch {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", nftTable)
	b.WriteString("\tchain output {\n\t\ttype filter hook output priority 0; policy accept;\n")
	b.WriteString("\t\toifname \"lo\" accept\n")
	fmt.Fprintf(&b, "\t\tmeta mark 0x%x accept\n", Mark)
	fmt.Fprintf(&b, "\t\toifname \"%s\" accept\n", p.If)
	// DNS leak protection: plain DNS may only leave through the tunnel.
	b.WriteString("\t\tudp dport 53 counter reject\n\t\ttcp dport 53 counter reject with tcp reset\n")
	if p.AllowLAN {
		b.WriteString("\t\tip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } accept\n")
		b.WriteString("\t\tip6 daddr { fe80::/10, fc00::/7, ff00::/8 } accept\n")
	} else {
		b.WriteString("\t\tip6 daddr { fe80::/10, ff02::/16 } icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept\n")
	}
	b.WriteString("\t\tudp sport 68 udp dport 67 accept\n\t\tudp sport 546 udp dport 547 accept\n")
	if p.KillSwitch {
		b.WriteString("\t\tcounter reject with icmpx admin-prohibited\n")
	} else if p.Exit && !p.V6 {
		// IPv6 leak protection: the tunnel has no IPv6, so global IPv6 is blocked.
		b.WriteString("\t\tmeta nfproto ipv6 counter reject with icmpx admin-prohibited\n")
	}
	b.WriteString("\t}\n")
	if p.Addr4.IsValid() && p.Addr4.Is4() {
		// Packets for the tunnel address must arrive through the tunnel.
		fmt.Fprintf(&b, "\tchain prerouting {\n\t\ttype filter hook prerouting priority raw; policy accept;\n\t\tiifname != \"%s\" ip daddr %s fib saddr type != local drop\n\t}\n", p.If, p.Addr4)
	}
	b.WriteString("}\n")
	return b.String()
}

// State records every change so it can be undone, also by another process.
type State struct {
	NFT          bool   `json:"nft"`
	Rules4       bool   `json:"rules4"`
	Rules6       bool   `json:"rules6"`
	DNSMode      string `json:"dns_mode"` // "", resolved, resolvconf
	If           string `json:"if"`
	ResolvPath   string `json:"resolv_path,omitempty"`
	ResolvOrig   string `json:"resolv_orig,omitempty"`
	ResolvOurs   string `json:"resolv_ours,omitempty"`
	SrcValidMark string `json:"src_valid_mark,omitempty"`
}

// Manager applies plans. Run is replaceable in tests.
type Manager struct {
	Dir        string // state directory, e.g. /run/findmichi
	ResolvConf string // normally /etc/resolv.conf
	Run        func(stdin string, name string, args ...string) error
	st         State
	plan       Plan
}

// NewManager loads a previous state file if one exists.
func NewManager(dir string) *Manager {
	m := &Manager{Dir: dir, ResolvConf: "/etc/resolv.conf", Run: run}
	return m
}

func run(stdin, name string, args ...string) error {
	cmd := exec.Command(name, args...) // #nosec G204 -- fixed binaries; arguments come from validated netip values and constants
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) statePath() string { return filepath.Join(m.Dir, "netstate.json") }

func (m *Manager) save() error {
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(m.st)
	tmp := m.statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.statePath())
}

// Pending reports whether a state file from an earlier run exists.
func (m *Manager) Pending() bool { _, err := os.Stat(m.statePath()); return err == nil }

// Apply moves the system to plan p (idempotent).
func (m *Manager) Apply(p Plan) error {
	if err := p.Validate(); err != nil {
		return err
	}
	m.st.If = p.If
	// 1. Firewall first, so there is no unprotected moment.
	if rs := Ruleset(p); rs != "" {
		if err := m.Run(fmt.Sprintf("table inet %s {}\ndelete table inet %s\n%s", nftTable, nftTable, rs), "nft", "-f", "-"); err != nil {
			return err
		}
		m.st.NFT = true
	} else if m.st.NFT {
		_ = m.Run("", "nft", "delete", "table", "inet", nftTable)
		m.st.NFT = false
	}
	_ = m.save()
	// 2. Routing.
	if p.Exit {
		if m.st.SrcValidMark == "" {
			if b, err := os.ReadFile("/proc/sys/net/ipv4/conf/all/src_valid_mark"); err == nil {
				m.st.SrcValidMark = strings.TrimSpace(string(b))
			}
			_ = os.WriteFile("/proc/sys/net/ipv4/conf/all/src_valid_mark", []byte("1"), 0o644) // #nosec G306 -- procfs
		}
		if err := m.routes("-4", true); err != nil {
			return err
		}
		m.st.Rules4 = true
		if p.V6 {
			if err := m.routes("-6", true); err != nil {
				return err
			}
			m.st.Rules6 = true
		} else if m.st.Rules6 {
			_ = m.routes("-6", false)
			m.st.Rules6 = false
		}
	} else {
		m.clearRoutes()
	}
	_ = m.save()
	// 3. DNS.
	if p.Exit && len(p.DNS) > 0 {
		if err := m.setDNS(p); err != nil {
			return err
		}
	} else {
		m.restoreDNS()
	}
	m.plan = p
	return m.save()
}

func (m *Manager) routes(fam string, add bool) error {
	t := fmt.Sprint(Table)
	if !add {
		_ = m.Run("", "ip", fam, "rule", "del", "priority", fmt.Sprint(prioTunnel))
		_ = m.Run("", "ip", fam, "rule", "del", "priority", fmt.Sprint(prioSuppress))
		_ = m.Run("", "ip", fam, "route", "flush", "table", t)
		return nil
	}
	if err := m.Run("", "ip", fam, "route", "replace", "default", "dev", m.st.If, "table", t); err != nil {
		return err
	}
	_ = m.Run("", "ip", fam, "rule", "del", "priority", fmt.Sprint(prioTunnel))
	_ = m.Run("", "ip", fam, "rule", "del", "priority", fmt.Sprint(prioSuppress))
	if err := m.Run("", "ip", fam, "rule", "add", "not", "fwmark", fmt.Sprintf("0x%x", Mark), "table", t, "priority", fmt.Sprint(prioTunnel)); err != nil {
		return err
	}
	return m.Run("", "ip", fam, "rule", "add", "table", "main", "suppress_prefixlength", "0", "priority", fmt.Sprint(prioSuppress))
}

func (m *Manager) clearRoutes() {
	if m.st.Rules4 {
		_ = m.routes("-4", false)
		m.st.Rules4 = false
	}
	if m.st.Rules6 {
		_ = m.routes("-6", false)
		m.st.Rules6 = false
	}
	if m.st.SrcValidMark != "" {
		_ = os.WriteFile("/proc/sys/net/ipv4/conf/all/src_valid_mark", []byte(m.st.SrcValidMark), 0o644) // #nosec G306 -- procfs
		m.st.SrcValidMark = ""
	}
}

// ResolvConf renders the resolv.conf used while the tunnel DNS is active.
func ResolvConf(dns []netip.Addr) string {
	var b strings.Builder
	b.WriteString("# written by findmichi while the tunnel is up; restored on findmichi down\n")
	for _, d := range dns {
		fmt.Fprintf(&b, "nameserver %s\n", d)
	}
	return b.String()
}

func usesResolved(content string) bool {
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return false
	}
	for _, l := range strings.Split(content, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "nameserver" && f[1] == "127.0.0.53" {
			return true
		}
	}
	return false
}

func (m *Manager) setDNS(p Plan) error {
	if m.st.DNSMode != "" {
		if m.st.DNSMode == "resolvconf" {
			want := ResolvConf(p.DNS)
			if want != m.st.ResolvOurs {
				if err := os.WriteFile(m.ResolvConf, []byte(want), 0o644); err != nil { // #nosec G306 -- resolv.conf is world readable
					return err
				}
				m.st.ResolvOurs = want
			}
		}
		return nil
	}
	path := m.ResolvConf
	orig, err := os.ReadFile(path) // #nosec G304 -- fixed system path
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if usesResolved(string(orig)) {
		args := []string{"dns", p.If}
		for _, d := range p.DNS {
			args = append(args, d.String())
		}
		if err := m.Run("", "resolvectl", args...); err != nil {
			return err
		}
		_ = m.Run("", "resolvectl", "domain", p.If, "~.")
		_ = m.Run("", "resolvectl", "default-route", p.If, "yes")
		m.st.DNSMode = "resolved"
		return m.save()
	}
	m.st.DNSMode, m.st.ResolvPath, m.st.ResolvOrig = "resolvconf", path, string(orig)
	m.st.ResolvOurs = ResolvConf(p.DNS)
	if err := m.save(); err != nil { // record the original before touching the file
		return err
	}
	// Written in place (also through a symlink): resolv.conf is often a bind mount.
	return os.WriteFile(path, []byte(m.st.ResolvOurs), 0o644) // #nosec G306 -- resolv.conf is world readable
}

func (m *Manager) restoreDNS() {
	switch m.st.DNSMode {
	case "resolved":
		_ = m.Run("", "resolvectl", "revert", m.st.If)
	case "resolvconf":
		cur, _ := os.ReadFile(m.st.ResolvPath)
		if string(cur) == m.st.ResolvOurs { // leave it alone if someone else rewrote it
			_ = os.WriteFile(m.st.ResolvPath, []byte(m.st.ResolvOrig), 0o644) // #nosec G306 -- resolv.conf is world readable
		}
	}
	m.st.DNSMode, m.st.ResolvOrig, m.st.ResolvOurs = "", "", ""
}

// Restore undoes everything. With keepKillSwitch the firewall stays (fail closed after
// a crash) but routing and DNS are restored.
func (m *Manager) Restore(keepKillSwitch bool) error {
	if b, err := os.ReadFile(m.statePath()); err == nil {
		var st State
		if json.Unmarshal(b, &st) == nil && (st.If == "" || ifRe.MatchString(st.If)) {
			m.st = st
		}
	}
	m.restoreDNS()
	m.clearRoutes()
	if keepKillSwitch && m.st.NFT {
		ks := Plan{If: m.st.If, KillSwitch: true, AllowLAN: m.plan.AllowLAN || m.plan.If == ""}
		_ = m.Run(fmt.Sprintf("table inet %s {}\ndelete table inet %s\n%s", nftTable, nftTable, Ruleset(ks)), "nft", "-f", "-")
		return m.save()
	}
	if m.st.NFT {
		_ = m.Run("", "nft", "delete", "table", "inet", nftTable)
	}
	m.st = State{}
	return os.Remove(m.statePath())
}
