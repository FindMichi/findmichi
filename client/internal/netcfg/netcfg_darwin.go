// SPDX-License-Identifier: Apache-2.0

//go:build darwin

// macOS: split default routes (0/1, 128/1) through utun plus host routes for the server
// via the original gateway; DNS through networksetup (originals recorded); pf anchor
// under com.apple/* for DNS/IPv6 leak rules and the kill switch.
package netcfg

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const pfAnchor = "com.apple/250.FindMichi"

// State records every change so it can be undone, also by another process.
type State struct {
	If         string              `json:"if"`
	PF         bool                `json:"pf"`
	PFToken    string              `json:"pf_token,omitempty"`
	Routes     []string            `json:"routes,omitempty"` // "-inet 0.0.0.0/1" style keys
	HostRoutes []string            `json:"host_routes,omitempty"`
	DNS        map[string][]string `json:"dns,omitempty"` // network service -> original servers ("Empty")
}

// Manager applies plans.
type Manager struct {
	Dir    string
	Run    func(stdin string, name string, args ...string) (string, error)
	st     State
	lastKS bool
}

// NewManager returns a manager storing its state in dir.
func NewManager(dir string) *Manager { return &Manager{Dir: dir, Run: run} }

func run(stdin, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...) // #nosec G204 -- fixed binaries; arguments are validated netip values, interface names and service names read from networksetup
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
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

// PFRules renders the pf anchor for p ("" when nothing needs filtering).
func PFRules(p Plan) string {
	if !p.Exit && !p.KillSwitch {
		return ""
	}
	var b strings.Builder
	b.WriteString("pass quick on lo0 all\n")
	fmt.Fprintf(&b, "pass quick on %s all\n", p.If)
	if len(p.Endpoints) > 0 {
		var es []string
		for _, e := range p.Endpoints {
			es = append(es, e.String())
		}
		fmt.Fprintf(&b, "pass out quick proto { tcp udp } from any to { %s }\n", strings.Join(es, " "))
	}
	b.WriteString("block return out quick proto { tcp udp } from any to any port 53\n")
	if p.AllowLAN {
		b.WriteString("pass out quick inet from any to { 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 224.0.0.0/4 255.255.255.255 }\n")
		b.WriteString("pass out quick inet6 from any to { fe80::/10 fc00::/7 ff00::/8 }\n")
	} else {
		b.WriteString("pass out quick inet6 proto icmp6 from any to { fe80::/10 ff02::/16 }\n")
	}
	b.WriteString("pass out quick proto udp from any port 68 to any port 67\n")
	if p.KillSwitch {
		b.WriteString("block return out quick all\n")
	} else if p.Exit && !p.V6 {
		b.WriteString("block return out quick inet6 all\n")
	}
	return b.String()
}

var tokenRe = regexp.MustCompile(`Token : (\d+)`)

// Apply moves the system to plan p (idempotent).
func (m *Manager) Apply(p Plan) error {
	if err := p.Validate(); err != nil {
		return err
	}
	m.st.If = p.If
	if rs := PFRules(p); rs != "" {
		if _, err := m.Run(rs, "pfctl", "-a", pfAnchor, "-f", "-"); err != nil {
			return err
		}
		if m.st.PFToken == "" {
			out, _ := m.Run("", "pfctl", "-E")
			if t := tokenRe.FindStringSubmatch(out); t != nil {
				m.st.PFToken = t[1]
			}
		}
		m.st.PF = true
	} else if m.st.PF {
		m.clearPF()
	}
	_ = m.save()
	if p.Exit {
		gw4 := defaultGateway(m, "-inet")
		for _, e := range p.Endpoints {
			if e.IsLoopback() {
				continue
			}
			fam := "-inet"
			gw := gw4
			if e.Is6() {
				fam, gw = "-inet6", defaultGateway(m, "-inet6")
			}
			key := fam + " " + e.String() + " " + gw
			if gw == "" || contains(m.st.HostRoutes, key) {
				continue
			}
			if _, err := m.Run("", "route", "-q", "-n", "add", fam, "-host", e.String(), gw); err == nil {
				m.st.HostRoutes = append(m.st.HostRoutes, key)
			}
		}
		want := []string{"-inet 0.0.0.0/1", "-inet 128.0.0.0/1"}
		if p.V6 {
			want = append(want, "-inet6 ::/1", "-inet6 8000::/1")
		}
		for _, r := range want {
			if contains(m.st.Routes, r) {
				continue
			}
			f := strings.Fields(r)
			if _, err := m.Run("", "route", "-q", "-n", "add", f[0], f[1], "-interface", p.If); err != nil {
				return err
			}
			m.st.Routes = append(m.st.Routes, r)
		}
		_ = m.save()
		if len(p.DNS) > 0 && m.st.DNS == nil {
			if err := m.setDNS(p.DNS); err != nil {
				return err
			}
		}
	} else {
		m.restoreDNS()
		m.clearRoutes()
	}
	m.lastKS = p.KillSwitch
	return m.save()
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func defaultGateway(m *Manager, fam string) string {
	out, err := m.Run("", "route", "-n", "get", fam, "default")
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && f[0] == "gateway:" {
			if a, err := netip.ParseAddr(strings.Split(f[1], "%")[0]); err == nil {
				return a.String()
			}
		}
	}
	return ""
}

func (m *Manager) services() []string {
	out, err := m.Run("", "networksetup", "-listallnetworkservices")
	if err != nil {
		return nil
	}
	var s []string
	for i, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if i == 0 || strings.HasPrefix(l, "*") || strings.TrimSpace(l) == "" {
			continue // header line and disabled services
		}
		s = append(s, strings.TrimSpace(l))
	}
	return s
}

func (m *Manager) setDNS(dns []netip.Addr) error {
	m.st.DNS = map[string][]string{}
	for _, svc := range m.services() {
		out, err := m.Run("", "networksetup", "-getdnsservers", svc)
		if err != nil {
			continue
		}
		orig := []string{"Empty"}
		if !strings.Contains(out, "aren't any") {
			orig = nil
			for _, l := range strings.Fields(out) {
				if a, err := netip.ParseAddr(l); err == nil {
					orig = append(orig, a.String())
				}
			}
		}
		m.st.DNS[svc] = orig
	}
	if err := m.save(); err != nil { // originals first
		return err
	}
	args := []string{}
	for _, d := range dns {
		args = append(args, d.String())
	}
	for svc := range m.st.DNS {
		if _, err := m.Run("", "networksetup", append([]string{"-setdnsservers", svc}, args...)...); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) restoreDNS() {
	for svc, orig := range m.st.DNS {
		if len(orig) == 0 {
			orig = []string{"Empty"}
		}
		_, _ = m.Run("", "networksetup", append([]string{"-setdnsservers", svc}, orig...)...)
	}
	m.st.DNS = nil
}

func (m *Manager) clearRoutes() {
	for _, r := range m.st.Routes {
		f := strings.Fields(r)
		_, _ = m.Run("", "route", "-q", "-n", "delete", f[0], f[1], "-interface", m.st.If)
	}
	for _, r := range m.st.HostRoutes {
		f := strings.Fields(r)
		_, _ = m.Run("", "route", "-q", "-n", "delete", f[0], "-host", f[1], f[2])
	}
	m.st.Routes, m.st.HostRoutes = nil, nil
}

func (m *Manager) clearPF() {
	_, _ = m.Run("", "pfctl", "-a", pfAnchor, "-F", "all")
	if m.st.PFToken != "" {
		_, _ = m.Run("", "pfctl", "-X", m.st.PFToken)
	}
	m.st.PF, m.st.PFToken = false, ""
}

// Restore undoes everything. With keepKillSwitch the pf block stays (fail closed after a
// crash) but routing and DNS are restored.
func (m *Manager) Restore(keepKillSwitch bool) error {
	if b, err := os.ReadFile(m.statePath()); err == nil {
		var st State
		if json.Unmarshal(b, &st) == nil && (st.If == "" || ifRe.MatchString(st.If)) {
			m.st = st
		}
	}
	m.restoreDNS()
	m.clearRoutes()
	if keepKillSwitch && m.st.PF {
		_, _ = m.Run(PFRules(Plan{If: m.st.If, KillSwitch: true, AllowLAN: true}), "pfctl", "-a", pfAnchor, "-f", "-")
		return m.save()
	}
	if m.st.PF {
		m.clearPF()
	}
	m.st = State{}
	return os.Remove(m.statePath())
}
