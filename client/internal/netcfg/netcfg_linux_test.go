// SPDX-License-Identifier: Apache-2.0

//go:build linux

package netcfg

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuleset(t *testing.T) {
	if Ruleset(Plan{If: "fm0"}) != "" {
		t.Fatal("no exit, no kill switch: no table expected")
	}
	ks := Ruleset(Plan{If: "fm0", Exit: true, KillSwitch: true, AllowLAN: true, Addr4: netip.MustParseAddr("10.88.0.2")})
	for _, want := range []string{"meta mark 0x464d accept", `oifname "fm0" accept`, "udp dport 53 counter reject", "reject with icmpx admin-prohibited", "192.168.0.0/16", "fib saddr type != local drop"} {
		if !strings.Contains(ks, want) {
			t.Errorf("kill switch ruleset lacks %q", want)
		}
	}
	// DNS must be rejected before the LAN accept (router resolvers are on the LAN).
	if strings.Index(ks, "udp dport 53") > strings.Index(ks, "192.168.0.0/16") {
		t.Error("DNS rule must precede the LAN rule")
	}
	nolan := Ruleset(Plan{If: "fm0", Exit: true, KillSwitch: true})
	if strings.Contains(nolan, "192.168.0.0/16") {
		t.Error("LAN must not be allowed when AllowLAN is off")
	}
	v6 := Ruleset(Plan{If: "fm0", Exit: true})
	if !strings.Contains(v6, "meta nfproto ipv6 counter reject") {
		t.Error("IPv6 must be blocked when the tunnel has no IPv6")
	}
	if strings.Contains(Ruleset(Plan{If: "fm0", Exit: true, V6: true}), "nfproto ipv6") {
		t.Error("IPv6 must not be blocked when tunnelled")
	}
}

func TestValidate(t *testing.T) {
	for _, bad := range []Plan{{If: "fm0;reboot"}, {If: ""}, {If: "fm0", DNS: []netip.Addr{{}}}} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

type rec struct{ cmds []string }

func (r *rec) run(stdin, name string, args ...string) error {
	r.cmds = append(r.cmds, name+" "+strings.Join(args, " "))
	return nil
}

func TestApplyRestore(t *testing.T) {
	d := t.TempDir()
	rc := filepath.Join(d, "resolv.conf")
	orig := "nameserver 192.168.1.1\n"
	if err := os.WriteFile(rc, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &rec{}
	m := &Manager{Dir: filepath.Join(d, "st"), ResolvConf: rc, Run: r.run}
	p := Plan{If: "fm0", Exit: true, V6: true, KillSwitch: true, AllowLAN: true, DNS: []netip.Addr{netip.MustParseAddr("10.88.0.1")}}
	if err := m.Apply(p); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(rc)
	if string(b) != ResolvConf(p.DNS) || !m.Pending() {
		t.Fatalf("resolv.conf not set: %q", b)
	}
	joined := strings.Join(r.cmds, "\n")
	for _, want := range []string{"nft -f -", "ip -4 rule add not fwmark 0x464d table 17997", "ip -6 route replace default dev fm0 table 17997", "suppress_prefixlength 0"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in\n%s", want, joined)
		}
	}
	// A crash: a fresh manager restores from the state file, keeping the kill switch.
	m2 := &Manager{Dir: m.Dir, ResolvConf: rc, Run: (&rec{}).run}
	if err := m2.Restore(true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(rc); string(b) != orig {
		t.Fatalf("resolv.conf not restored: %q", b)
	}
	if !m2.Pending() {
		t.Fatal("kill switch state must survive a crash cleanup")
	}
	if err := m2.Restore(false); err != nil || m2.Pending() {
		t.Fatal("full restore must remove the state file", err)
	}
}

func TestRestoreLeavesForeignResolvConf(t *testing.T) {
	d := t.TempDir()
	rc := filepath.Join(d, "resolv.conf")
	_ = os.WriteFile(rc, []byte("nameserver 192.168.1.1\n"), 0o644)
	m := &Manager{Dir: filepath.Join(d, "st"), ResolvConf: rc, Run: (&rec{}).run}
	_ = m.Apply(Plan{If: "fm0", Exit: true, DNS: []netip.Addr{netip.MustParseAddr("10.88.0.1")}})
	_ = os.WriteFile(rc, []byte("nameserver 9.9.9.9\n"), 0o644) // another tool rewrote it
	_ = m.Restore(false)
	if b, _ := os.ReadFile(rc); string(b) != "nameserver 9.9.9.9\n" {
		t.Fatal("must not overwrite a resolv.conf changed by someone else")
	}
}
