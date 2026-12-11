// SPDX-License-Identifier: AGPL-3.0-only
package app

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/findmichi/findmichi/proto"
	"github.com/findmichi/findmichi/server/internal/exit"
	"github.com/findmichi/findmichi/server/internal/ladder"
	"github.com/findmichi/findmichi/server/internal/tunnel"
)

const nativeSchema = `
CREATE TABLE IF NOT EXISTS acl_groups(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS device_groups(device_id INTEGER NOT NULL, group_id INTEGER NOT NULL, PRIMARY KEY(device_id, group_id));
`

func (a *App) migrate() error {
	if _, err := a.db.Exec(nativeSchema); err != nil {
		return err
	}
	have := map[string]bool{}
	rows, err := a.db.Query(`SELECT name FROM pragma_table_info('devices')`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var n string
		if rows.Scan(&n) == nil {
			have[n] = true
		}
	}
	_ = rows.Close()
	for _, c := range []string{"pubkey", "ipv4", "ipv6"} {
		if !have[c] {
			if _, err := a.db.Exec(`ALTER TABLE devices ADD COLUMN ` + c + ` TEXT NOT NULL DEFAULT ''`); err != nil { // #nosec G202 -- fixed column names
				return err
			}
		}
	}
	_, err = a.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS devices_pubkey ON devices(pubkey) WHERE pubkey<>'' AND status='active'`)
	return err
}

// tunnelKey loads or creates the server static key, sealed at rest.
func (a *App) tunnelKey() (proto.Keypair, error) {
	if enc := a.setting("tunnel_key", ""); enc != "" {
		p, err := a.open(enc)
		if err != nil {
			return proto.Keypair{}, errors.New("tunnel key cannot be decrypted (FM_SECRET_KEY changed?)")
		}
		return proto.KeypairFromPrivate([]byte(p))
	}
	k, err := proto.GenerateKeypair()
	if err != nil {
		return k, err
	}
	return k, a.setSetting("tunnel_key", a.seal(string(k.Private)))
}

// ula returns the instance's random ULA /64 (RFC 4193), created on first use.
func (a *App) ula() netip.Prefix {
	if p, err := netip.ParsePrefix(a.setting("ula_prefix", "")); err == nil {
		return p
	}
	var b [16]byte
	b[0] = 0xfd
	_, _ = rand.Read(b[1:6])
	p := netip.PrefixFrom(netip.AddrFrom16(b), 64)
	_ = a.setSetting("ula_prefix", p.String())
	return p
}

func (a *App) v4Prefix() netip.Prefix {
	p, _ := netip.ParsePrefix(a.cfg.VirtualCIDR)
	return p.Masked()
}

// allocIP returns the lowest free host address (the first host is kept for the server).
func (a *App) allocIP() (netip.Addr, netip.Addr, error) {
	p4 := a.v4Prefix()
	used := map[netip.Addr]bool{}
	rows, err := a.db.Query(`SELECT ipv4 FROM devices WHERE status='active' AND ipv4<>''`)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	for rows.Next() {
		var s string
		if rows.Scan(&s) == nil {
			if ad, err := netip.ParseAddr(s); err == nil {
				used[ad] = true
			}
		}
	}
	_ = rows.Close()
	ad := p4.Addr().Next().Next()
	for ; p4.Contains(ad); ad = ad.Next() {
		if !used[ad] && ad != p4.Masked().Addr() && !isBroadcast(ad, p4) {
			b4 := ad.As4()
			host := uint32(b4[2])<<8 | uint32(b4[3])
			u := a.ula().Addr().As16()
			binary.BigEndian.PutUint32(u[12:], host)
			return ad, netip.AddrFrom16(u), nil
		}
	}
	return netip.Addr{}, netip.Addr{}, errors.New("virtual network full")
}

func isBroadcast(ad netip.Addr, p netip.Prefix) bool {
	b := ad.As4()
	v := binary.BigEndian.Uint32(b[:])
	mask := uint32(1)<<(32-p.Bits()) - 1
	return v&mask == mask
}

// setupTunnel creates the hub; called from New.
func (a *App) setupTunnel() error {
	if err := a.migrate(); err != nil {
		return err
	}
	k, err := a.tunnelKey()
	if err != nil {
		return err
	}
	a.tunnelPub = k.Public
	a.hub = tunnel.New(k, a.v4Prefix(), a.ula(), a.log)
	a.hub.Now = func() time.Time { return a.Now() }
	a.hub.Banned = func(ip string) bool {
		return a.ladder.Remaining(ladder.ScopeTunnel, ladder.Keys(ip, "", "")) > 0
	}
	a.hub.Fail = func(ip string) {
		res, _ := a.ladder.Fail(ladder.ScopeTunnel, ladder.Keys(ip, "", ""))
		a.audit("-", ip, "tunnel_unknown_key", "fails="+strconv.Itoa(res.Fails))
	}
	if a.cfg.ExitNative {
		if err := a.setupExit(); err != nil {
			return err
		}
	}
	return a.reloadTunnel()
}

// exitAllowed applies the shared egress policy (same rules as the browser proxy).
func (a *App) exitAllowed(ip netip.Addr, port uint16) bool {
	if a.cfg.BlockPorts[int(port)] {
		return false
	}
	return a.egress.Allowed(net.IP(ip.Unmap().AsSlice()))
}

// setupExit starts the userspace internet exit for native clients.
func (a *App) setupExit() error {
	g4, g6 := a.hub.Gateways()
	res := &exit.Resolver{Upstream: a.cfg.DNSUpstream, Allowed: func(ip netip.Addr) bool { return a.egress.Allowed(net.IP(ip.AsSlice())) }}
	if res.Upstream == "" {
		res.Upstream = exit.SystemUpstream("/etc/resolv.conf")
	}
	x, err := exit.New(exit.Options{Gateway4: g4, Gateway6: g6, Allowed: a.exitAllowed,
		Virtual: []netip.Prefix{a.v4Prefix(), a.ula()}, DNS: res.Answer, Deliver: a.hub.Deliver,
		MTU: proto.MTU, MaxFlows: a.cfg.ExitMaxFlows, MaxFlowsPerSrc: a.cfg.ExitMaxFlowsPerDevice, Log: a.log})
	if err != nil {
		return err
	}
	a.exit = x
	a.hub.Exit = x
	return nil
}

// Hub exposes the tunnel hub to main (UDP listener).
func (a *App) Hub() *tunnel.Hub { return a.hub }

// reloadTunnel pushes the current native devices and ACL groups to the hub.
func (a *App) reloadTunnel() error {
	groups := map[int64]map[int64]bool{}
	rows, err := a.db.Query(`SELECT device_id, group_id FROM device_groups`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var d, g int64
		if rows.Scan(&d, &g) == nil {
			if groups[d] == nil {
				groups[d] = map[int64]bool{}
			}
			groups[d][g] = true
		}
	}
	_ = rows.Close()
	rows, err = a.db.Query(`SELECT id,name,pubkey,ipv4,ipv6,exit_allowed FROM devices WHERE status='active' AND kind='native'`)
	if err != nil {
		return err
	}
	var devs []*tunnel.Device
	for rows.Next() {
		var id int64
		var n, pk, v4, v6 string
		var ex bool
		if rows.Scan(&id, &n, &pk, &v4, &v6, &ex) != nil {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(pk)
		a4, err2 := netip.ParseAddr(v4)
		if err != nil || err2 != nil || len(raw) != 32 {
			continue
		}
		a6, _ := netip.ParseAddr(v6)
		d := &tunnel.Device{ID: id, Name: n, IPv4: a4, IPv6: a6, Groups: groups[id], Exit: ex}
		copy(d.Pub[:], raw)
		devs = append(devs, d)
	}
	_ = rows.Close()
	a.hub.Load(devs)
	return nil
}

func (a *App) defaultGroup() (int64, error) {
	if _, err := a.db.Exec(`INSERT OR IGNORE INTO acl_groups(name,created) VALUES('default',?)`, a.Now().Unix()); err != nil {
		return 0, err
	}
	var id int64
	err := a.db.QueryRow(`SELECT id FROM acl_groups WHERE name='default'`).Scan(&id)
	return id, err
}

// parsePub validates a base64 X25519 public key.
func parsePub(s string) ([]byte, bool) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, false
	}
	var zero [32]byte
	return b, string(b) != string(zero[:])
}

func (a *App) tunnelInfo() map[string]any {
	u := *a.cfg.PublicURL
	if u.Scheme == "https" {
		u.Scheme = "wss"
	} else {
		u.Scheme = "ws"
	}
	u.Path = "/api/v1/tunnel"
	return map[string]any{"server_public_key": base64.StdEncoding.EncodeToString(a.tunnelPub),
		"ws_url": u.String(), "udp": a.cfg.UDPPublic, "mtu": proto.MTU}
}

// TunnelHandler is the WebSocket fallback endpoint.
func (a *App) TunnelHandler() http.Handler {
	return a.hub.WSHandler(func(r *http.Request) string { return a.ip(r) })
}

// ---------- panel: native devices and ACL ----------

type nativeRow struct {
	ID               int64
	Name, IPv4, IPv6 string
	Created, Seen    int64
	Online           string
	Exit             bool
	Groups           map[int64]bool
}

type groupRow struct {
	ID      int64
	Name    string
	Members int
}

func (a *App) nativeList() ([]nativeRow, []groupRow) {
	online := a.hub.Online()
	var list []nativeRow
	rows, err := a.db.Query(`SELECT id,name,ipv4,ipv6,created,exit_allowed FROM devices WHERE status='active' AND kind='native' ORDER BY id`)
	if err == nil {
		for rows.Next() {
			var d nativeRow
			if rows.Scan(&d.ID, &d.Name, &d.IPv4, &d.IPv6, &d.Created, &d.Exit) == nil {
				d.Online = ipOnly(online[d.ID])
				d.Groups = map[int64]bool{}
				list = append(list, d)
			}
		}
		_ = rows.Close()
	}
	idx := map[int64]*nativeRow{}
	for i := range list {
		idx[list[i].ID] = &list[i]
	}
	var groups []groupRow
	rows, err = a.db.Query(`SELECT g.id,g.name,(SELECT COUNT(*) FROM device_groups dg JOIN devices d ON d.id=dg.device_id WHERE dg.group_id=g.id AND d.status='active') FROM acl_groups g ORDER BY g.name`)
	if err == nil {
		for rows.Next() {
			var g groupRow
			if rows.Scan(&g.ID, &g.Name, &g.Members) == nil {
				groups = append(groups, g)
			}
		}
		_ = rows.Close()
	}
	rows, err = a.db.Query(`SELECT device_id,group_id FROM device_groups`)
	if err == nil {
		for rows.Next() {
			var d, g int64
			if rows.Scan(&d, &g) == nil && idx[d] != nil {
				idx[d].Groups[g] = true
			}
		}
		_ = rows.Close()
	}
	return list, groups
}

func ipOnly(addr string) string {
	if addr == "" {
		return ""
	}
	if h, p, err := net.SplitHostPort(addr); err == nil {
		if p == "ws" {
			return h + " (WebSocket)"
		}
		return h + " (UDP)"
	}
	return addr
}

func (a *App) nativePage(w http.ResponseWriter, _ *http.Request, s *session) {
	list, groups := a.nativeList()
	d := a.base(s)
	d["Native"], d["Groups"], d["ServerKey"], d["CIDR"], d["ULA"] = list, groups, base64.StdEncoding.EncodeToString(a.tunnelPub), a.v4Prefix().String(), a.ula().String()
	d["ExitOn"] = a.exit != nil
	if a.exit != nil {
		d["ExitFlows"] = a.exit.Flows()
	}
	a.render(w, 200, "native", d)
}

func (a *App) aclPage(w http.ResponseWriter, r *http.Request, s *session) {
	list, groups := a.nativeList()
	d := a.base(s)
	d["Native"], d["Groups"], d["Err"] = list, groups, r.URL.Query().Get("err") == "1"
	a.render(w, 200, "acl", d)
}

func groupName(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 1 || len(s) > 32 {
		return "", false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "", false
		}
	}
	return s, true
}

func (a *App) aclCreate(w http.ResponseWriter, r *http.Request, s *session) {
	n, ok := groupName(r.PostFormValue("name"))
	if !ok {
		http.Redirect(w, r, "/acl?err=1", http.StatusSeeOther)
		return
	}
	if _, err := a.db.Exec(`INSERT OR IGNORE INTO acl_groups(name,created) VALUES(?,?)`, n, a.Now().Unix()); err == nil {
		a.audit(s.username, a.ip(r), "acl_group_created", "name="+n)
	}
	http.Redirect(w, r, "/acl", http.StatusSeeOther)
}

func (a *App) aclDelete(w http.ResponseWriter, r *http.Request, s *session) {
	if id, ok := pathID(r); ok {
		_, _ = a.db.Exec(`DELETE FROM device_groups WHERE group_id=?`, id)
		if _, err := a.db.Exec(`DELETE FROM acl_groups WHERE id=?`, id); err == nil {
			a.audit(s.username, a.ip(r), "acl_group_deleted", "id="+strconv.FormatInt(id, 10))
		}
		_ = a.reloadTunnel()
	}
	http.Redirect(w, r, "/acl", http.StatusSeeOther)
}

func (a *App) aclMember(w http.ResponseWriter, r *http.Request, s *session) {
	dev, err1 := strconv.ParseInt(r.PostFormValue("device"), 10, 64)
	grp, err2 := strconv.ParseInt(r.PostFormValue("group"), 10, 64)
	on := r.PostFormValue("on") == "1"
	if err1 != nil || err2 != nil {
		http.Redirect(w, r, "/acl?err=1", http.StatusSeeOther)
		return
	}
	var n int
	_ = a.db.QueryRow(`SELECT (SELECT COUNT(*) FROM devices WHERE id=? AND status='active' AND kind='native') + (SELECT COUNT(*) FROM acl_groups WHERE id=?)`, dev, grp).Scan(&n)
	if n != 2 {
		http.Redirect(w, r, "/acl?err=1", http.StatusSeeOther)
		return
	}
	if on {
		_, err1 = a.db.Exec(`INSERT OR IGNORE INTO device_groups(device_id,group_id) VALUES(?,?)`, dev, grp)
	} else {
		_, err1 = a.db.Exec(`DELETE FROM device_groups WHERE device_id=? AND group_id=?`, dev, grp)
	}
	if err1 == nil {
		a.audit(s.username, a.ip(r), "acl_member", "device="+strconv.FormatInt(dev, 10)+" group="+strconv.FormatInt(grp, 10)+" on="+strconv.FormatBool(on))
		_ = a.reloadTunnel()
	}
	http.Redirect(w, r, "/acl", http.StatusSeeOther)
}

func (a *App) nativeRevoke(w http.ResponseWriter, r *http.Request, s *session) {
	if id, ok := pathID(r); ok {
		if _, err := a.db.Exec(`UPDATE devices SET status='revoked' WHERE id=? AND kind='native'`, id); err == nil {
			_, _ = a.db.Exec(`DELETE FROM device_groups WHERE device_id=?`, id)
			_ = a.reloadTunnel()
			a.audit(s.username, a.ip(r), "device_revoked", "id="+strconv.FormatInt(id, 10)+" kind=native")
		}
	}
	http.Redirect(w, r, "/native", http.StatusSeeOther)
}

// nativeExit sets the admin exit permission of a native device (audited).
func (a *App) nativeExit(w http.ResponseWriter, r *http.Request, s *session) {
	id, ok := pathID(r)
	v := r.PostFormValue("allow") == "1"
	if ok {
		res, err := a.db.Exec(`UPDATE devices SET exit_allowed=? WHERE id=? AND status='active' AND kind='native'`, v, id)
		if n, _ := res.RowsAffected(); err == nil && n == 1 {
			a.audit(s.username, a.ip(r), "device_exit", "id="+strconv.FormatInt(id, 10)+" kind=native allow="+strconv.FormatBool(v))
			_ = a.reloadTunnel()
		}
	}
	http.Redirect(w, r, "/native", http.StatusSeeOther)
}
