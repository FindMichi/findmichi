// SPDX-License-Identifier: AGPL-3.0-only
package app

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/findmichi/findmichi/server/internal/auth"
	"github.com/findmichi/findmichi/server/internal/ladder"
)

// extFS holds the built browser extension (copied in at image build time).
//
//go:embed all:extbundle
var extFS embed.FS

func pathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

func cleanLabel(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, c := range s {
		if c >= 0x20 && c != 0x7f && b.Len() < 48 {
			b.WriteRune(c)
		}
	}
	if !utf8.ValidString(b.String()) {
		return ""
	}
	return b.String()
}

type devRow struct {
	ID                 int64
	Name, Kind, Status string
	Exit               bool
	Created, Seen      int64
	Up, Down           int64
}

func (a *App) devices(w http.ResponseWriter, _ *http.Request, s *session) {
	rows, err := a.db.Query(`SELECT id,name,kind,status,exit_allowed,created,last_seen,bytes_up,bytes_down FROM devices WHERE status='active' AND kind='browser' ORDER BY id`)
	var list []devRow
	if err == nil {
		for rows.Next() {
			var d devRow
			if rows.Scan(&d.ID, &d.Name, &d.Kind, &d.Status, &d.Exit, &d.Created, &d.Seen, &d.Up, &d.Down) == nil {
				list = append(list, d)
			}
		}
		_ = rows.Close()
	}
	d := a.base(s)
	d["Devices"] = list
	a.render(w, 200, "devices", d)
}

func (a *App) deviceRevoke(w http.ResponseWriter, r *http.Request, s *session) {
	id, ok := pathID(r)
	if ok {
		if _, err := a.db.Exec(`UPDATE devices SET status='revoked' WHERE id=?`, id); err == nil {
			a.reg.revoke(id)
			_ = a.reloadTunnel()
			a.audit(s.username, a.ip(r), "device_revoked", "id="+strconv.FormatInt(id, 10))
		}
	}
	http.Redirect(w, r, "/devices", http.StatusSeeOther)
}

func (a *App) deviceExit(w http.ResponseWriter, r *http.Request, s *session) {
	id, ok := pathID(r)
	v := r.PostFormValue("allow") == "1"
	if ok {
		if _, err := a.db.Exec(`UPDATE devices SET exit_allowed=? WHERE id=? AND status='active'`, v, id); err == nil {
			a.reg.setExit(id, v)
			a.audit(s.username, a.ip(r), "device_exit", "id="+strconv.FormatInt(id, 10)+" allow="+strconv.FormatBool(v))
		}
	}
	http.Redirect(w, r, "/devices", http.StatusSeeOther)
}

type codeRow struct {
	ID               int64
	Label            string
	Created, Expires int64
}

func (a *App) pairingData(s *session) map[string]any {
	rows, err := a.db.Query(`SELECT id,label,created,expires FROM pairing_codes WHERE used=0 AND expires>? ORDER BY id DESC`, a.Now().Unix())
	var list []codeRow
	if err == nil {
		for rows.Next() {
			var c codeRow
			if rows.Scan(&c.ID, &c.Label, &c.Created, &c.Expires) == nil {
				list = append(list, c)
			}
		}
		_ = rows.Close()
	}
	d := a.base(s)
	d["Codes"] = list
	d["PublicURL"] = a.cfg.PublicURL.String()
	return d
}

func (a *App) pairing(w http.ResponseWriter, _ *http.Request, s *session) {
	a.render(w, 200, "pairing", a.pairingData(s))
}

func (a *App) pairingCreate(w http.ResponseWriter, r *http.Request, s *session) {
	ttl, err := strconv.Atoi(r.PostFormValue("ttl"))
	if err != nil || ttl < 5 || ttl > 1440 {
		ttl = 15
	}
	code := auth.PairingCode()
	label := cleanLabel(r.PostFormValue("label"))
	if label == "" {
		label = "Device"
	}
	now := a.Now()
	if _, err := a.db.Exec(`INSERT INTO pairing_codes(code_hash,label,created,expires) VALUES(?,?,?,?)`,
		auth.HashToken(auth.NormalizeCode(code)), label, now.Unix(), now.Add(time.Duration(ttl)*time.Minute).Unix()); err != nil {
		a.msg(w, 500, "Error", "Could not create a code.")
		return
	}
	a.audit(s.username, a.ip(r), "pairing_code_created", "label="+label+" ttl="+strconv.Itoa(ttl)+"m")
	d := a.pairingData(s)
	d["NewCode"] = code
	d["NewTTL"] = ttl
	a.render(w, 200, "pairing", d)
}

func (a *App) pairingDelete(w http.ResponseWriter, r *http.Request, s *session) {
	if id, ok := pathID(r); ok {
		_, _ = a.db.Exec(`DELETE FROM pairing_codes WHERE id=?`, id)
		a.audit(s.username, a.ip(r), "pairing_code_deleted", "id="+strconv.FormatInt(id, 10))
	}
	http.Redirect(w, r, "/pairing", http.StatusSeeOther)
}

func (a *App) bans(w http.ResponseWriter, _ *http.Request, s *session) {
	list, _ := a.ladder.List()
	d := a.base(s)
	d["Bans"] = list
	d["Steps"] = a.steps()
	a.render(w, 200, "bans", d)
}

func (a *App) bansClear(w http.ResponseWriter, r *http.Request, s *session) {
	id, _ := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	if id < 0 {
		id = 0
	}
	if id == 0 && r.PostFormValue("all") != "1" {
		http.Redirect(w, r, "/bans", http.StatusSeeOther)
		return
	}
	_ = a.ladder.Clear(id)
	a.audit(s.username, a.ip(r), "ban_cleared", "id="+strconv.FormatInt(id, 10))
	http.Redirect(w, r, "/bans", http.StatusSeeOther)
}

func (a *App) settings(w http.ResponseWriter, _ *http.Request, s *session) {
	d := a.base(s)
	d["ExitDefault"] = a.exitDefault()
	d["Steps"] = a.steps()
	d["CIDR"] = a.cfg.VirtualCIDR
	d["BlockPrivate"] = a.cfg.BlockPrivate
	a.render(w, 200, "settings", d)
}

func (a *App) settingsPost(w http.ResponseWriter, r *http.Request, s *session) {
	_ = a.setSetting("exit_default", strconv.FormatBool(r.PostFormValue("exit_default") == "1"))
	var steps []ladder.Step
	for i := 0; i < 5; i++ {
		f, e1 := strconv.Atoi(r.PostFormValue("fails" + strconv.Itoa(i)))
		sec, e2 := strconv.Atoi(r.PostFormValue("ban" + strconv.Itoa(i)))
		if e1 == nil && e2 == nil {
			steps = append(steps, ladder.Step{Fails: f, Ban: time.Duration(sec) * time.Second})
		}
	}
	d := a.base(s)
	if ladder.Validate(steps) {
		b, _ := json.Marshal(steps)
		_ = a.setSetting("ban_ladder", string(b))
		d["Saved"] = true
	} else {
		d["Error"] = "Ban ladder not saved: thresholds must increase and durations must be 1 s to 365 days."
	}
	a.audit(s.username, a.ip(r), "settings_changed", "")
	d["ExitDefault"] = a.exitDefault()
	d["Steps"] = a.steps()
	d["CIDR"] = a.cfg.VirtualCIDR
	d["BlockPrivate"] = a.cfg.BlockPrivate
	a.render(w, 200, "settings", d)
}

type auditRow struct {
	TS                       int64
	Actor, IP, Event, Detail string
}

func (a *App) auditPage(w http.ResponseWriter, _ *http.Request, s *session) {
	rows, err := a.db.Query(`SELECT ts,actor,ip,event,detail FROM audit ORDER BY id DESC LIMIT 300`)
	var list []auditRow
	if err == nil {
		for rows.Next() {
			var e auditRow
			if rows.Scan(&e.TS, &e.Actor, &e.IP, &e.Event, &e.Detail) == nil {
				list = append(list, e)
			}
		}
		_ = rows.Close()
	}
	d := a.base(s)
	d["Entries"] = list
	a.render(w, 200, "audit", d)
}

// ---------- download page + per-instance extension zip ----------

// ExtensionZip builds the preconfigured extension from the embedded bundle. Only the
// generated config.json differs from the store build; no user input reaches file paths.
func (a *App) ExtensionZip() ([]byte, error) {
	sub, err := fs.Sub(extFS, "extbundle")
	if err != nil {
		return nil, err
	}
	if _, err := fs.Stat(sub, "manifest.json"); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	mod := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	err = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || p == "config.json" || strings.HasPrefix(d.Name(), ".") {
			return err
		}
		b, err := fs.ReadFile(sub, p)
		if err != nil {
			return err
		}
		f, err := zw.CreateHeader(&zip.FileHeader{Name: p, Method: zip.Deflate, Modified: mod})
		if err != nil {
			return err
		}
		_, err = f.Write(b)
		return err
	})
	if err != nil {
		return nil, err
	}
	cfg, _ := json.MarshalIndent(map[string]string{"server": a.cfg.PublicURL.String()}, "", "  ")
	f, err := zw.CreateHeader(&zip.FileHeader{Name: "config.json", Method: zip.Deflate, Modified: mod})
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(cfg); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (a *App) download(w http.ResponseWriter, _ *http.Request) {
	d := map[string]any{"PublicURL": a.cfg.PublicURL.String()}
	if z, err := a.ExtensionZip(); err == nil {
		s := sha256.Sum256(z)
		d["ZipSHA"] = hex.EncodeToString(s[:])
		d["ZipOK"] = true
	}
	a.render(w, 200, "download", d)
}

func (a *App) downloadZip(w http.ResponseWriter, _ *http.Request) {
	z, err := a.ExtensionZip()
	if err != nil {
		http.Error(w, "extension bundle not included in this build", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="findmichi-extension.zip"`)
	_, _ = w.Write(z)
}

// ---------- device API (extension) ----------

type pairReq struct {
	Code      string `json:"code"`
	Client    string `json:"client"`
	InstallID string `json:"install_id"`
	FP        string `json:"fp"`
	Kind      string `json:"kind"`
	PublicKey string `json:"public_key"`
}

func (a *App) apiPair(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "json required"})
		return
	}
	var req pairReq
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	keys := ladder.Keys(a.ip(r), req.InstallID, req.FP)
	if !a.guard(w, r, ladder.ScopePair, keys, true) {
		return
	}
	var pub []byte
	switch req.Kind {
	case "", "browser":
		req.Kind = "browser"
	case "native":
		var ok bool
		if pub, ok = parsePub(req.PublicKey); !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid public key"})
			return
		}
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	code := auth.NormalizeCode(req.Code)
	a.pairMu.Lock() // serialises address allocation and the device limit check
	defer a.pairMu.Unlock()
	now := a.Now()
	exit := a.exitDefault() // read before the transaction: the pool has a single connection
	var v4, v6 netip.Addr
	var grp int64
	if req.Kind == "native" {
		var err error
		if grp, err = a.defaultGroup(); err == nil {
			v4, v6, err = a.allocIP()
		}
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "no free virtual address"})
			return
		}
	}
	tx, err := a.db.Begin()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "internal error"})
		return
	}
	defer func() { _ = tx.Rollback() }()
	var id int64
	var label string
	err = tx.QueryRow(`SELECT id,label FROM pairing_codes WHERE code_hash=? AND used=0 AND expires>?`, auth.HashToken(code), now.Unix()).Scan(&id, &label)
	if err != nil || len(code) != 20 {
		_ = tx.Rollback()
		a.fail(r, ladder.ScopePair, keys, "pair_fail")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "pairing code is not valid or has expired"})
		return
	}
	var n int
	_ = tx.QueryRow(`SELECT COUNT(*) FROM devices WHERE status='active'`).Scan(&n)
	if n >= a.cfg.MaxDevices {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "device limit reached"})
		return
	}
	if res, err := tx.Exec(`UPDATE pairing_codes SET used=1 WHERE id=? AND used=0`, id); err != nil {
		return
	} else if c, _ := res.RowsAffected(); c != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "pairing code is not valid or has expired"})
		return
	}
	user := "d" + auth.RandomToken(9)
	secret := auth.RandomToken(32)
	iid := ""
	if len(keys) > 1 && keys[1].Kind == ladder.KindInstall {
		iid = keys[1].Value
	}
	pk, s4, s6 := "", "", ""
	if req.Kind == "native" {
		pk, s4, s6 = base64.StdEncoding.EncodeToString(pub), v4.String(), v6.String()
	}
	res, err := tx.Exec(`INSERT INTO devices(name,kind,username,secret_hash,install_id,exit_allowed,status,created,pubkey,ipv4,ipv6) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		label, req.Kind, user, auth.HashToken(secret), iid, exit, "active", now.Unix(), pk, s4, s6)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "device could not be enrolled"})
		return
	}
	did, _ := res.LastInsertId()
	if req.Kind == "native" {
		if _, err := tx.Exec(`INSERT INTO device_groups(device_id,group_id) VALUES(?,?)`, did, grp); err != nil {
			writeJSON(w, 500, map[string]string{"error": "internal error"})
			return
		}
	}
	if err := tx.Commit(); err != nil {
		writeJSON(w, 500, map[string]string{"error": "internal error"})
		return
	}
	_ = a.ladder.Success(ladder.ScopePair, keys)
	a.audit("-", a.ip(r), "device_paired", "id="+strconv.FormatInt(did, 10)+" kind="+req.Kind+" client="+cleanLabel(req.Client))
	if req.Kind == "native" {
		_ = a.reloadTunnel()
		out := a.tunnelInfo()
		out["device_name"], out["ipv4"], out["ipv6"] = label, s4, s6
		writeJSON(w, http.StatusOK, out)
		return
	}
	a.reg.put(did, label, user, auth.HashToken(secret), exit)
	writeJSON(w, http.StatusOK, map[string]any{
		"device_name": label, "username": user, "password": secret,
		"proxy":  map[string]any{"scheme": "https", "host": a.proxyHost(), "port": a.cfg.ProxyPort},
		"bypass": []string{a.cfg.PublicURL.Hostname()},
	})
}

func (a *App) deviceAuth(r *http.Request) *device {
	u, p, ok := r.BasicAuth()
	if !ok {
		return nil
	}
	return a.reg.check(u, p)
}

func (a *App) apiDevice(w http.ResponseWriter, r *http.Request) {
	if !a.authLim.allow("dev:" + a.ip(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "slow down"})
		return
	}
	d := a.deviceAuth(r)
	if d == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown device"})
		return
	}
	writeJSON(w, 200, map[string]any{"device_name": d.name, "exit": d.exit.Load()})
}

func (a *App) apiUnpair(w http.ResponseWriter, r *http.Request) {
	d := a.deviceAuth(r)
	if d == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown device"})
		return
	}
	_, _ = a.db.Exec(`UPDATE devices SET status='revoked' WHERE id=?`, d.id)
	a.reg.revoke(d.id)
	a.audit("-", a.ip(r), "device_unpaired", "id="+strconv.FormatInt(d.id, 10))
	writeJSON(w, 200, map[string]bool{"ok": true})
}
