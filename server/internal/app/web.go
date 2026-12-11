// SPDX-License-Identifier: AGPL-3.0-only
package app

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/findmichi/findmichi/server/internal/auth"
	"github.com/findmichi/findmichi/server/internal/ladder"
)

//go:embed web
var webFS embed.FS

const (
	idleTimeout  = 30 * time.Minute
	absTimeout   = 12 * time.Hour
	cookieSess   = "__Host-fm_session"
	cookiePre    = "__Host-fm_pre"
	maxFormBytes = 16 << 10
)

var tmpl = template.Must(template.New("").Funcs(template.FuncMap{
	"ts": func(t int64) string {
		if t == 0 {
			return "never"
		}
		return time.Unix(t, 0).UTC().Format("2006-01-02 15:04 UTC")
	},
	"tm":   func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
	"dur":  humanDur,
	"mb":   func(b int64) string { return fmt.Sprintf("%.1f MB", float64(b)/1e6) },
	"inc":  func(i int) int { return i + 1 },
	"secs": func(d time.Duration) int64 { return int64(d.Seconds()) },
}).ParseFS(webFS, "web/templates/*.html"))

func humanDur(d time.Duration) string {
	switch {
	case d >= 24*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	case d >= time.Minute:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%ds", int(d.Seconds()))
}

type session struct {
	idHash, stage, csrf string
	adminID             int64
	username            string
}

// Handler returns the panel + API handler with security headers.
func (a *App) Handler() http.Handler {
	m := http.NewServeMux()
	static, _ := fs.Sub(webFS, "web/static")
	m.Handle("GET /static/", http.StripPrefix("/static/", cacheStatic(http.FileServer(http.FS(static)))))
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	m.HandleFunc("GET /{$}", a.root)
	m.HandleFunc("GET /setup", a.setupGet)
	m.HandleFunc("POST /setup", a.form(a.setupPost))
	m.HandleFunc("POST /setup/account", a.form(a.setupAccount))
	m.HandleFunc("GET /setup/totp.png", a.setupQR)
	m.HandleFunc("POST /setup/totp", a.form(a.setupTOTP))
	m.HandleFunc("GET /login", a.loginGet)
	m.HandleFunc("POST /login", a.form(a.loginPost))
	m.HandleFunc("GET /login/2fa", a.twofaGet)
	m.HandleFunc("POST /login/2fa", a.form(a.twofaPost))
	m.HandleFunc("POST /logout", a.admin(a.logout))
	m.HandleFunc("GET /devices", a.admin(a.devices))
	m.HandleFunc("POST /devices/{id}/revoke", a.admin(a.deviceRevoke))
	m.HandleFunc("POST /devices/{id}/exit", a.admin(a.deviceExit))
	m.HandleFunc("POST /native/{id}/exit", a.admin(a.nativeExit))
	m.HandleFunc("GET /pairing", a.admin(a.pairing))
	m.HandleFunc("POST /pairing", a.admin(a.pairingCreate))
	m.HandleFunc("POST /pairing/{id}/delete", a.admin(a.pairingDelete))
	m.HandleFunc("GET /bans", a.admin(a.bans))
	m.HandleFunc("POST /bans/clear", a.admin(a.bansClear))
	m.HandleFunc("GET /settings", a.admin(a.settings))
	m.HandleFunc("POST /settings", a.admin(a.settingsPost))
	m.HandleFunc("GET /welcome", a.admin(a.welcome))
	m.HandleFunc("GET /audit", a.admin(a.auditPage))
	m.HandleFunc("GET /download", a.download)
	m.HandleFunc("GET /download/findmichi-extension.zip", a.downloadZip)
	m.HandleFunc("POST /api/v1/pair", a.apiPair)
	m.HandleFunc("GET /api/v1/device", a.apiDevice)
	m.HandleFunc("POST /api/v1/device/unpair", a.apiUnpair)
	m.Handle("GET /api/v1/tunnel", a.TunnelHandler())
	m.HandleFunc("GET /native", a.admin(a.nativePage))
	m.HandleFunc("GET /acl", a.admin(a.aclPage))
	m.HandleFunc("POST /acl", a.admin(a.aclCreate))
	m.HandleFunc("POST /acl/{id}/delete", a.admin(a.aclDelete))
	m.HandleFunc("POST /acl/member", a.admin(a.aclMember))
	m.HandleFunc("POST /native/{id}/revoke", a.admin(a.nativeRevoke))
	return a.secure(m)
}

func cacheStatic(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		h.ServeHTTP(w, r)
	})
}

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
	"form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"

func (a *App) secure(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", csp)
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		// "same-origin": nothing leaks cross-site, and browsers still send the real Origin
		// header on same-origin form POSTs (with "no-referrer" it becomes the literal "null").
		hd.Set("Referrer-Policy", "same-origin")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin")
		hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
		hd.Set("Cache-Control", "no-store")
		if a.cfg.PublicURL.Scheme == "https" {
			hd.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		h.ServeHTTP(w, r)
	})
}

func (a *App) ip(r *http.Request) string { return ClientIP(r, a.cfg.Trusted) }

func (a *App) render(w http.ResponseWriter, code int, name string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["Page"] = name
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		a.log.Error("template", "name", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = buf.WriteTo(w)
}

func (a *App) msg(w http.ResponseWriter, code int, title, text string) {
	a.render(w, code, "message", map[string]any{"Title": title, "Text": text})
}

// ---------- cookies, sessions, CSRF ----------

func (a *App) setCookie(w http.ResponseWriter, name, val string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: val, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

// preToken returns the anti-CSRF token for unauthenticated forms (HMAC of a random cookie).
func (a *App) preToken(w http.ResponseWriter, r *http.Request) string {
	c, err := r.Cookie(cookiePre)
	v := ""
	if err == nil && len(c.Value) == 43 {
		v = c.Value
	} else {
		v = auth.RandomToken(32)
		a.setCookie(w, cookiePre, v, 3600)
	}
	return a.mac(a.csrfKey, "pre:"+v)
}

// sameOrigin is the CSRF origin check. A present Origin must equal our public origin.
// Browsers may send the opaque value "null" (e.g. under Referrer-Policy: no-referrer);
// like an absent Origin it is accepted only when the browser itself reports that the
// request is same-origin. Anything else is rejected (fail closed). The CSRF token is
// still required by the callers.
func (a *App) sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	want := a.cfg.PublicURL.Scheme + "://" + a.cfg.PublicURL.Host
	if o != "" && o != "null" {
		return o == want
	}
	return r.Header.Get("Sec-Fetch-Site") == "same-origin"
}

// form wraps unauthenticated POST handlers with Origin + CSRF checks.
func (a *App) form(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookiePre)
		if !a.sameOrigin(r) || err != nil || !auth.Equal(r.PostFormValue("csrf"), a.mac(a.csrfKey, "pre:"+c.Value)) {
			a.msg(w, http.StatusForbidden, "Request rejected", "The form expired or came from another site. Reload the page and try again.")
			return
		}
		h(w, r)
	}
}

func (a *App) newSession(w http.ResponseWriter, adminID int64, stage string) {
	id := auth.RandomToken(32)
	now := a.Now().Unix()
	_, _ = a.db.Exec(`INSERT INTO sessions(id_hash,admin_id,stage,csrf,created,last_seen) VALUES(?,?,?,?,?,?)`,
		auth.HashToken(id), adminID, stage, auth.RandomToken(32), now, now)
	a.setCookie(w, cookieSess, id, 0)
}

func (a *App) loadSession(r *http.Request, stage string) *session {
	c, err := r.Cookie(cookieSess)
	if err != nil || len(c.Value) != 43 {
		return nil
	}
	s := &session{idHash: auth.HashToken(c.Value)}
	var created, last int64
	err = a.db.QueryRow(`SELECT s.admin_id,s.stage,s.csrf,s.created,s.last_seen,ad.username FROM sessions s JOIN admins ad ON ad.id=s.admin_id WHERE s.id_hash=?`,
		s.idHash).Scan(&s.adminID, &s.stage, &s.csrf, &created, &last, &s.username)
	now := a.Now()
	if err != nil || s.stage != stage {
		return nil
	}
	if now.Sub(time.Unix(last, 0)) > idleTimeout || now.Sub(time.Unix(created, 0)) > absTimeout {
		_, _ = a.db.Exec(`DELETE FROM sessions WHERE id_hash=?`, s.idHash)
		return nil
	}
	_, _ = a.db.Exec(`UPDATE sessions SET last_seen=? WHERE id_hash=?`, now.Unix(), s.idHash)
	return s
}

type adminHandler func(http.ResponseWriter, *http.Request, *session)

// admin enforces a full (password + TOTP) session and, for POST, Origin + session CSRF token.
func (a *App) admin(h adminHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s := a.loadSession(r, "full")
		if s == nil {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			a.msg(w, http.StatusUnauthorized, "Signed out", "Your session has ended. Sign in again.")
			return
		}
		if r.Method == http.MethodPost && (!a.sameOrigin(r) || !auth.Equal(r.PostFormValue("csrf"), s.csrf)) {
			a.msg(w, http.StatusForbidden, "Request rejected", "The form expired or came from another site. Reload the page and try again.")
			return
		}
		h(w, r, s)
	}
}

func (a *App) base(s *session) map[string]any {
	return map[string]any{"CSRF": s.csrf, "User": s.username, "Admin": true}
}

func (a *App) root(w http.ResponseWriter, r *http.Request) {
	switch {
	case !a.enrolled():
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
	case a.loadSession(r, "full") != nil:
		http.Redirect(w, r, "/devices", http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	}
}

// ---------- ban ladder helpers ----------

func (a *App) panelKeys(r *http.Request) []ladder.Key {
	fp := r.PostFormValue("fp")
	srv := auth.HashToken(r.UserAgent() + "|" + r.Header.Get("Accept-Language"))
	return ladder.Keys(a.ip(r), "", fp, srv)
}

// guard returns false (and writes 429) if the client is banned or rate limited.
func (a *App) guard(w http.ResponseWriter, r *http.Request, scope string, keys []ladder.Key, api bool) bool {
	rem := a.ladder.Remaining(scope, keys)
	if rem == 0 && !a.authLim.allow(a.ip(r)) {
		rem = 30 * time.Second
	}
	if rem == 0 {
		return true
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(rem.Seconds())+1))
	if api {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many attempts", "retry_after": int(rem.Seconds()) + 1})
	} else {
		a.msg(w, http.StatusTooManyRequests, "Too many attempts", "Try again in "+humanDur(rem+time.Second)+".")
	}
	return false
}

func (a *App) fail(r *http.Request, scope string, keys []ladder.Key, event string) {
	res, err := a.ladder.Fail(scope, keys)
	if err != nil {
		a.log.Error("ladder", "err", err)
	}
	a.audit("-", a.ip(r), event, fmt.Sprintf("scope=%s fails=%d", scope, res.Fails))
	if res.Ban > 0 {
		a.audit("-", a.ip(r), "ban_set", fmt.Sprintf("scope=%s level=%d duration=%s", scope, res.Level, humanDur(res.Ban)))
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// ---------- setup wizard ----------

func (a *App) setupTokenOK(tok string) bool {
	if a.setting("setup_used", "") == "1" {
		return false
	}
	want := a.setting("setup_token_hash", auth.HashToken(a.cfg.SetupToken))
	return auth.Equal(auth.HashToken(strings.TrimSpace(tok)), want)
}

func (a *App) setupGet(w http.ResponseWriter, r *http.Request) {
	if a.enrolled() {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	a.render(w, 200, "setup", map[string]any{"PreCSRF": a.preToken(w, r)})
}

func (a *App) setupPost(w http.ResponseWriter, r *http.Request) {
	keys := a.panelKeys(r)
	if a.enrolled() || !a.guard(w, r, ladder.ScopePanel, keys, false) {
		if a.enrolled() {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		}
		return
	}
	if !a.setupTokenOK(r.PostFormValue("token")) {
		a.fail(r, ladder.ScopePanel, keys, "setup_token_fail")
		a.render(w, 400, "setup", map[string]any{"PreCSRF": a.preToken(w, r), "Error": "Setup token is not valid."})
		return
	}
	_ = a.ladder.Success(ladder.ScopePanel, keys)
	grant := auth.RandomToken(32)
	_ = a.setSetting("setup_grant", auth.HashToken(grant)+"|"+strconv.FormatInt(a.Now().Add(20*time.Minute).Unix(), 10))
	a.setCookie(w, "__Host-fm_setup", grant, 1200)
	a.render(w, 200, "setup_account", map[string]any{"PreCSRF": a.preToken(w, r)})
}

func (a *App) setupGrant(r *http.Request) bool {
	c, err := r.Cookie("__Host-fm_setup")
	if err != nil || a.enrolled() {
		return false
	}
	h, exp, _ := strings.Cut(a.setting("setup_grant", ""), "|")
	e, _ := strconv.ParseInt(exp, 10, 64)
	return h != "" && a.Now().Unix() < e && auth.Equal(auth.HashToken(c.Value), h)
}

var validUser = func(s string) bool {
	if len(s) < 3 || len(s) > 32 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func (a *App) setupAccount(w http.ResponseWriter, r *http.Request) {
	if !a.setupGrant(r) {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	user := strings.ToLower(strings.TrimSpace(r.PostFormValue("username")))
	pw := r.PostFormValue("password")
	errMsg := ""
	switch {
	case !validUser(user):
		errMsg = "Username: 3-32 characters, a-z 0-9 . _ -"
	case pw != r.PostFormValue("password2"):
		errMsg = "Passwords do not match."
	case auth.CheckPasswordPolicy(user, pw) != nil:
		errMsg = auth.ErrWeakPassword.Error()
	}
	if errMsg != "" {
		a.render(w, 400, "setup_account", map[string]any{"PreCSRF": a.preToken(w, r), "Error": errMsg})
		return
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		a.msg(w, 500, "Error", "Could not hash the password.")
		return
	}
	secret := auth.NewTOTPSecret()
	pend, _ := json.Marshal(map[string]string{"u": user, "h": hash, "t": a.seal(secret)})
	_ = a.setSetting("setup_pending", a.seal(string(pend)))
	a.render(w, 200, "setup_totp", map[string]any{"PreCSRF": a.preToken(w, r), "Secret": secret})
}

func (a *App) pending() (map[string]string, bool) {
	p, err := a.open(a.setting("setup_pending", ""))
	if err != nil {
		return nil, false
	}
	var m map[string]string
	return m, json.Unmarshal([]byte(p), &m) == nil
}

func (a *App) setupQR(w http.ResponseWriter, r *http.Request) {
	m, ok := a.pending()
	if !a.setupGrant(r) || !ok {
		http.NotFound(w, r)
		return
	}
	sec, err := a.open(m["t"])
	if err != nil {
		http.NotFound(w, r)
		return
	}
	png, err := qrcode.Encode(auth.TOTPURI("FindMichi "+a.cfg.PublicURL.Hostname(), m["u"], sec), qrcode.Medium, 256)
	if err != nil {
		http.Error(w, "qr", 500)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(png)
}

func (a *App) setupTOTP(w http.ResponseWriter, r *http.Request) {
	m, ok := a.pending()
	if !a.setupGrant(r) || !ok {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	sec, _ := a.open(m["t"])
	step, ok := auth.VerifyTOTP(sec, r.PostFormValue("code"), a.Now(), 0)
	if !ok {
		a.render(w, 400, "setup_totp", map[string]any{"PreCSRF": a.preToken(w, r), "Secret": sec, "Error": "Code is not valid. Check the time on your phone."})
		return
	}
	res, err := a.db.Exec(`INSERT INTO admins(username,pw_hash,totp_enc,totp_last,created) VALUES(?,?,?,?,?)`, m["u"], m["h"], m["t"], step, a.Now().Unix())
	if err != nil {
		a.msg(w, 500, "Error", "Could not create the account.")
		return
	}
	id, _ := res.LastInsertId()
	codes := a.newRecoveryCodes(id)
	_ = a.setSetting("setup_used", "1")
	_, _ = a.db.Exec(`DELETE FROM settings WHERE k IN ('setup_pending','setup_grant','setup_token_hash')`)
	a.setCookie(w, "__Host-fm_setup", "", -1)
	a.audit(m["u"], a.ip(r), "admin_created", "setup wizard")
	a.newSession(w, id, "full")
	a.render(w, 200, "recovery", map[string]any{"Codes": codes, "Next": "/welcome"})
}

func (a *App) newRecoveryCodes(adminID int64) []string {
	_, _ = a.db.Exec(`DELETE FROM recovery_codes WHERE admin_id=?`, adminID)
	var out []string
	for i := 0; i < 10; i++ {
		c := strings.ReplaceAll(auth.PairingCode()[:11], "-", "") // 10 symbols, 50 bits, HMAC-stored
		c = c[:5] + "-" + c[5:]
		out = append(out, c)
		_, _ = a.db.Exec(`INSERT INTO recovery_codes(admin_id,code_hash) VALUES(?,?)`, adminID, a.mac(a.recKey, auth.NormalizeCode(c)))
	}
	return out
}

func (a *App) welcome(w http.ResponseWriter, _ *http.Request, s *session) {
	d := a.base(s)
	d["PublicURL"] = a.cfg.PublicURL.String()
	d["ProxyHost"] = a.proxyHost()
	d["ProxyPort"] = a.cfg.ProxyPort
	d["Steps"] = a.steps()
	d["ExitDefault"] = a.exitDefault()
	d["CIDR"] = a.cfg.VirtualCIDR
	a.render(w, 200, "welcome", d)
}

func (a *App) proxyHost() string {
	if a.cfg.ProxyHost != "" {
		return a.cfg.ProxyHost
	}
	return a.cfg.PublicURL.Hostname()
}

// ---------- login ----------

func (a *App) loginGet(w http.ResponseWriter, r *http.Request) {
	if !a.enrolled() {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	a.render(w, 200, "login", map[string]any{"PreCSRF": a.preToken(w, r)})
}

const loginErr = "Username or password is not correct."

func (a *App) loginPost(w http.ResponseWriter, r *http.Request) {
	keys := a.panelKeys(r)
	if !a.guard(w, r, ladder.ScopePanel, keys, false) {
		return
	}
	user := strings.ToLower(strings.TrimSpace(r.PostFormValue("username")))
	var id int64
	var hash string
	err := a.db.QueryRow(`SELECT id,pw_hash FROM admins WHERE username=?`, user).Scan(&id, &hash)
	if err != nil {
		hash = ""
	}
	if !auth.VerifyPassword(hash, r.PostFormValue("password")) {
		a.fail(r, ladder.ScopePanel, keys, "login_fail")
		a.render(w, 401, "login", map[string]any{"PreCSRF": a.preToken(w, r), "Error": loginErr})
		return
	}
	a.newSession(w, id, "2fa")
	http.Redirect(w, r, "/login/2fa", http.StatusSeeOther)
}

func (a *App) twofaGet(w http.ResponseWriter, r *http.Request) {
	if a.loadSession(r, "2fa") == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	a.render(w, 200, "login2fa", map[string]any{"PreCSRF": a.preToken(w, r)})
}

func (a *App) twofaPost(w http.ResponseWriter, r *http.Request) {
	s := a.loadSession(r, "2fa")
	if s == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	keys := a.panelKeys(r)
	if !a.guard(w, r, ladder.ScopePanel, keys, false) {
		return
	}
	code := strings.TrimSpace(r.PostFormValue("code"))
	ok := false
	if len(code) == 6 {
		var enc string
		var last int64
		if a.db.QueryRow(`SELECT totp_enc,totp_last FROM admins WHERE id=?`, s.adminID).Scan(&enc, &last) == nil {
			if sec, err := a.open(enc); err == nil {
				if st, good := auth.VerifyTOTP(sec, code, a.Now(), last); good {
					// conditional update prevents concurrent replay of the same step
					res, _ := a.db.Exec(`UPDATE admins SET totp_last=? WHERE id=? AND totp_last<?`, st, s.adminID, st)
					n, _ := res.RowsAffected()
					ok = n == 1
				}
			}
		}
	} else if code != "" {
		res, _ := a.db.Exec(`UPDATE recovery_codes SET used=1 WHERE admin_id=? AND code_hash=? AND used=0`, s.adminID, a.mac(a.recKey, auth.NormalizeCode(code)))
		if n, _ := res.RowsAffected(); n == 1 {
			ok = true
			a.audit(s.username, a.ip(r), "recovery_code_used", "")
		}
	}
	if !ok {
		a.fail(r, ladder.ScopePanel, keys, "2fa_fail")
		a.render(w, 401, "login2fa", map[string]any{"PreCSRF": a.preToken(w, r), "Error": "Code is not valid."})
		return
	}
	_ = a.ladder.Success(ladder.ScopePanel, keys)
	_, _ = a.db.Exec(`DELETE FROM sessions WHERE id_hash=?`, s.idHash)
	a.newSession(w, s.adminID, "full") // new session ID after 2FA
	a.audit(s.username, a.ip(r), "login", "")
	http.Redirect(w, r, "/devices", http.StatusSeeOther)
}

func (a *App) logout(w http.ResponseWriter, r *http.Request, s *session) {
	_, _ = a.db.Exec(`DELETE FROM sessions WHERE id_hash=?`, s.idHash)
	a.setCookie(w, cookieSess, "", -1)
	a.audit(s.username, a.ip(r), "logout", "")
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
