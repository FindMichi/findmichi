// SPDX-License-Identifier: AGPL-3.0-only
package app

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/findmichi/findmichi/server/internal/auth"
)

type tenv struct {
	t    *testing.T
	a    *App
	srv  *httptest.Server
	c    *http.Client
	csrf string
}

func newEnv(t *testing.T) *tenv {
	t.Setenv("FM_PUBLIC_URL", "http://localhost")
	t.Setenv("FM_DATA_DIR", t.TempDir())
	t.Setenv("FM_SETUP_TOKEN", "test-setup-token-0123456789abcdef0123456789")
	t.Setenv("FM_EXIT_ALLOW", "127.0.0.1")
	t.Setenv("FM_PROXY_PUBLIC_HOST", "px.example.org")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	db, err := OpenDB(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(cfg, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &tenv{t: t, a: a, srv: srv, c: c}
}

var reCSRF = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (e *tenv) get(p string) (int, string) {
	r, err := e.c.Get(e.srv.URL + p)
	if err != nil {
		e.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	if m := reCSRF.FindSubmatch(b); m != nil {
		e.csrf = string(m[1])
	}
	return r.StatusCode, string(b)
}

func (e *tenv) post(p string, v url.Values, origin string) (int, string) {
	if _, ok := v["csrf"]; !ok {
		v.Set("csrf", e.csrf)
	}
	req, _ := http.NewRequest("POST", e.srv.URL+p, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", origin)
	r, err := e.c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	if m := reCSRF.FindSubmatch(b); m != nil {
		e.csrf = string(m[1])
	}
	return r.StatusCode, string(b)
}

const origin = "http://localhost"

// enroll runs the setup wizard and returns the TOTP secret.
func (e *tenv) enroll() string {
	e.get("/setup")
	if c, _ := e.post("/setup", url.Values{"token": {"test-setup-token-0123456789abcdef0123456789"}}, origin); c != 200 {
		e.t.Fatalf("setup token step %d", c)
	}
	c, body := e.post("/setup/account", url.Values{"username": {"admin"}, "password": {"quiet river under moon"}, "password2": {"quiet river under moon"}}, origin)
	m := regexp.MustCompile(`<p class="mono small">([A-Z2-7]+)</p>`).FindStringSubmatch(body)
	if c != 200 || m == nil {
		e.t.Fatalf("account step %d", c)
	}
	code, _ := auth.TOTPCode(m[1], time.Now())
	if c, _ := e.post("/setup/totp", url.Values{"code": {code}}, origin); c != 200 {
		e.t.Fatalf("totp step %d", c)
	}
	return m[1]
}

func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t)
	r, _ := e.c.Get(e.srv.URL + "/login")
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if r.Header.Get(h) == "" {
			t.Errorf("missing %s", h)
		}
	}
	if strings.Contains(r.Header.Get("Content-Security-Policy"), "unsafe-inline") {
		t.Error("csp allows inline")
	}
	for _, ck := range r.Cookies() {
		if !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteStrictMode {
			t.Errorf("cookie %s flags", ck.Name)
		}
	}
}

func TestSetupTokenAndCSRF(t *testing.T) {
	e := newEnv(t)
	e.get("/setup")
	if c, _ := e.post("/setup", url.Values{"token": {"x"}}, "https://evil.example"); c != 403 {
		t.Fatalf("cross-origin accepted: %d", c)
	}
	if c, _ := e.post("/setup", url.Values{"token": {"x"}, "csrf": {"forged"}}, origin); c != 403 {
		t.Fatalf("bad csrf accepted: %d", c)
	}
	if c, _ := e.post("/setup", url.Values{"token": {"wrong"}}, origin); c != 400 {
		t.Fatalf("wrong token: %d", c)
	}
	sec := e.enroll()
	if sec == "" || !e.a.Enrolled() {
		t.Fatal("not enrolled")
	}
	// setup is closed afterwards, even with the right token
	e2 := &tenv{t: t, a: e.a, srv: e.srv, c: &http.Client{CheckRedirect: e.c.CheckRedirect}}
	e2.c.Jar, _ = cookiejar.New(nil)
	e2.get("/login")
	if c, _ := e2.post("/setup", url.Values{"token": {"test-setup-token-0123456789abcdef0123456789"}}, origin); c != 303 {
		t.Fatalf("setup reopened: %d", c)
	}
}

func TestLoginLadderAnd2FA(t *testing.T) {
	e := newEnv(t)
	sec := e.enroll()
	jar, _ := cookiejar.New(nil)
	e.c.Jar = jar
	e.get("/login")
	for i := 1; i <= 2; i++ {
		if c, b := e.post("/login", url.Values{"username": {"admin"}, "password": {"nope"}}, origin); c != 401 || !strings.Contains(b, loginErr) {
			t.Fatalf("attempt %d: %d", i, c)
		}
	}
	// unknown user gets the same message (no enumeration)
	if c, b := e.post("/login", url.Values{"username": {"ghost"}, "password": {"nope"}}, origin); c != 401 || !strings.Contains(b, loginErr) {
		t.Fatalf("enum: %d", c)
	}
	// 3rd failure triggered a 1 minute ban: even the right password is refused
	if c, _ := e.post("/login", url.Values{"username": {"admin"}, "password": {"quiet river under moon"}}, origin); c != 429 {
		t.Fatalf("expected ban, got %d", c)
	}
	e.a.Now = func() time.Time { return time.Now().Add(61 * time.Second) }
	if c, _ := e.post("/login", url.Values{"username": {"admin"}, "password": {"quiet river under moon"}}, origin); c != 303 {
		t.Fatalf("login after ban: %d", c)
	}
	// password alone does not grant access
	if c, _ := e.get("/devices"); c != 303 {
		t.Fatalf("pending session reached admin page: %d", c)
	}
	e.get("/login/2fa")
	if c, _ := e.post("/login/2fa", url.Values{"code": {"000000"}}, origin); c != 401 {
		t.Fatalf("bad totp: %d", c)
	}
	code, _ := auth.TOTPCode(sec, e.a.Now())
	c, _ := e.post("/login/2fa", url.Values{"code": {code}}, origin)
	if c != 303 {
		t.Fatalf("2fa: %d", c)
	}
	if c, _ := e.get("/devices"); c != 200 {
		t.Fatalf("devices: %d", c)
	}
	// admin POST without csrf is rejected
	if c, _ := e.post("/settings", url.Values{"csrf": {"x"}}, origin); c != 403 {
		t.Fatalf("admin csrf: %d", c)
	}
	if c, _ := e.get("/bans"); c != 200 {
		t.Fatalf("bans page: %d", c)
	}
}

func TestPairAndProxy(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	e.get("/pairing")
	_, body := e.post("/pairing", url.Values{"label": {"Laptop <script>"}, "ttl": {"15"}}, origin)
	if strings.Contains(body, "<script>") {
		t.Fatal("label not escaped")
	}
	m := regexp.MustCompile(`class="code mono">([0-9A-Z-]+)<`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no code")
	}
	pair := func(code string) (int, map[string]any) {
		b, _ := json.Marshal(map[string]string{"code": code, "install_id": "0f8fad5b-d9cb-469f-a165-70867728950e"})
		r, err := http.Post(e.srv.URL+"/api/v1/pair", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(r.Body).Decode(&out)
		return r.StatusCode, out
	}
	if c, _ := pair("AAAAA-AAAAA-AAAAA-AAAAA"); c != 401 {
		t.Fatalf("bad code: %d", c)
	}
	c, out := pair(strings.ToLower(m[1]))
	if c != 200 || out["password"] == nil {
		t.Fatalf("pair: %d %v", c, out)
	}
	if c, _ := pair(m[1]); c != 401 {
		t.Fatalf("code reused: %d", c)
	}
	user, pass := out["username"].(string), out["password"].(string)

	// proxy: upstream test server on loopback (allow-listed for the test only)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("hello-exit")) }))
	defer up.Close()
	px := httptest.NewServer(e.a.ProxyHandler())
	defer px.Close()
	pu, _ := url.Parse(px.URL)
	pu.User = url.UserPassword(user, pass)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	r, err := client.Get(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if string(b) != "hello-exit" {
		t.Fatalf("http via proxy: %q", b)
	}
	// CONNECT
	conn, _ := net.Dial("tcp", pu.Host)
	auth64 := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	upHost := strings.TrimPrefix(up.URL, "http://")
	_, _ = io.WriteString(conn, "CONNECT "+upHost+" HTTP/1.1\r\nHost: "+upHost+"\r\nProxy-Authorization: Basic "+auth64+"\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("connect: %v %v", err, resp)
	}
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	all, _ := io.ReadAll(br)
	conn.Close()
	if !strings.Contains(string(all), "hello-exit") {
		t.Fatal("connect tunnel failed")
	}
	// metadata / private ranges are blocked
	r, _ = client.Get("http://169.254.169.254/latest/meta-data/")
	if r.StatusCode != 403 {
		t.Fatalf("metadata not blocked: %d", r.StatusCode)
	}
	r, _ = client.Get("http://10.0.0.1/")
	if r.StatusCode != 403 {
		t.Fatalf("private not blocked: %d", r.StatusCode)
	}
	// self-check host
	r, _ = client.Get("http://" + CheckHost + "/")
	if r.StatusCode != 200 {
		t.Fatalf("check host: %d", r.StatusCode)
	}
	// wrong credentials -> 407
	bad, _ := url.Parse(px.URL)
	bad.User = url.UserPassword(user, "wrong")
	r, _ = (&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(bad)}}).Get(up.URL)
	if r.StatusCode != 407 {
		t.Fatalf("bad proxy auth: %d", r.StatusCode)
	}
	// device API + unpair revokes proxy access
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/device/unpair", nil)
	req.SetBasicAuth(user, pass)
	if r, _ := http.DefaultClient.Do(req); r.StatusCode != 200 {
		t.Fatal("unpair")
	}
	client.Transport.(*http.Transport).CloseIdleConnections()
	r, _ = client.Get(up.URL)
	if r.StatusCode != 407 {
		t.Fatalf("revoked device still works: %d", r.StatusCode)
	}
}

func TestPairLadder(t *testing.T) {
	e := newEnv(t)
	try := func(iid string) int {
		b, _ := json.Marshal(map[string]string{"code": "WRONG", "install_id": iid})
		r, _ := http.Post(e.srv.URL+"/api/v1/pair", "application/json", bytes.NewReader(b))
		r.Body.Close()
		return r.StatusCode
	}
	iid := "0f8fad5b-d9cb-469f-a165-70867728950e"
	for i := 0; i < 3; i++ {
		if c := try(iid); c != 401 {
			t.Fatalf("attempt %d: %d", i, c)
		}
	}
	if c := try(iid); c != 429 {
		t.Fatalf("expected ban: %d", c)
	}
	// form posts (CSRF vector) are refused
	r, _ := http.Post(e.srv.URL+"/api/v1/pair", "application/x-www-form-urlencoded", strings.NewReader("code=x"))
	if r.StatusCode != 415 {
		t.Fatalf("form accepted: %d", r.StatusCode)
	}
}

func TestClientIP(t *testing.T) {
	tr, _ := ParseCIDRs("10.0.0.0/8")
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.1.5:1234"
	r.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.9")
	if ClientIP(r, tr) != "203.0.113.9" {
		t.Fatal("trusted xff")
	}
	r.RemoteAddr = "198.51.100.3:1"
	if ClientIP(r, tr) != "198.51.100.3" {
		t.Fatal("untrusted xff honoured")
	}
}

func TestEgressPolicy(t *testing.T) {
	c := &Config{BlockPrivate: true, BlockPorts: map[int]bool{25: true}}
	e := NewEgress(c)
	for _, s := range []string{"8.8.8.8", "93.184.215.14", "2606:4700:4700::1111", "1.1.1.1"} {
		if !e.Allowed(net.ParseIP(s)) {
			t.Errorf("public %s blocked", s)
		}
	}
	for _, s := range []string{"169.254.169.254", "10.0.25.1", "172.17.0.1", "192.168.1.1", "127.0.0.1", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "100.64.0.1"} {
		if e.Allowed(net.ParseIP(s)) {
			t.Errorf("internal %s allowed", s)
		}
	}
	if _, err := e.Dial(t.Context(), "tcp", "8.8.8.8:25"); err != ErrBlocked {
		t.Error("blocked port allowed")
	}
}

func TestProxyHTTP2PlainRequest(t *testing.T) {
	e := newEnv(t)
	e.a.reg.put(99, "h2", "duser", auth.HashToken("dsecret"), true)
	r := httptest.NewRequest("GET", "/", nil)
	r.ProtoMajor, r.Proto, r.Host = 2, "HTTP/2.0", CheckHost
	r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("duser:dsecret")))
	w := httptest.NewRecorder()
	e.a.ProxyHandler().ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatalf("h2 plain request: %d %s", w.Code, w.Body.String())
	}
}
