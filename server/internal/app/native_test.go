// SPDX-License-Identifier: AGPL-3.0-only
package app

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/findmichi/findmichi/proto"
)

func TestNativePairingAndACL(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	pair := func(label, pub string) (int, map[string]any) {
		e.get("/pairing")
		_, body := e.post("/pairing", url.Values{"label": {label}, "ttl": {"15"}}, origin)
		m := regexp.MustCompile(`class="code mono">([0-9A-Z-]+)<`).FindStringSubmatch(body)
		if m == nil {
			t.Fatal("no code")
		}
		b, _ := json.Marshal(map[string]string{"code": m[1], "kind": "native", "public_key": pub, "install_id": "0f8fad5b-d9cb-469f-a165-70867728950e"})
		r, err := http.Post(e.srv.URL+"/api/v1/pair", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(r.Body).Decode(&out)
		return r.StatusCode, out
	}
	// invalid keys are rejected before the code is consumed
	for _, bad := range []string{"", "AAAA", base64.StdEncoding.EncodeToString(make([]byte, 32))} {
		if c, _ := pair("x", bad); c != 400 {
			t.Fatalf("bad key %q accepted: %d", bad, c)
		}
	}
	k1, _ := proto.GenerateKeypair()
	k2, _ := proto.GenerateKeypair()
	c, out := pair("one", base64.StdEncoding.EncodeToString(k1.Public))
	if c != 200 || out["ipv4"] != "10.88.0.2" || out["password"] != nil || !strings.HasPrefix(out["ws_url"].(string), "ws://localhost") {
		t.Fatalf("pair native: %d %v", c, out)
	}
	if c, _ := pair("dup", base64.StdEncoding.EncodeToString(k1.Public)); c != 409 {
		t.Fatalf("duplicate key enrolled: %d", c)
	}
	if c, out := pair("two", base64.StdEncoding.EncodeToString(k2.Public)); c != 200 || out["ipv4"] != "10.88.0.3" {
		t.Fatalf("second: %d %v", c, out)
	}
	// native devices get no browser proxy credentials and are listed on /native
	if _, body := e.get("/native"); !strings.Contains(body, "10.88.0.3") {
		t.Fatal("native page")
	}
	// ACL: group names are validated, membership changes need CSRF
	e.get("/acl")
	e.post("/acl", url.Values{"name": {"Bad Name"}}, origin)
	if _, body := e.get("/acl"); strings.Contains(body, "Bad Name") {
		t.Fatal("invalid group stored")
	}
	if c, _ := e.post("/acl", url.Values{"name": {"lab"}}, "https://evil.example"); c != 403 {
		t.Fatalf("cross-origin acl change: %d", c)
	}
	e.post("/acl", url.Values{"name": {"lab"}}, origin)
	var lab, def int64
	_ = e.a.db.QueryRow(`SELECT id FROM acl_groups WHERE name='lab'`).Scan(&lab)
	_ = e.a.db.QueryRow(`SELECT id FROM acl_groups WHERE name='default'`).Scan(&def)
	e.post("/acl/member", url.Values{"device": {"2"}, "group": {itoa(lab)}, "on": {"1"}}, origin)
	e.post("/acl/member", url.Values{"device": {"2"}, "group": {itoa(def)}, "on": {"0"}}, origin)
	var n int
	_ = e.a.db.QueryRow(`SELECT COUNT(*) FROM device_groups WHERE device_id=2`).Scan(&n)
	if n != 1 {
		t.Fatalf("membership: %d", n)
	}
	// revoke frees the device and removes memberships
	e.post("/native/2/revoke", url.Values{}, origin)
	_ = e.a.db.QueryRow(`SELECT COUNT(*) FROM device_groups WHERE device_id=2`).Scan(&n)
	if n != 0 || len(e.a.hub.Online()) != 0 {
		t.Fatal("revoke")
	}
}

func itoa(i int64) string { b, _ := json.Marshal(i); return string(b) }
