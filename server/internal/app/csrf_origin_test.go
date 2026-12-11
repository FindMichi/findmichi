// SPDX-License-Identifier: AGPL-3.0-only
package app

import (
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func TestReferrerPolicySameOrigin(t *testing.T) {
	e := newEnv(t)
	r, _ := e.c.Get(e.srv.URL + "/setup")
	if got := r.Header.Get("Referrer-Policy"); got != "same-origin" {
		t.Errorf("Referrer-Policy = %q", got)
	}
}

func TestSetupOriginNull(t *testing.T) {
	const token = "test-setup-token-0123456789abcdef0123456789"
	cases := []struct {
		name, origin, site string
		want               int
	}{
		{"null origin, browser says same-origin", "null", "same-origin", 200},
		{"null origin, cross-site", "null", "cross-site", 403},
		{"null origin, same-site", "null", "same-site", 403},
		{"null origin, no fetch metadata", "null", "", 403},
		{"no origin, browser says same-origin", "", "same-origin", 200},
		{"wrong origin, even with same-origin metadata", "https://evil.example", "same-origin", 403},
		{"wrong origin", "https://evil.example", "", 403},
		{"correct origin", origin, "", 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			_, body := e.get("/setup")
			m := reCSRF.FindStringSubmatch(body)
			if m == nil {
				t.Fatal("no csrf token")
			}
			v := url.Values{"csrf": {m[1]}, "token": {token}}
			req, _ := http.NewRequest("POST", e.srv.URL+"/setup", strings.NewReader(v.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.site != "" {
				req.Header.Set("Sec-Fetch-Site", tc.site)
			}
			r, err := e.c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Body.Close()
			b, _ := io.ReadAll(r.Body)
			if r.StatusCode != tc.want {
				t.Fatalf("status %d, want %d", r.StatusCode, tc.want)
			}
			if tc.want == 200 && !regexp.MustCompile(`(?i)administrator|username`).Match(b) {
				t.Fatalf("account step not shown")
			}
		})
	}
}

func TestSameOriginHelper(t *testing.T) {
	e := newEnv(t)
	for _, tc := range []struct {
		o, s string
		want bool
	}{
		{"null", "same-origin", true},
		{"null", "cross-site", false},
		{"", "none", false},
		{"http://localhost", "", true},
		{"http://localhost.evil.example", "same-origin", false},
		{"null ", "same-origin", false},
	} {
		r, _ := http.NewRequest("POST", "/", nil)
		if tc.o != "" {
			r.Header.Set("Origin", tc.o)
		}
		if tc.s != "" {
			r.Header.Set("Sec-Fetch-Site", tc.s)
		}
		if got := e.a.sameOrigin(r); got != tc.want {
			t.Errorf("origin %q site %q: %v", tc.o, tc.s, got)
		}
	}
}
