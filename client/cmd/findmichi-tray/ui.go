// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/findmichi/findmichi/client/internal/ctl"
)

//go:embed ui.html
var page []byte

//go:embed ui.js
var script []byte

// ui is the Zen status page: served on 127.0.0.1 with a random port and a random
// per-run token in the path. Requests must carry the exact Host (no DNS rebinding);
// state changes are POST only with a matching Origin and the token.
type ui struct {
	once  sync.Once
	base  string
	token string
}

func newUI() *ui { return &ui{} }

func (u *ui) start() error {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	u.token = hex.EncodeToString(b)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	host := ln.Addr().String()
	u.base = "http://" + host
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host || !u.okToken(r) {
			http.NotFound(w, r)
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/"+u.token)
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		switch {
		case rest == "/" && r.Method == http.MethodGet:
			h.Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(page)
		case rest == "/app.js" && r.Method == http.MethodGet:
			h.Set("Content-Type", "text/javascript; charset=utf-8")
			_, _ = w.Write(script)
		case rest == "/api/status" && r.Method == http.MethodGet:
			st, err := ctl.Get()
			h.Set("Content-Type", "application/json")
			if err != nil {
				_ = json.NewEncoder(w).Encode(map[string]string{"state": "service not running"})
				return
			}
			_ = json.NewEncoder(w).Encode(st)
		case rest == "/api/cmd" && r.Method == http.MethodPost:
			if r.Header.Get("Origin") != u.base {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			var req struct {
				Cmd string `json:"cmd"`
			}
			if json.NewDecoder(http.MaxBytesReader(w, r.Body, 256)).Decode(&req) != nil || req.Cmd == "status" || !ctl.Allowed[req.Cmd] {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			if _, err := ctl.Do(req.Cmd); err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case rest == "/api/pair" && r.Method == http.MethodPost:
			if r.Header.Get("Origin") != u.base {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			var req struct {
				Server string `json:"server"`
				Code   string `json:"code"`
			}
			if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req) != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			if err := ctl.Pair(strings.TrimSpace(req.Server), strings.TrimSpace(req.Code)); err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 40 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return nil
}

func (u *ui) okToken(r *http.Request) bool {
	p := strings.TrimPrefix(r.URL.Path, "/")
	if len(p) < len(u.token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(p[:len(u.token)]), []byte(u.token)) == 1
}

func (u *ui) open() {
	var err error
	u.once.Do(func() { err = u.start() })
	if err != nil || u.base == "" {
		return
	}
	url := u.base + "/" + u.token + "/"
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start() // #nosec G204 -- our own loopback URL
	case "darwin":
		_ = exec.Command("open", url).Start() // #nosec G204 -- our own loopback URL
	default:
		_ = exec.Command("xdg-open", url).Start() // #nosec G204 -- our own loopback URL
	}
}
