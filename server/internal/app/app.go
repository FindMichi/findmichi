// SPDX-License-Identifier: AGPL-3.0-only
package app

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/findmichi/findmichi/server/internal/exit"
	"github.com/findmichi/findmichi/server/internal/ladder"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/findmichi/findmichi/server/internal/auth"
	"github.com/findmichi/findmichi/server/internal/tunnel"
)

// App holds shared state.
type App struct {
	cfg       *Config
	db        *sql.DB
	reg       *Registry
	ladder    *ladder.Ladder
	egress    *Egress
	log       *slog.Logger
	boxKey    []byte
	csrfKey   []byte
	recKey    []byte
	authLim   *limiter
	proxyLim  *limiter
	Now       func() time.Time
	hub       *tunnel.Hub
	exit      *exit.Exit
	pairMu    sync.Mutex
	tunnelPub []byte
}

// New builds the app and loads active devices.
func New(cfg *Config, db *sql.DB, log *slog.Logger) (*App, error) {
	a := &App{cfg: cfg, db: db, reg: newRegistry(), log: log, Now: time.Now,
		authLim: newLimiter(20, 10), proxyLim: newLimiter(6000, 1200)}
	a.boxKey, a.csrfKey, a.recKey = derive(cfg.SecretKey, "box"), derive(cfg.SecretKey, "csrf"), derive(cfg.SecretKey, "recovery")
	a.ladder = &ladder.Ladder{DB: db, Steps: a.steps, Now: func() time.Time { return a.Now() }}
	a.egress = NewEgress(cfg, cfg.PublicURL.Hostname(), cfg.ProxyHost)
	if err := a.setupTunnel(); err != nil {
		return nil, err
	}
	rows, err := db.Query(`SELECT id,name,username,secret_hash,exit_allowed FROM devices WHERE status='active' AND kind='browser'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var n, u, h string
		var ex bool
		if err := rows.Scan(&id, &n, &u, &h, &ex); err != nil {
			return nil, err
		}
		a.reg.put(id, n, u, h, ex)
	}
	return a, rows.Err()
}

func derive(secret []byte, info string) []byte {
	k := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, []byte("findmichi/v1"), []byte(info)), k); err != nil {
		panic(err)
	}
	return k
}

func (a *App) seal(plain string) string {
	aead, _ := chacha20poly1305.NewX(a.boxKey)
	nonce := auth.RandomBytes(aead.NonceSize())
	return base64.RawStdEncoding.EncodeToString(aead.Seal(nonce, nonce, []byte(plain), nil))
}

func (a *App) open(enc string) (string, error) {
	aead, _ := chacha20poly1305.NewX(a.boxKey)
	b, err := base64.RawStdEncoding.DecodeString(enc)
	if err != nil || len(b) < aead.NonceSize() {
		return "", errors.New("bad ciphertext")
	}
	p, err := aead.Open(nil, b[:aead.NonceSize()], b[aead.NonceSize():], nil)
	return string(p), err
}

func (a *App) mac(key []byte, v string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(v))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// ---------- settings ----------

func (a *App) setting(k, def string) string {
	var v string
	if err := a.db.QueryRow(`SELECT v FROM settings WHERE k=?`, k).Scan(&v); err != nil {
		return def
	}
	return v
}

func (a *App) setSetting(k, v string) error {
	_, err := a.db.Exec(`INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return err
}

func (a *App) steps() []ladder.Step {
	var s []ladder.Step
	if err := json.Unmarshal([]byte(a.setting("ban_ladder", "")), &s); err == nil && ladder.Validate(s) {
		return s
	}
	return ladder.Default
}

func (a *App) exitDefault() bool {
	return a.setting("exit_default", strconv.FormatBool(a.cfg.ExitDefault)) == "true"
}

func (a *App) enrolled() bool {
	var n int
	_ = a.db.QueryRow(`SELECT COUNT(*) FROM admins`).Scan(&n)
	return n > 0
}

func (a *App) audit(actor, ip, event, detail string) {
	if len(detail) > 500 {
		detail = detail[:500]
	}
	if _, err := a.db.Exec(`INSERT INTO audit(ts,actor,ip,event,detail) VALUES(?,?,?,?,?)`, a.Now().Unix(), actor, ip, event, detail); err != nil {
		a.log.Error("audit write failed", "err", err)
	}
	a.log.Info("audit", "event", event, "actor", actor, "ip", ip)
}

// Maintenance runs periodic jobs: stats flush, retention purge and ladder purge.
func (a *App) Maintenance(stop <-chan struct{}) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			a.flushStats()
			return
		case <-t.C:
			a.flushStats()
			now := a.Now()
			_, _ = a.db.Exec(`DELETE FROM audit WHERE ts<?`, now.AddDate(0, 0, -max(a.cfg.RetentionDays, 30)).Unix())
			_, _ = a.db.Exec(`DELETE FROM sessions WHERE last_seen<? OR created<?`, now.Add(-idleTimeout).Unix(), now.Add(-absTimeout).Unix())
			_, _ = a.db.Exec(`DELETE FROM pairing_codes WHERE expires<?`, now.Add(-24*time.Hour).Unix())
			_ = a.ladder.Purge()
		}
	}
}

// Ladder exposes the ban ladder (CLI).
func (a *App) Ladder() *ladder.Ladder { return a.ladder }

// RecoverAdmin removes the admin account and sessions so the setup wizard can run again
// with a fresh setup token. Devices are kept. Intended for `docker exec` recovery only.
func (a *App) RecoverAdmin(newToken string) error {
	for _, q := range []string{`DELETE FROM sessions`, `DELETE FROM recovery_codes`, `DELETE FROM admins`, `DELETE FROM settings WHERE k='setup_used'`} {
		if _, err := a.db.Exec(q); err != nil {
			return err
		}
	}
	return a.setSetting("setup_token_hash", auth.HashToken(newToken))
}

// Enrolled reports whether an administrator exists.
func (a *App) Enrolled() bool { return a.enrolled() }

// InNets reports whether ip is inside any of nets.
func InNets(ip net.IP, nets []*net.IPNet) bool { return inNets(ip, nets) }
