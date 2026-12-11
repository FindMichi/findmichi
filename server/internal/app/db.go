// SPDX-License-Identifier: AGPL-3.0-only
package app

import (
	"database/sql"
	"os"
	"path/filepath"

	"github.com/findmichi/findmichi/server/internal/ladder"
	_ "modernc.org/sqlite" // pure Go SQLite driver
)

const schema = `
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS admins(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
 totp_enc TEXT NOT NULL, totp_last INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS recovery_codes(id INTEGER PRIMARY KEY, admin_id INTEGER NOT NULL, code_hash TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(id_hash TEXT PRIMARY KEY, admin_id INTEGER NOT NULL, stage TEXT NOT NULL, csrf TEXT NOT NULL,
 created INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS pairing_codes(id INTEGER PRIMARY KEY, code_hash TEXT UNIQUE NOT NULL, label TEXT NOT NULL,
 created INTEGER NOT NULL, expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, username TEXT UNIQUE NOT NULL,
 secret_hash TEXT NOT NULL, install_id TEXT NOT NULL DEFAULT '', exit_allowed INTEGER NOT NULL, status TEXT NOT NULL,
 created INTEGER NOT NULL, last_seen INTEGER NOT NULL DEFAULT 0, bytes_up INTEGER NOT NULL DEFAULT 0, bytes_down INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, ip TEXT NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
` + ladder.Schema

// OpenDB opens (and migrates) the SQLite database with restrictive permissions.
func OpenDB(dir string) (*sql.DB, error) {
	p := filepath.Join(dir, "findmichi.db")
	if _, err := os.Stat(p); os.IsNotExist(err) {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- fixed path
		if err != nil {
			return nil, err
		}
		_ = f.Close()
	}
	db, err := sql.Open("sqlite", "file:"+p+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=secure_delete(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		return nil, err
	}
	return db, nil
}
