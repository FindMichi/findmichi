// SPDX-License-Identifier: AGPL-3.0-only

// Package ladder implements the escalating ban ladder shared by pairing,
// panel login and the 2FA step.
//
// Consecutive wrong attempts per key (cumulative, no reset between bans):
// 3rd -> 1 min, 5th -> 10 min, 7th -> 1 h, 8th -> 1 day, 9th and every further -> 7 days.
// A success clears the counters of the keys involved; counters decay after 30 days
// without a failure. Keys: client IP (IPv6 collapsed to /64), install ID, fingerprint.
package ladder

import (
	"database/sql"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Scopes.
const (
	ScopePair   = "pair"
	ScopePanel  = "panel"  // panel login, 2FA step and setup token
	ScopeTunnel = "tunnel" // native handshakes from keys that are not enrolled

	KindIP      = "ip"
	KindInstall = "install"
	KindFP      = "fp"

	Decay   = 30 * 24 * time.Hour
	maxRows = 50000
)

// Step is one rung: reaching Fails failures triggers Ban. The last step applies to
// every failure at or above its threshold.
type Step struct {
	Fails int           `json:"fails"`
	Ban   time.Duration `json:"ban"`
}

// Default is the approved ladder.
var Default = []Step{{3, time.Minute}, {5, 10 * time.Minute}, {7, time.Hour}, {8, 24 * time.Hour}, {9, 7 * 24 * time.Hour}}

// Validate checks a ladder is strictly increasing and sane.
func Validate(steps []Step) bool {
	if len(steps) == 0 || len(steps) > 10 {
		return false
	}
	for i, s := range steps {
		if s.Fails < 1 || s.Fails > 1000 || s.Ban < time.Second || s.Ban > 365*24*time.Hour {
			return false
		}
		if i > 0 && s.Fails <= steps[i-1].Fails {
			return false
		}
	}
	return true
}

// BanFor returns the ban triggered by the n-th consecutive failure and its level (1-based).
func BanFor(steps []Step, n int) (time.Duration, int) {
	last := steps[len(steps)-1]
	if n >= last.Fails {
		return last.Ban, len(steps)
	}
	for i, s := range steps {
		if n == s.Fails {
			return s.Ban, i + 1
		}
	}
	return 0, 0
}

// Key is one ban key.
type Key struct{ Kind, Value string }

var (
	reUUID  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	reHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// NormIP returns the ban key for an address: IPv4 as is, IPv6 collapsed to its /64.
func NormIP(s string) string {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return "invalid"
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// Keys builds the keys for a request; malformed install IDs / fingerprints are ignored.
func Keys(ip, install string, fps ...string) []Key {
	keys := []Key{{KindIP, NormIP(ip)}}
	if install = strings.ToLower(install); reUUID.MatchString(install) {
		keys = append(keys, Key{KindInstall, install})
	}
	seen := map[string]bool{}
	for _, f := range fps {
		f = strings.ToLower(f)
		if reHex64.MatchString(f) && !seen[f] {
			seen[f] = true
			keys = append(keys, Key{KindFP, f})
		}
	}
	return keys
}

// Ladder is the persistent ladder.
type Ladder struct {
	DB    *sql.DB
	Steps func() []Step
	Now   func() time.Time
}

// Schema creates the strikes table.
const Schema = `CREATE TABLE IF NOT EXISTS strikes(
 id INTEGER PRIMARY KEY, scope TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL,
 fails INTEGER NOT NULL DEFAULT 0, last_fail INTEGER NOT NULL, banned_until INTEGER NOT NULL DEFAULT 0,
 level INTEGER NOT NULL DEFAULT 0, UNIQUE(scope,kind,key));`

func (l *Ladder) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// Remaining returns the longest active ban across keys (0 if none).
func (l *Ladder) Remaining(scope string, keys []Key) time.Duration {
	now := l.now().Unix()
	var max int64
	for _, k := range keys {
		var until int64
		err := l.DB.QueryRow(`SELECT banned_until FROM strikes WHERE scope=? AND kind=? AND key=?`, scope, k.Kind, k.Value).Scan(&until)
		if err == nil && until-now > max {
			max = until - now
		}
	}
	return time.Duration(max) * time.Second
}

// Result of a failure.
type Result struct {
	Fails int
	Ban   time.Duration
	Level int
}

// Fail records a wrong attempt on every key and returns the strongest result.
func (l *Ladder) Fail(scope string, keys []Key) (Result, error) {
	now := l.now()
	steps := l.Steps()
	var best Result
	for _, k := range keys {
		var fails int
		var last int64
		err := l.DB.QueryRow(`SELECT fails,last_fail FROM strikes WHERE scope=? AND kind=? AND key=?`, scope, k.Kind, k.Value).Scan(&fails, &last)
		if err != nil && err != sql.ErrNoRows {
			return best, err
		}
		if now.Sub(time.Unix(last, 0)) > Decay {
			fails = 0
		}
		fails++
		ban, lvl := BanFor(steps, fails)
		var until int64
		if ban > 0 {
			until = now.Add(ban).Unix()
		}
		_, err = l.DB.Exec(`INSERT INTO strikes(scope,kind,key,fails,last_fail,banned_until,level) VALUES(?,?,?,?,?,?,?)
			ON CONFLICT(scope,kind,key) DO UPDATE SET fails=excluded.fails,last_fail=excluded.last_fail,
			banned_until=CASE WHEN excluded.banned_until>0 THEN excluded.banned_until ELSE strikes.banned_until END,
			level=CASE WHEN excluded.level>0 THEN excluded.level ELSE strikes.level END`,
			scope, k.Kind, k.Value, fails, now.Unix(), until, lvl)
		if err != nil {
			return best, err
		}
		if fails > best.Fails {
			best.Fails = fails
		}
		if ban > best.Ban {
			best.Ban, best.Level = ban, lvl
		}
	}
	return best, nil
}

// Success clears the counters of the given keys.
func (l *Ladder) Success(scope string, keys []Key) error {
	for _, k := range keys {
		if _, err := l.DB.Exec(`DELETE FROM strikes WHERE scope=? AND kind=? AND key=?`, scope, k.Kind, k.Value); err != nil {
			return err
		}
	}
	return nil
}

// Purge removes decayed rows and caps table size (oldest non-banned first).
func (l *Ladder) Purge() error {
	now := l.now()
	if _, err := l.DB.Exec(`DELETE FROM strikes WHERE last_fail<? AND banned_until<?`, now.Add(-Decay).Unix(), now.Unix()); err != nil {
		return err
	}
	_, err := l.DB.Exec(`DELETE FROM strikes WHERE id IN (SELECT id FROM strikes WHERE banned_until<? ORDER BY last_fail LIMIT
		MAX(0,(SELECT COUNT(*) FROM strikes)-?))`, now.Unix(), maxRows)
	return err
}

// Entry is a row for the admin page.
type Entry struct {
	ID               int64
	Scope, Kind, Key string
	Fails, Level     int
	LastFail, Until  time.Time
	Active           bool
}

// List returns all non-decayed entries, active bans first.
func (l *Ladder) List() ([]Entry, error) {
	now := l.now()
	rows, err := l.DB.Query(`SELECT id,scope,kind,key,fails,level,last_fail,banned_until FROM strikes WHERE last_fail>=? OR banned_until>?`,
		now.Add(-Decay).Unix(), now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		var lf, bu int64
		if err := rows.Scan(&e.ID, &e.Scope, &e.Kind, &e.Key, &e.Fails, &e.Level, &lf, &bu); err != nil {
			return nil, err
		}
		e.LastFail, e.Until, e.Active = time.Unix(lf, 0), time.Unix(bu, 0), bu > now.Unix()
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Active && !out[j].Active })
	return out, rows.Err()
}

// Clear removes one entry (id>0) or all entries (id==0).
func (l *Ladder) Clear(id int64) error {
	if id == 0 {
		_, err := l.DB.Exec(`DELETE FROM strikes`)
		return err
	}
	_, err := l.DB.Exec(`DELETE FROM strikes WHERE id=?`, id)
	return err
}
