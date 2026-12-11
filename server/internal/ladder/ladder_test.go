// SPDX-License-Identifier: AGPL-3.0-only
package ladder

import (
	"database/sql"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func newL(t *testing.T) (*Ladder, *time.Time) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(Schema); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	return &Ladder{DB: db, Steps: func() []Step { return Default }, Now: func() time.Time { return now }}, &now
}

func TestBanFor(t *testing.T) {
	want := map[int]time.Duration{1: 0, 2: 0, 3: time.Minute, 4: 0, 5: 10 * time.Minute, 6: 0, 7: time.Hour,
		8: 24 * time.Hour, 9: 7 * 24 * time.Hour, 10: 7 * 24 * time.Hour, 50: 7 * 24 * time.Hour}
	for n, w := range want {
		if got, _ := BanFor(Default, n); got != w {
			t.Errorf("n=%d got %v want %v", n, got, w)
		}
	}
}

func TestLadderSequence(t *testing.T) {
	l, now := newL(t)
	keys := Keys("203.0.113.7", "", "")
	exp := []time.Duration{0, 0, time.Minute, 0, 10 * time.Minute, 0, time.Hour, 24 * time.Hour, 7 * 24 * time.Hour, 7 * 24 * time.Hour}
	for i, w := range exp {
		r, err := l.Fail(ScopePanel, keys)
		if err != nil || r.Ban != w || r.Fails != i+1 {
			t.Fatalf("attempt %d: %+v %v want %v", i+1, r, err, w)
		}
		if w > 0 && l.Remaining(ScopePanel, keys) != w {
			t.Fatalf("remaining wrong at %d", i+1)
		}
		*now = now.Add(w + time.Second) // wait out the ban
	}
}

func TestSuccessResetsAndScopes(t *testing.T) {
	l, _ := newL(t)
	keys := Keys("198.51.100.1", "", "")
	for i := 0; i < 3; i++ {
		_, _ = l.Fail(ScopePair, keys)
	}
	if l.Remaining(ScopePair, keys) == 0 || l.Remaining(ScopePanel, keys) != 0 {
		t.Fatal("scope isolation broken")
	}
	_ = l.Success(ScopePair, keys)
	if l.Remaining(ScopePair, keys) != 0 {
		t.Fatal("success did not reset")
	}
	r, _ := l.Fail(ScopePair, keys)
	if r.Fails != 1 {
		t.Fatal("counter not reset")
	}
}

func TestDecay(t *testing.T) {
	l, now := newL(t)
	keys := Keys("192.0.2.9", "", "")
	_, _ = l.Fail(ScopePanel, keys)
	_, _ = l.Fail(ScopePanel, keys)
	*now = now.Add(Decay + time.Hour)
	if r, _ := l.Fail(ScopePanel, keys); r.Fails != 1 {
		t.Fatalf("no decay: %+v", r)
	}
}

func TestKeysAndIPv6(t *testing.T) {
	ks := Keys("2001:db8:1:2:aaaa::1", "0f8fad5b-d9cb-469f-a165-70867728950e", "AB", "bad'; DROP TABLE x;--")
	if len(ks) != 2 || ks[0].Value != "2001:db8:1:2::/64" || ks[1].Kind != KindInstall {
		t.Fatalf("keys %+v", ks)
	}
	// a different host in the same /64 shares the ban
	l, _ := newL(t)
	for i := 0; i < 3; i++ {
		_, _ = l.Fail(ScopePanel, Keys("2001:db8:1:2::5", "", ""))
	}
	if l.Remaining(ScopePanel, Keys("2001:db8:1:2:ffff::9", "", "")) == 0 {
		t.Fatal("/64 not shared")
	}
	// install ID ban follows the client across IPs
	iid := "0f8fad5b-d9cb-469f-a165-70867728950e"
	for i := 0; i < 3; i++ {
		_, _ = l.Fail(ScopePair, Keys("192.0.2.1", iid, ""))
	}
	if l.Remaining(ScopePair, Keys("192.0.2.200", iid, "")) == 0 {
		t.Fatal("install id key not applied")
	}
	fp := "aa" + string(make([]byte, 0)) + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for i := 0; i < 3; i++ {
		_, _ = l.Fail(ScopePanel, Keys("192.0.2.2", "", fp))
	}
	if l.Remaining(ScopePanel, Keys("192.0.2.3", "", fp)) == 0 {
		t.Fatal("fingerprint key not applied")
	}
}

func TestListClearValidate(t *testing.T) {
	l, _ := newL(t)
	for i := 0; i < 3; i++ {
		_, _ = l.Fail(ScopePanel, Keys("192.0.2.4", "", ""))
	}
	es, _ := l.List()
	if len(es) != 1 || !es[0].Active {
		t.Fatalf("list %+v", es)
	}
	_ = l.Clear(es[0].ID)
	if l.Remaining(ScopePanel, Keys("192.0.2.4", "", "")) != 0 {
		t.Fatal("clear failed")
	}
	if Validate([]Step{{5, time.Minute}, {3, time.Hour}}) || !Validate(Default) {
		t.Fatal("validate")
	}
	if err := l.Purge(); err != nil {
		t.Fatal(err)
	}
}
