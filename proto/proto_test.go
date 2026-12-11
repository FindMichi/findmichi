// SPDX-License-Identifier: Apache-2.0
package proto

import (
	"bytes"
	"testing"
	"time"
)

func pair(t *testing.T) (Keypair, Keypair, *Responder) {
	c, _ := GenerateKeypair()
	s, _ := GenerateKeypair()
	return c, s, NewResponder(s)
}

func handshake(t *testing.T, c, s Keypair, r *Responder) (*Session, *Session) {
	ini, msg, err := NewInitiation(c, s.Public, 7, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	in, err := ParseInit(msg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.CheckMACs(in.Raw, in.Sender, "a"); err != nil {
		t.Fatal(err)
	}
	acc, err := r.Respond(in, 9)
	if err != nil || !bytes.Equal(acc.PeerStatic, c.Public) {
		t.Fatal("respond", err)
	}
	rp, err := ParseResp(acc.Reply)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := ini.Finish(rp, c.Public)
	if err != nil {
		t.Fatal(err)
	}
	return cs, acc.Session
}

func TestHandshakeAndTransport(t *testing.T) {
	c, s, r := pair(t)
	cs, ss := handshake(t, c, s, r)
	now := time.Now()
	pkt, _ := cs.Seal([]byte("hello"), now)
	d, err := ParseData(pkt)
	if err != nil || d.Receiver != 9 {
		t.Fatal("parse data")
	}
	pt, err := ss.Open(d, now)
	if err != nil || string(pt) != "hello" {
		t.Fatal("open", err)
	}
	if _, err := ss.Open(d, now); err != ErrReplay {
		t.Fatal("replay accepted")
	}
	// tampering
	pkt2, _ := ss.Seal([]byte("back"), now)
	pkt2[len(pkt2)-1] ^= 1
	d2, _ := ParseData(pkt2)
	if _, err := cs.Open(d2, now); err == nil {
		t.Fatal("tampered accepted")
	}
	// header (counter) is authenticated
	pkt3, _ := ss.Seal([]byte("x"), now)
	pkt3[8] ^= 1
	d3, _ := ParseData(pkt3)
	if _, err := cs.Open(d3, now); err == nil {
		t.Fatal("counter tamper accepted")
	}
	if !cs.NeedsRekey(now.Add(RekeyAfterTime+time.Second)) || !ss.Expired(now.Add(RejectAfterTime+time.Second)) {
		t.Fatal("timers")
	}
	if _, err := cs.Seal([]byte("late"), now.Add(RejectAfterTime+time.Second)); err != ErrExpired {
		t.Fatal("expired session used")
	}
}

func TestWrongServerKeyRejectedByMAC1(t *testing.T) {
	c, _, r := pair(t)
	other, _ := GenerateKeypair()
	_, msg, _ := NewInitiation(c, other.Public, 1, nil, time.Now())
	if _, err := r.CheckMACs(msg, 1, "a"); err != ErrMAC1 {
		t.Fatal("mac1 not enforced", err)
	}
}

func TestCookieUnderLoad(t *testing.T) {
	c, s, r := pair(t)
	r.LoadThreshold = 0
	ini, msg, _ := NewInitiation(c, s.Public, 3, nil, time.Now())
	reply, err := r.CheckMACs(msg, 3, "198.51.100.1:5000")
	if err != ErrNeedCookie {
		t.Fatal("cookie not required", err)
	}
	ck, err := ParseCookie(reply)
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := ini.OpenCookie(ck)
	if err != nil {
		t.Fatal("open cookie", err)
	}
	_, msg2, _ := NewInitiation(c, s.Public, 4, cookie, time.Now())
	if _, err := r.CheckMACs(msg2, 4, "198.51.100.1:5000"); err != nil {
		t.Fatal("valid mac2 rejected", err)
	}
	if _, err := r.CheckMACs(msg2, 4, "203.0.113.9:1"); err != ErrNeedCookie {
		t.Fatal("cookie not bound to address")
	}
}

func TestReplayWindow(t *testing.T) {
	var w ReplayWindow
	for _, c := range []uint64{0, 1, 2, 5, 4, 3} {
		if !w.Check(c) {
			t.Fatalf("rejected %d", c)
		}
	}
	if w.Check(3) || w.Check(0) {
		t.Fatal("dup accepted")
	}
	if !w.Check(10000) || w.Check(10000-windowSize-1) || !w.Check(10000-5) {
		t.Fatal("window bounds")
	}
	if w.Check(RejectAfterMsgs) {
		t.Fatal("counter limit")
	}
}

func TestTimestampOrder(t *testing.T) {
	a, b := tai64n(time.Unix(100, 0)), tai64n(time.Unix(100, 1))
	if !TimestampAfter(b, a) || TimestampAfter(a, b) || TimestampAfter(a, a) {
		t.Fatal("order")
	}
}

func TestKeypairFromPrivate(t *testing.T) {
	k, _ := GenerateKeypair()
	k2, err := KeypairFromPrivate(k.Private)
	if err != nil || !bytes.Equal(k.Public, k2.Public) {
		t.Fatal("rebuild")
	}
}
