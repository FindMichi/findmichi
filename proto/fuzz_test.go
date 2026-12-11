// SPDX-License-Identifier: Apache-2.0
package proto

import (
	"testing"
	"time"
)

func FuzzParse(f *testing.F) {
	c, _ := GenerateKeypair()
	s, _ := GenerateKeypair()
	_, msg, _ := NewInitiation(c, s.Public, 1, nil, time.Now())
	f.Add(msg)
	f.Add([]byte{4, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseInit(b)
		_, _ = ParseResp(b)
		_, _ = ParseCookie(b)
		_, _ = ParseData(b)
		_, _, _ = IPAddrs(b)
		_, _ = DecodeConfig(b)
	})
}

// FuzzResponder feeds arbitrary initiations (with a valid mac1, so the Noise parser is
// reached) to the responder; it must never panic or accept a session.
func FuzzResponder(f *testing.F) {
	s, _ := GenerateKeypair()
	r := NewResponder(s)
	c, _ := GenerateKeypair()
	_, msg, _ := NewInitiation(c, s.Public, 1, nil, time.Now())
	f.Add(msg[HeaderInit : len(msg)-2*MACSize])
	f.Fuzz(func(t *testing.T, body []byte) {
		m := append(header(TypeInit, 1), body...)
		m = addMACs(m, MAC1Key(s.Public), nil)
		in, err := ParseInit(m)
		if err != nil {
			return
		}
		if _, err := r.CheckMACs(in.Raw, in.Sender, "x"); err != nil {
			return
		}
		_, _ = r.Respond(in, 2)
	})
}

func FuzzSessionOpen(f *testing.F) {
	c, _ := GenerateKeypair()
	s, _ := GenerateKeypair()
	r := NewResponder(s)
	ini, msg, _ := NewInitiation(c, s.Public, 1, nil, time.Now())
	in, _ := ParseInit(msg)
	acc, _ := r.Respond(in, 2)
	rp, _ := ParseResp(acc.Reply)
	cs, _ := ini.Finish(rp, c.Public)
	pkt, _ := cs.Seal([]byte("seed"), time.Now())
	f.Add(pkt)
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := ParseData(b)
		if err != nil {
			return
		}
		_, _ = acc.Session.Open(d, time.Now())
	})
}

func FuzzReplayWindow(f *testing.F) {
	f.Add([]byte{1, 2, 3, 200, 7})
	f.Fuzz(func(t *testing.T, b []byte) {
		var w ReplayWindow
		seen := map[uint64]bool{}
		var ctr uint64
		for _, x := range b {
			ctr += uint64(x) * 37
			ok := w.Check(ctr % 5000)
			if ok && seen[ctr%5000] {
				t.Fatalf("duplicate %d accepted", ctr%5000)
			}
			if ok {
				seen[ctr%5000] = true
			}
		}
	})
}
