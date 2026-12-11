// SPDX-License-Identifier: Apache-2.0
package proto

import (
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"github.com/flynn/noise"
)

// Session is an established transport session.
type Session struct {
	Local, Remote uint32
	Created       time.Time
	send, recv    noise.Cipher
	mu            sync.Mutex
	sendCtr       uint64
	window        ReplayWindow
}

func newSession(local, remote uint32, send, recv *noise.CipherState) *Session {
	return &Session{Local: local, Remote: remote, Created: time.Now(), send: send.Cipher(), recv: recv.Cipher()}
}

// ErrExpired is returned when a session must not be used any more.
var ErrExpired = errors.New("proto: session expired")

// ErrReplay is returned for replayed or too old packets.
var ErrReplay = errors.New("proto: replayed packet")

// Expired reports whether the session passed RejectAfterTime.
func (s *Session) Expired(now time.Time) bool { return now.Sub(s.Created) > RejectAfterTime }

// NeedsRekey reports whether the initiator should start a new handshake.
func (s *Session) NeedsRekey(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return now.Sub(s.Created) > RekeyAfterTime || s.sendCtr > RekeyAfterMsgs
}

// Seal encrypts an inner frame into a transport packet.
func (s *Session) Seal(frame []byte, now time.Time) ([]byte, error) {
	if s.Expired(now) {
		return nil, ErrExpired
	}
	s.mu.Lock()
	ctr := s.sendCtr
	if ctr >= RejectAfterMsgs {
		s.mu.Unlock()
		return nil, ErrExpired
	}
	s.sendCtr++
	s.mu.Unlock()
	h := header(TypeData, s.Remote)
	h = binary.LittleEndian.AppendUint64(h, ctr)
	return s.send.Encrypt(h, ctr, h, frame), nil
}

// Open authenticates and decrypts a transport packet; replays are rejected.
func (s *Session) Open(d *Data, now time.Time) ([]byte, error) {
	if s.Expired(now) {
		return nil, ErrExpired
	}
	pt, err := s.recv.Decrypt(nil, d.Counter, d.Header, d.Sealed)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	ok := s.window.Check(d.Counter)
	s.mu.Unlock()
	if !ok {
		return nil, ErrReplay
	}
	return pt, nil
}
