// SPDX-License-Identifier: Apache-2.0

// Package proto implements the FindMichi wire protocol.
//
// Handshake: Noise_IK_25519_ChaChaPoly_BLAKE2s (github.com/flynn/noise). The client knows
// the server's static key from pairing; the client identity stays hidden from observers.
// Every handshake message carries two MACs: mac1 (keyed with a hash of the responder's
// static key, so packets from parties that do not know the key are dropped before any
// Diffie-Hellman) and mac2 (keyed with a cookie; required only while the responder is
// under load, which makes the initiator prove return-routability). Transport packets use
// explicit 64-bit counters with a sliding replay window. Sessions are renewed by a fresh
// handshake after RekeyAfterTime and rejected after RejectAfterTime.
package proto

import (
	"encoding/binary"
	"errors"
	"time"
)

// Message types.
const (
	TypeInit   = 1
	TypeResp   = 2
	TypeCookie = 3
	TypeData   = 4
)

// Protocol constants.
const (
	MACSize          = 16
	HeaderInit       = 8  // type(1) reserved(3) sender(4)
	HeaderResp       = 12 // type reserved sender receiver
	HeaderData       = 16 // type reserved receiver(4) counter(8)
	CookieNonceSize  = 24
	CookieSize       = 16
	CookieMsgSize    = 8 + CookieNonceSize + CookieSize + 16
	MaxPacket        = 65535
	TimestampSize    = 12
	RekeyAfterTime   = 120 * time.Second
	RejectAfterTime  = 180 * time.Second
	RekeyAfterMsgs   = uint64(1) << 60
	RejectAfterMsgs  = ^uint64(0) - (uint64(1) << 13)
	KeepaliveTimeout = 15 * time.Second
	RekeyTimeout     = 5 * time.Second // retry an unanswered initiation
	CookieRotation   = 2 * time.Minute
)

// ErrMalformed is returned for packets that cannot be parsed.
var ErrMalformed = errors.New("proto: malformed packet")

// Init is a parsed handshake initiation.
type Init struct {
	Sender uint32
	Noise  []byte // Noise IK message 1
	MAC1   []byte
	MAC2   []byte
	Raw    []byte
}

// Resp is a parsed handshake response.
type Resp struct {
	Sender, Receiver uint32
	Noise            []byte
	MAC1, MAC2       []byte
	Raw              []byte
}

// Cookie is a parsed cookie reply.
type Cookie struct {
	Receiver uint32
	Nonce    []byte
	Sealed   []byte
}

// Data is a parsed transport packet.
type Data struct {
	Receiver uint32
	Counter  uint64
	Sealed   []byte
	Header   []byte
}

// MinInitNoise is the size of an IK message 1 with an empty payload: e(32) + s(32+16) + tag(16).
const MinInitNoise = 32 + 48 + 16

// MinRespNoise is the size of an IK message 2 with an empty payload: e(32) + tag(16).
const MinRespNoise = 32 + 16

// Type returns the message type of b or 0.
func Type(b []byte) byte {
	if len(b) < 4 || b[1] != 0 || b[2] != 0 || b[3] != 0 {
		return 0
	}
	return b[0]
}

// ParseInit parses a handshake initiation.
func ParseInit(b []byte) (*Init, error) {
	if Type(b) != TypeInit || len(b) < HeaderInit+MinInitNoise+TimestampSize+2*MACSize || len(b) > MaxPacket {
		return nil, ErrMalformed
	}
	n := len(b)
	return &Init{Sender: binary.LittleEndian.Uint32(b[4:8]), Noise: b[HeaderInit : n-2*MACSize],
		MAC1: b[n-2*MACSize : n-MACSize], MAC2: b[n-MACSize:], Raw: b}, nil
}

// ParseResp parses a handshake response.
func ParseResp(b []byte) (*Resp, error) {
	if Type(b) != TypeResp || len(b) < HeaderResp+MinRespNoise+2*MACSize || len(b) > MaxPacket {
		return nil, ErrMalformed
	}
	n := len(b)
	return &Resp{Sender: binary.LittleEndian.Uint32(b[4:8]), Receiver: binary.LittleEndian.Uint32(b[8:12]),
		Noise: b[HeaderResp : n-2*MACSize], MAC1: b[n-2*MACSize : n-MACSize], MAC2: b[n-MACSize:], Raw: b}, nil
}

// ParseCookie parses a cookie reply.
func ParseCookie(b []byte) (*Cookie, error) {
	if Type(b) != TypeCookie || len(b) != CookieMsgSize {
		return nil, ErrMalformed
	}
	return &Cookie{Receiver: binary.LittleEndian.Uint32(b[4:8]), Nonce: b[8 : 8+CookieNonceSize], Sealed: b[8+CookieNonceSize:]}, nil
}

// ParseData parses a transport packet.
func ParseData(b []byte) (*Data, error) {
	if Type(b) != TypeData || len(b) < HeaderData+16 || len(b) > MaxPacket {
		return nil, ErrMalformed
	}
	return &Data{Receiver: binary.LittleEndian.Uint32(b[4:8]), Counter: binary.LittleEndian.Uint64(b[8:16]),
		Sealed: b[HeaderData:], Header: b[:HeaderData]}, nil
}

func header(t byte, idx ...uint32) []byte {
	b := make([]byte, 4+4*len(idx))
	b[0] = t
	for i, v := range idx {
		binary.LittleEndian.PutUint32(b[4+4*i:], v)
	}
	return b
}
