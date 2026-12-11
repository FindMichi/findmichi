// SPDX-License-Identifier: Apache-2.0
package proto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"github.com/flynn/noise"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

// Suite is the only cipher suite: Noise_IK_25519_ChaChaPoly_BLAKE2s.
var Suite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)

var prologue = []byte("FindMichi v1")

// Keypair is an X25519 static key pair.
type Keypair = noise.DHKey

// GenerateKeypair returns a new static key pair from crypto/rand.
func GenerateKeypair() (Keypair, error) { return Suite.GenerateKeypair(rand.Reader) }

// KeypairFromPrivate rebuilds a key pair from a 32-byte private key.
func KeypairFromPrivate(priv []byte) (Keypair, error) {
	if len(priv) != 32 {
		return Keypair{}, errors.New("proto: bad private key")
	}
	var r fixedReader
	r.b = priv
	return Suite.GenerateKeypair(&r)
}

type fixedReader struct{ b []byte }

func (f *fixedReader) Read(p []byte) (int, error) { n := copy(p, f.b); f.b = f.b[n:]; return n, nil }

func hashLabel(label string, key []byte) []byte {
	h, _ := blake2s.New256(nil)
	h.Write([]byte(label))
	h.Write(key)
	return h.Sum(nil)
}

func mac(key, data []byte) []byte {
	h, err := blake2s.New128(key)
	if err != nil {
		panic(err) // key length is always 32
	}
	h.Write(data)
	return h.Sum(nil)
}

// MAC1Key derives the mac1 key from the responder's static public key.
func MAC1Key(responderPub []byte) []byte { return hashLabel("mac1----", responderPub) }

func cookieKey(responderPub []byte) []byte { return hashLabel("cookie--", responderPub) }

// addMACs appends mac1 and mac2 (zero unless a cookie is known) to msg.
func addMACs(msg, mac1Key, cookie []byte) []byte {
	m1 := mac(mac1Key, msg)
	msg = append(msg, m1...)
	if cookie != nil {
		return append(msg, mac(pad32(cookie), msg)...)
	}
	return append(msg, make([]byte, MACSize)...)
}

func pad32(c []byte) []byte { k := make([]byte, 32); copy(k, c); return k }

// tai64n is a monotonic-enough timestamp for initiation replay protection.
func tai64n(t time.Time) []byte {
	b := make([]byte, TimestampSize)
	binary.BigEndian.PutUint64(b, uint64(t.Unix())+0x400000000000000a) // #nosec G115
	binary.BigEndian.PutUint32(b[8:], uint32(t.Nanosecond()))          // #nosec G115
	return b
}

// ---------- initiator ----------

// Initiator runs the client side of one handshake.
type Initiator struct {
	hs        *noise.HandshakeState
	Sender    uint32
	serverPub []byte
	lastMAC1  []byte
}

// NewInitiation builds a handshake initiation. cookie may be nil.
func NewInitiation(static Keypair, serverPub []byte, sender uint32, cookie []byte, now time.Time) (*Initiator, []byte, error) {
	hs, err := noise.NewHandshakeState(noise.Config{CipherSuite: Suite, Pattern: noise.HandshakeIK, Initiator: true,
		StaticKeypair: static, PeerStatic: serverPub, Prologue: prologue, Random: rand.Reader})
	if err != nil {
		return nil, nil, err
	}
	msg, _, _, err := hs.WriteMessage(header(TypeInit, sender), tai64n(now))
	if err != nil {
		return nil, nil, err
	}
	out := addMACs(msg, MAC1Key(serverPub), cookie)
	return &Initiator{hs: hs, Sender: sender, serverPub: serverPub, lastMAC1: out[len(msg) : len(msg)+MACSize]}, out, nil
}

// LastMAC1 is the mac1 of the initiation (associated data of a cookie reply).
func (i *Initiator) LastMAC1() []byte { return i.lastMAC1 }

// Finish consumes the response and returns the transport session.
func (i *Initiator) Finish(r *Resp, ourPub []byte) (*Session, error) {
	if r.Receiver != i.Sender || !hmac.Equal(r.MAC1, mac(MAC1Key(ourPub), r.Raw[:len(r.Raw)-2*MACSize])) {
		return nil, errors.New("proto: bad response")
	}
	_, send, recv, err := i.hs.ReadMessage(nil, r.Noise)
	if err != nil || send == nil {
		return nil, errors.New("proto: handshake failed")
	}
	return newSession(i.Sender, r.Sender, send, recv), nil
}

// OpenCookie decrypts a cookie reply addressed to this initiation.
func (i *Initiator) OpenCookie(c *Cookie) ([]byte, error) {
	if c.Receiver != i.Sender {
		return nil, errors.New("proto: cookie for another handshake")
	}
	aead, _ := chacha20poly1305.NewX(cookieKey(i.serverPub))
	return aead.Open(nil, c.Nonce, c.Sealed, i.lastMAC1)
}

// ---------- responder ----------

// Responder is the server side: static key, cookie secret and load detection.
type Responder struct {
	Static  Keypair
	mac1Key []byte
	ckKey   []byte

	mu         sync.Mutex
	secret     [32]byte
	secretTime time.Time
	window     time.Time
	count      int
	// LoadThreshold is the number of initiations per second above which mac2 is required.
	LoadThreshold int
	Now           func() time.Time
}

// NewResponder creates a responder for the static key pair.
func NewResponder(static Keypair) *Responder {
	return &Responder{Static: static, mac1Key: MAC1Key(static.Public), ckKey: cookieKey(static.Public), LoadThreshold: 50, Now: time.Now}
}

// ErrNeedCookie means the caller must send the returned cookie reply instead of answering.
var ErrNeedCookie = errors.New("proto: under load, cookie required")

// ErrMAC1 means the packet was not built by someone knowing our static key.
var ErrMAC1 = errors.New("proto: bad mac1")

func (r *Responder) cookieFor(addr string) []byte {
	now := r.Now()
	if now.Sub(r.secretTime) > CookieRotation {
		_, _ = rand.Read(r.secret[:])
		r.secretTime = now
	}
	return mac(r.secret[:], []byte(addr))
}

// CheckMACs validates mac1 and, under load, mac2 for the source address addr.
// With ErrNeedCookie, reply holds a cookie message to send back.
func (r *Responder) CheckMACs(raw []byte, sender uint32, addr string) (reply []byte, err error) {
	n := len(raw)
	if n < 2*MACSize {
		return nil, ErrMalformed
	}
	m1 := raw[n-2*MACSize : n-MACSize]
	if !hmac.Equal(m1, mac(r.mac1Key, raw[:n-2*MACSize])) {
		return nil, ErrMAC1
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.Now()
	if now.Sub(r.window) >= time.Second {
		r.window, r.count = now, 0
	}
	r.count++
	if r.count <= r.LoadThreshold {
		return nil, nil
	}
	ck := r.cookieFor(addr)
	if subtle.ConstantTimeCompare(raw[n-MACSize:], mac(pad32(ck), raw[:n-MACSize])) == 1 {
		return nil, nil
	}
	aead, _ := chacha20poly1305.NewX(r.ckKey)
	nonce := make([]byte, CookieNonceSize)
	_, _ = rand.Read(nonce)
	msg := header(TypeCookie, sender)
	msg = append(msg, nonce...)
	return aead.Seal(msg, nonce, ck, m1), ErrNeedCookie
}

// Accepted is a completed responder handshake.
type Accepted struct {
	PeerStatic []byte
	Timestamp  []byte
	Session    *Session
	Reply      []byte
}

// Respond processes a validated initiation and builds the response. The caller must
// verify PeerStatic is an enrolled device and that Timestamp is newer than the last one
// seen for it (initiation replay protection) before sending Reply.
func (r *Responder) Respond(in *Init, localIdx uint32) (*Accepted, error) {
	hs, err := noise.NewHandshakeState(noise.Config{CipherSuite: Suite, Pattern: noise.HandshakeIK, Initiator: false,
		StaticKeypair: r.Static, Prologue: prologue, Random: rand.Reader})
	if err != nil {
		return nil, err
	}
	ts, _, _, err := hs.ReadMessage(nil, in.Noise)
	if err != nil || len(ts) != TimestampSize {
		return nil, errors.New("proto: handshake failed")
	}
	peer := hs.PeerStatic()
	msg, recv, send, err := hs.WriteMessage(header(TypeResp, localIdx, in.Sender), nil)
	if err != nil || send == nil {
		return nil, errors.New("proto: handshake failed")
	}
	reply := addMACs(msg, MAC1Key(peer), nil)
	return &Accepted{PeerStatic: append([]byte(nil), peer...), Timestamp: ts, Session: newSession(localIdx, in.Sender, send, recv), Reply: reply}, nil
}

// TimestampAfter reports whether a is strictly later than b (12-byte TAI64N).
func TimestampAfter(a, b []byte) bool {
	if len(b) != TimestampSize {
		return true
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}
