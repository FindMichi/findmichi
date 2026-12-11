// SPDX-License-Identifier: AGPL-3.0-only

// Package auth holds password hashing (Argon2id), TOTP (RFC 6238) and token helpers.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 TOTP mandates HMAC-SHA1 for authenticator compatibility.
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters (OWASP: m=46 MiB, t=1, p=1).
const (
	argonTime    = 1
	argonMemory  = 47104
	argonThreads = 1
	argonKeyLen  = 32
)

// argonSem bounds concurrent Argon2id computations to avoid memory exhaustion DoS.
var argonSem = make(chan struct{}, 2)

// HashPassword returns a PHC-formatted Argon2id hash.
func HashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	argonSem <- struct{}{}
	k := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	<-argonSem
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(k)), nil
}

// dummyHash is verified against when the user does not exist, so timing does not leak existence.
var dummyHash, _ = HashPassword("findmichi-dummy-password-for-timing")

// VerifyPassword checks pw against a PHC Argon2id hash in constant time.
// An empty hash is verified against a dummy hash and always fails.
func VerifyPassword(hash, pw string) bool {
	ok := true
	if hash == "" {
		hash, ok = dummyHash, false
	}
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m > 1<<20 || t > 10 || p == 0 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	argonSem <- struct{}{}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want))) // #nosec G115 -- len bounded
	<-argonSem
	return subtle.ConstantTimeCompare(got, want) == 1 && ok
}

// ErrWeakPassword is returned by CheckPasswordPolicy.
var ErrWeakPassword = errors.New("password must be 12-128 characters, not common and not contain the username")

var common = map[string]bool{
	"password1234": true, "123456789012": true, "qwertyuiop12": true, "passwordpassword": true,
	"administrator": true, "letmeinletmein": true, "iloveyou1234": true, "changeme1234": true,
	"findmichi123": true, "findmichivpn": true, "adminadmin123": true, "qwerty123456": true,
}

// CheckPasswordPolicy enforces ASVS 5.0 V6.2 basics (length, blocklist, no username).
func CheckPasswordPolicy(user, pw string) error {
	n := len([]rune(pw))
	l := strings.ToLower(pw)
	if n < 12 || n > 128 || common[l] || (user != "" && strings.Contains(l, strings.ToLower(user))) {
		return ErrWeakPassword
	}
	return nil
}

// RandomBytes returns n bytes from crypto/rand.
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return b
}

// RandomToken returns a URL-safe token with n random bytes.
func RandomToken(n int) string { return base64.RawURLEncoding.EncodeToString(RandomBytes(n)) }

// HashToken returns the hex SHA-256 of a high-entropy token (safe for storage lookup).
func HashToken(t string) string { s := sha256.Sum256([]byte(t)); return hex.EncodeToString(s[:]) }

// Equal compares two strings in constant time.
func Equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// PairingCode returns a 20-symbol (100-bit) Crockford base32 code formatted XXXXX-XXXXX-XXXXX-XXXXX.
func PairingCode() string {
	b := RandomBytes(20)
	var sb strings.Builder
	for i, c := range b {
		if i > 0 && i%5 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(crockford[int(c)%32]) // 256 % 32 == 0: unbiased
	}
	return sb.String()
}

// NormalizeCode uppercases, drops separators and maps ambiguous symbols (Crockford).
func NormalizeCode(s string) string {
	r := strings.NewReplacer("-", "", " ", "", "O", "0", "I", "1", "L", "1")
	s = r.Replace(strings.ToUpper(strings.TrimSpace(s)))
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// ---------- TOTP (RFC 6238) ----------

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a 160-bit base32 secret.
func NewTOTPSecret() string { return b32.EncodeToString(RandomBytes(20)) }

// TOTPURI builds an otpauth:// URI for authenticator apps.
func TOTPURI(issuer, account, secret string) string {
	v := url.Values{}
	v.Set("secret", secret)
	v.Set("issuer", issuer)
	v.Set("algorithm", "SHA1")
	v.Set("digits", "6")
	v.Set("period", "30")
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + v.Encode()
}

func hotp(key []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	s := m.Sum(nil)
	off := s[len(s)-1] & 0x0f
	v := binary.BigEndian.Uint32(s[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000)
}

// TOTPCode returns the code for a given time (exported for tests).
func TOTPCode(secret string, t time.Time) (string, error) {
	key, err := b32.DecodeString(strings.ToUpper(secret))
	if err != nil {
		return "", err
	}
	return hotp(key, uint64(t.Unix()/30)), nil // #nosec G115 -- unix time positive
}

// VerifyTOTP checks code within ±1 step. It returns the matched step, which must be
// strictly greater than lastStep (replay protection).
func VerifyTOTP(secret, code string, now time.Time, lastStep int64) (int64, bool) {
	key, err := b32.DecodeString(strings.ToUpper(secret))
	code = strings.TrimSpace(code)
	if err != nil || len(code) != 6 {
		return 0, false
	}
	cur := now.Unix() / 30
	var found int64
	match := 0
	for d := int64(-1); d <= 1; d++ {
		st := cur + d
		if subtle.ConstantTimeCompare([]byte(hotp(key, uint64(st))), []byte(code)) == 1 && st > lastStep { // #nosec G115
			found, match = st, 1
		}
	}
	return found, match == 1
}
