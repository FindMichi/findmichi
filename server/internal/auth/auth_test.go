// SPDX-License-Identifier: AGPL-3.0-only
package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPassword(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil || !strings.HasPrefix(h, "$argon2id$v=19$m=47104,t=1,p=1$") {
		t.Fatalf("bad hash %v", err)
	}
	if !VerifyPassword(h, "correct horse battery staple") || VerifyPassword(h, "wrong") || VerifyPassword("", "x") || VerifyPassword("garbage", "x") {
		t.Fatal("verify mismatch")
	}
}

func TestPolicy(t *testing.T) {
	for _, bad := range []string{"short", "password1234", "myadminname-is-long"} {
		if CheckPasswordPolicy("adminname", bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if CheckPasswordPolicy("admin", "quiet river under moon") != nil {
		t.Error("rejected good password")
	}
}

// RFC 6238 Appendix B vectors (SHA1, truncated to 6 digits).
func TestTOTPVectors(t *testing.T) {
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	for ts, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		got, _ := TOTPCode(secret, time.Unix(ts, 0))
		if got != want {
			t.Errorf("t=%d got %s want %s", ts, got, want)
		}
	}
}

func TestTOTPReplayAndWindow(t *testing.T) {
	s := NewTOTPSecret()
	now := time.Unix(1_800_000_000, 0)
	c, _ := TOTPCode(s, now)
	st, ok := VerifyTOTP(s, c, now, 0)
	if !ok {
		t.Fatal("valid code rejected")
	}
	if _, ok := VerifyTOTP(s, c, now, st); ok {
		t.Fatal("replay accepted")
	}
	old, _ := TOTPCode(s, now.Add(-90*time.Second))
	if _, ok := VerifyTOTP(s, old, now, 0); ok {
		t.Fatal("out of window accepted")
	}
}

func TestPairingCode(t *testing.T) {
	c := PairingCode()
	if len(c) != 23 || NormalizeCode(strings.ToLower(c)) != strings.ReplaceAll(c, "-", "") {
		t.Fatalf("bad code %q", c)
	}
	if PairingCode() == c {
		t.Fatal("not random")
	}
}
