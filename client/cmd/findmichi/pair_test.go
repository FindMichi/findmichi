// SPDX-License-Identifier: Apache-2.0
package main

import (
	"strings"
	"testing"
)

func TestValidPairArg(t *testing.T) {
	for _, ok := range []string{"https://vpn.example.org", "ABCDE-FGHIJ-KLMNO-PQRST"} {
		if !validPairArg(ok) {
			t.Errorf("%q should be accepted", ok)
		}
	}
	for _, bad := range []string{"", "a b", "a\nb", "a\x00b", "a\tb", strings.Repeat("x", 201)} {
		if validPairArg(bad) {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestValidServerNeedsHTTPS(t *testing.T) {
	t.Setenv("FINDMICHI_ALLOW_HTTP", "")
	for _, bad := range []string{"http://vpn.example.org", "https://u:p@vpn.example.org", "https://vpn.example.org/x", "ftp://x"} {
		if _, err := validServer(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
	if _, err := validServer("https://vpn.example.org/"); err != nil {
		t.Error(err)
	}
}
