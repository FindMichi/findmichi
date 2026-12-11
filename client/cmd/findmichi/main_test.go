// SPDX-License-Identifier: Apache-2.0
package main

import "testing"

func TestValidServer(t *testing.T) {
	for _, ok := range []string{"https://vpn.example.org", "https://vpn.example.org/"} {
		if _, err := validServer(ok); err != nil {
			t.Fatalf("%s rejected", ok)
		}
	}
	for _, bad := range []string{"http://vpn.example.org", "https://u:p@vpn.example.org", "https://vpn.example.org/x", "ftp://a", ""} {
		if _, err := validServer(bad); err == nil {
			t.Fatalf("%s accepted", bad)
		}
	}
}
