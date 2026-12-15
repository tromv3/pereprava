package main

import (
	"os"
	"strings"
	"testing"
)

func TestSubscriptionActions(t *testing.T) {
	for _, tc := range []struct {
		action, user string
		ok           bool
	}{
		{"issue", "alice", true}, {"reissue", "phone 2", true}, {"revoke", "@exit", true},
		{"show", "", false}, {"issue", "../../config", false}, {"issue", "x; echo", false},
		{"status", "x", false}, {"install", "", false}, {"sync", "", true}, {"host", "", true},
		{"renew", "", true}, {"renew", "alice", false},
	} {
		if (subscriptionArgs(tc.action, tc.user) == nil) != tc.ok {
			t.Errorf("validation: %+v", tc)
		}
	}
	if !strings.Contains(panelCmd("/tmp/folder name", "show", "phone 2"), "'phone 2'") {
		t.Fatal("lost quoting")
	}
	if _, err := subscriptionBinary("unknown"); err == nil {
		t.Fatal("unknown architecture")
	}
}
func TestSubscriptionAddress(t *testing.T) {
	for _, host := range []string{"1.1.1.1", "profiles.example.org", "8.8.8.8"} {
		if !subscriptionAddress(host) {
			t.Errorf("rejected %s", host)
		}
	}
	for _, host := range []string{"", "localhost", "0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "192.0.2.1", "198.18.1.2", "203.0.113.1", "224.0.0.1", "255.255.255.255", "::1", "1.2.3.999", "1.2.3.4:443", "https://example.org"} {
		if subscriptionAddress(host) {
			t.Errorf("accepted %s", host)
		}
	}
}
func TestEmbeddedPublisher(t *testing.T) {
	for _, arch := range []string{"x86_64", "aarch64"} {
		b, err := subscriptionBinary(arch)
		if err != nil {
			if testing.Short() {
				t.Skip()
			}
			if _, e := ppAssets.ReadFile("ppassets/pp-sub-amd64.gz"); e != nil && os.Getenv("PP_REQUIRE_EMBED") == "" {
				t.Skip("before frontend build")
			}
			t.Fatal(err)
		}
		if len(b) < 20 || string(b[:4]) != "\x7fELF" || arch == "x86_64" && b[18] != 62 || arch == "aarch64" && b[18] != 183 {
			t.Fatal("bad ELF", arch)
		}
	}
}
