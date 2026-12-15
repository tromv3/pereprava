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
