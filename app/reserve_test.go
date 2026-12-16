package main

import "testing"

func TestReserveExitIdentity(t *testing.T) {
	data := map[string]any{"exits": []any{map[string]any{"name": "eu", "address": "exit.example", "port": float64(8443)}}}
	if !matchesReserveExit(data, "eu", "EXIT.example", 8443) || matchesReserveExit(data, "eu", "other.example", 8443) || matchesReserveExit(data, "eu", "exit.example", 443) || matchesReserveExit(nil, "eu", "exit.example", 8443) {
		t.Fatal("exit mismatch")
	}
}

func TestReserveArgs(t *testing.T) {
	for _, tc := range []struct {
		action string
		params []string
		ok     bool
	}{
		{"status", nil, true}, {"tick", []string{"x"}, false}, {"enable", []string{"a.test", "b.test", "c.test"}, true},
		{"enable", []string{"a.test", "A.test", "c.test"}, false}, {"enable", []string{"a.test", "b.test", "bad;test"}, false},
		{"follow", []string{"exit-2", "source"}, true}, {"follow", []string{"nl", ""}, false}, {"unfollow", []string{"../x"}, false},
		{"other", nil, false},
	} {
		if (reserveArgs(tc.action, tc.params) == nil) != tc.ok {
			t.Fatal(tc.action, tc.params)
		}
	}
}
