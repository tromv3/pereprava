package main

import (
	"strings"
	"testing"
)

func TestManagedLink(t *testing.T) {
	const raw = "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?security=reality&sni=old.example&pbk=abcdefghijklmnopqrstuv"
	next := strings.Replace(raw, "old.example", "new.example", 1)
	rows := []any{map[string]any{"name": "inactive", "disabled": true, "link": raw}, map[string]any{"name": "alice", "link": next}}
	if managedLink(rows, "alice") != next || managedLink(rows, "inactive") != "" || managedLink(rows, "missing") != "" {
		t.Fatal("wrong selection")
	}
	if !sameAccount(raw, next) || sameAccount(raw, "") || sameAccount(raw, strings.Replace(next, "0001@", "0002@", 1)) {
		t.Fatal("identity check")
	}
}
