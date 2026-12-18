package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"vless-bridge/internal/store"
	"vless-bridge/internal/subscription"
)

func TestClientProfiles(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PEREPRAVA_KEY_FILE", filepath.Join(dir, "secret.key"))
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := NewApp()
	a.store = s
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	req := ClientRequest{Link: "vless://fixture", TUN: true, KillSwitch: true, DNSServers: "1.1.1.1", DirectSites: "private.example"}
	req.feed = subscription.Profile{Link: req.Link, Source: "https://example.org/a#secret", Revision: 1}
	must(a.saveClient(req))
	must(a.ClientProfile("save", "", "Home"))
	if a.ClientProfile("save", "", "home") == nil || a.ClientProfile("save", "", "vless://key") == nil {
		t.Fatal("unsafe or duplicate name")
	}
	req.TUN = false
	req.KillSwitch = false
	req.SystemProxy = true
	must(a.saveClient(req))
	must(a.ClientProfile("save", "", "Work"))
	must(a.ClientProfile("favorite", "Work", ""))
	must(a.ClientProfile("rename", "Work", "Office"))
	req.feed.Revision = 2
	req.Link = "vless://changed"
	req.feed.Link = req.Link
	must(a.saveClient(req))
	a = NewApp()
	a.store = s
	list, err := a.ClientProfiles()
	must(err)
	if len(list) != 2 || list[0].Name != "Office" || !list[0].Favorite || list[1].Mode != "TUN + Kill Switch" {
		t.Fatal(list)
	}
	data, err := os.ReadFile(filepath.Join(dir, bookmarkFile))
	must(err)
	for _, x := range []string{"private.example", "Office", "https://", "vless://"} {
		if strings.Contains(string(data), x) {
			t.Fatal("unencrypted data")
		}
	}
	rows, err := a.bookmarks()
	must(err)
	for i, b := range rows {
		saved, err := decodeClient(b.Data)
		must(err)
		if saved.feed.Revision != 2 || saved.Link != req.Link || saved.KillSwitch != (i == 0) || saved.SystemProxy != (i == 1) {
			t.Fatal("profile corrupted")
		}
	}
	g := &fakeGuard{}
	a.client.guard = g
	if a.ClientProfile("connect", "Office", "") == nil || g.closed != 0 {
		t.Fatal("guard removed")
	}
	must(a.ClientProfile("delete", "Home", ""))
	list, err = a.ClientProfiles()
	must(err)
	if len(list) != 1 || list[0].Name != "Office" {
		t.Fatal(list)
	}
	last, err := a.loadClientSaved()
	must(err)
	if last.Link != req.Link {
		t.Fatal("last profile lost")
	}
}
