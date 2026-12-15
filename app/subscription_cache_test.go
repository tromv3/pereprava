package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"vless-bridge/internal/store"
	"vless-bridge/internal/subscription"
)

func TestSubscriptionCache(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PEREPRAVA_KEY_FILE", filepath.Join(dir, "fixture.key"))
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := App{store: st}
	source, err := subscription.New("https://test.example")
	if err != nil {
		t.Fatal(err)
	}
	const link = "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?security=reality&sni=old.example&pbk=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#Test"
	req := ClientRequest{Link: link, SystemProxy: true, DirectSites: "example.org"}
	for _, feed := range []subscription.Profile{{}, {Source: source, Link: link, Revision: 12}} {
		req.feed = feed
		if err := a.saveClient(req); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(dir, "client.json"))
		if err != nil || bytes.Contains(data, []byte("pp1=")) || bytes.Contains(data, []byte("vless://")) {
			t.Fatal("cache protection")
		}
		restored, err := a.loadClientSaved()
		if err != nil || restored != req {
			t.Fatal("failed to restore cache")
		}
	}
}
