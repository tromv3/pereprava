package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"vless-bridge/internal/store"
)

func TestUninstallWithoutBackupRequiresExactAddress(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PEREPRAVA_KEY_FILE", filepath.Join(dir, "secret.key"))
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := s.Put(store.Server{Host: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	a := NewApp()
	a.store = s
	for _, address := range []string{"", "192.0.2.10", "192.0.2.1 "} {
		if err := a.UninstallWithoutBackup(srv.ID, address); err == nil || err.Error() != "адрес VPS не совпадает, очистка отменена" {
			t.Fatalf("confirmation %q: %v", address, err)
		}
	}
}

func TestPointIntegrity(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PEREPRAVA_KEY_FILE", filepath.Join(dir, "secret.key"))
	s := store.Server{ID: "test", Host: "192.0.2.1", Port: 22, Fingerprint: "key1"}
	doc := recoveryDoc{Target: targetKey(s), Info: PointInfo{Reason: "role", Role: "simple", Port: 443}, Data: json.RawMessage(`{"privateKey":"sensitive-test-data","message":"<test>"}`)}
	if err := writePoint(dir, doc); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.point"))
	if len(files) != 1 {
		t.Fatal(files)
	}
	path := files[0]
	key := filepath.Base(path)
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("sensitive-test-data")) {
		t.Fatal("plaintext")
	}
	got, err := readPoint(dir, doc.Target, key)
	if err != nil || got.Info.Reason != "role" || !bytes.Contains(got.Data, []byte("sensitive-test-data")) {
		t.Fatal("readback", err)
	}
	s.Fingerprint = "key2"
	if _, err = readPoint(dir, targetKey(s), key); err == nil {
		t.Fatal("wrong SSH key")
	}
	if _, err = readPoint(dir, doc.Target, "../"+key); err == nil {
		t.Fatal("path traversal")
	}
	raw[len(raw)/2] ^= 1
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = readPoint(dir, doc.Target, key); err == nil {
		t.Fatal("tampering")
	}
	if writePoint(path, doc) == nil {
		t.Fatal("accepted unwritable destination")
	}
}

func TestPointPlan(t *testing.T) {
	s := store.Server{Host: "192.0.2.1", Port: 22}
	raw := []byte(`{"version":1,"role":"exit","sni":"exit.example","port":443,"exit":{"inbounds":[{"port":443,"protocol":"vless","streamSettings":{"realitySettings":{"privateKey":"fake","serverNames":["exit.example"]}}}]},"bridges":["192.0.2.2"]}`)
	if _, err := decodePlan(raw, s); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{bytes.Replace(raw, []byte("443"), []byte("22"), 1), bytes.Replace(raw, []byte("fake"), nil, 1), bytes.Replace(raw, []byte("192.0.2.2"), []byte("invalid"), 1), []byte("{}")} {
		if _, err := decodePlan(bad, s); err == nil {
			t.Fatal("unsafe plan")
		}
	}
}
