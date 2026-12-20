package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"vless-bridge/internal/store"
)

func TestSessionHistory(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PEREPRAVA_KEY_FILE", filepath.Join(dir, "secret.key"))
	a := NewApp()
	var err error
	a.store, err = store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a.recordSession("start", "FamilyProfile")
	a.recordSession("offline", "")
	a.recordSession("offline", "")
	a.recordSession("recovered", "")
	a.recordSession("recovered", "")
	a.recordSession("end", "")
	data, err := os.ReadFile(filepath.Join(dir, historyFile))
	if err != nil || strings.Contains(string(data), "FamilyProfile") {
		t.Fatal("encryption")
	}
	a.loadJournal()
	rows := a.journal.rows
	if len(rows) != 4 || rows[3].Start != rows[0].At || rows[2].Kind != "recovered" {
		t.Fatal(rows)
	}
	a.recordSession("start", "https://secret")
	a.journal = sessionJournal{}
	a.loadJournal()
	if len(a.journal.rows) != 6 || a.journal.rows[4].Name != "Профиль VPN" || a.journal.rows[5].Kind != "interrupted" {
		t.Fatal(a.journal.rows)
	}
	if _, err = a.SessionHistory(true); err != nil || len(a.journal.rows) != 0 {
		t.Fatal("clear")
	}
	if _, err = os.Stat(filepath.Join(dir, historyFile)); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
