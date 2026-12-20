package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
	"vless-bridge/internal/store"
)

const historyFile = "sessions.dat"

type sessionEvent struct {
	At    int64  `json:"at"`
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Start int64  `json:"start,omitempty"`
}

// Serialized by client.opMu. Never persist logs, URLs, network addresses or raw errors.
type sessionJournal struct {
	rows  []sessionEvent
	start int64
	name  string
	down  bool
	err   error
}

func (a *App) loadJournal() {
	j := &a.journal
	data, err := os.ReadFile(filepath.Join(a.store.Dir(), historyFile))
	if os.IsNotExist(err) {
		return
	}
	if err == nil {
		var plain string
		plain, err = store.Decrypt(string(data))
		if err == nil {
			err = json.Unmarshal([]byte(plain), &j.rows)
		}
	}
	j.err = err
	if err != nil {
		return
	}
	for i := len(j.rows) - 1; i >= 0; i-- {
		r := j.rows[i]
		if r.Kind == "end" || r.Kind == "interrupted" {
			break
		}
		if r.Start != 0 {
			j.name = r.Name
			j.start = r.Start
			a.recordSession("interrupted", "")
			break
		}
	}
}

func (a *App) recordSession(kind, name string) {
	if a.store == nil {
		return
	}
	j := &a.journal
	now := time.Now().UnixMilli()
	if kind == "start" && j.start != 0 {
		a.recordSession("end", "")
	}
	if name == "" || strings.Contains(name, "://") || strings.Contains(name, "pp1=") || len(name) > 160 {
		name = "Профиль VPN"
	}
	row := sessionEvent{At: now, Kind: kind, Name: name}
	switch kind {
	case "start":
		j.start = now
		j.name = name
		j.down = false
	case "failed":
	default:
		if j.start == 0 {
			return
		}
		switch kind {
		case "offline", "crash", "retry":
			if j.down {
				return
			}
			j.down = true
		case "recovered", "restarted":
			if !j.down {
				return
			}
			j.down = false
		}
	}
	if kind != "failed" {
		row.Name = j.name
		row.Start = j.start
	}
	if kind == "end" || kind == "interrupted" {
		j.start = 0
		j.down = false
	}
	j.rows = append(j.rows, row)
	if len(j.rows) > 100 {
		j.rows = j.rows[len(j.rows)-100:]
	}
	data, err := json.Marshal(j.rows)
	if err == nil {
		var sealed string
		sealed, err = store.Encrypt(string(data))
		if err == nil {
			err = a.writeClientFile(historyFile, []byte(sealed))
		}
	}
	j.err = err
}

func (a *App) SessionHistory(clear bool) (any, error) {
	a.client.opMu.Lock()
	defer a.client.opMu.Unlock()
	j := &a.journal
	if clear {
		err := os.Remove(filepath.Join(a.store.Dir(), historyFile))
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		j.rows = nil
		j.err = nil
	}
	return map[string]any{"events": append([]sessionEvent{}, j.rows...), "unavailable": j.err != nil}, nil
}
